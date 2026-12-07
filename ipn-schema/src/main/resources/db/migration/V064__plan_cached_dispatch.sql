-- V064 plan caching for the hottest queue and dispatch functions.
--
-- These were LANGUAGE sql SECURITY DEFINER functions. PostgreSQL cannot inline a SECURITY DEFINER SQL function and
-- plans its query again on every call: claim_native_dispatch cost 583 us per idle call, of which the query itself is
-- 36 us once planned. Each function below keeps its query text exactly (PostgresChecks compares it with the previous
-- definition) and only moves into PL/pgSQL, which reuses the plan within a session. Nothing about the answer is
-- cached: every call still reads the live tables and role catalog, so a revoked login or a disabled bank is refused
-- on its very next call. #variable_conflict use_column keeps SQL-function name resolution (columns win).

-- from V060__parallel_dispatch_durability.sql
CREATE OR REPLACE FUNCTION claim_native_dispatch(actor text) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $plan$
#variable_conflict use_column
DECLARE result uuid;
BEGIN
 WITH candidate AS (
  SELECT a.request_id FROM public.authenticated_requests a
  JOIN public.ingress_inbox i USING(participant,request_id)
  JOIN public.participants p ON p.id=a.participant AND p.status='ACTIVE'
  LEFT JOIN public.iso_processing_results r USING(participant,request_id)
  LEFT JOIN public.native_dispatch_leases l USING(participant,request_id)
  WHERE a.participant=actor AND a.operation IN ('pacs.008','pacs.002','pacs.028','pacs.004')
    AND (a.operation='pacs.028' OR EXISTS(SELECT 1 FROM public.financial_authorizations f WHERE f.participant=a.participant AND f.request_id=a.request_id))
    AND (public.ipn_network_id() IS NULL OR EXISTS(SELECT 1 FROM public.recovery_state WHERE singleton AND NOT recovering))
    AND r.request_id IS NULL AND (l.request_id IS NULL OR l.next_attempt<=clock_timestamp())
  ORDER BY a.accepted_at,a.request_id LIMIT 1 FOR UPDATE OF a SKIP LOCKED
 )
 INSERT INTO public.native_dispatch_leases AS l(participant,request_id,next_attempt,attempts)
 SELECT actor,c.request_id,clock_timestamp()+public.ipn_setting('dispatch_lease_seconds')*interval '1 second',1 FROM candidate c
 ON CONFLICT(participant,request_id) DO UPDATE
 SET next_attempt=clock_timestamp()+public.ipn_setting('dispatch_lease_seconds')*interval '1 second',attempts=l.attempts+1
 WHERE l.next_attempt<=clock_timestamp()
 RETURNING request_id
 INTO result;
 RETURN result;
END $plan$;

-- from V038__operating_parameters.sql
CREATE OR REPLACE FUNCTION claim_customer_review(actor text) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $plan$
#variable_conflict use_column
DECLARE result uuid;
BEGIN
 WITH candidate AS (
 SELECT a.request_id FROM public.authenticated_requests a
 JOIN public.ingress_inbox i USING(participant,request_id)
 JOIN public.participants p ON p.id=a.participant AND p.status='ACTIVE'
 LEFT JOIN public.customer_review_receipts r USING(participant,request_id)
 LEFT JOIN public.native_dispatch_leases l USING(participant,request_id)
 WHERE a.participant=actor AND a.operation='ipn.customer.review'
 AND EXISTS(SELECT 1 FROM public.financial_authorizations f WHERE f.participant=a.participant AND f.request_id=a.request_id)
 AND r.request_id IS NULL AND (l.request_id IS NULL OR l.next_attempt<=clock_timestamp())
 ORDER BY a.accepted_at,a.request_id LIMIT 1
 )
 INSERT INTO public.native_dispatch_leases AS l(participant,request_id,next_attempt,attempts)
 SELECT actor,c.request_id,clock_timestamp()+public.ipn_setting('dispatch_lease_seconds')*interval '1 second',1 FROM candidate c
 ON CONFLICT(participant,request_id) DO UPDATE SET next_attempt=clock_timestamp()+public.ipn_setting('dispatch_lease_seconds')*interval '1 second',attempts=l.attempts+1
 WHERE l.next_attempt<=clock_timestamp() RETURNING request_id
 INTO result;
 RETURN result;
END $plan$;

-- from V038__operating_parameters.sql
CREATE OR REPLACE FUNCTION claim_verified_cop(actor text) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $plan$
#variable_conflict use_column
DECLARE result uuid;
BEGIN
 WITH candidate AS (
 SELECT a.request_id FROM public.authenticated_requests a
 JOIN public.ingress_inbox i USING(participant,request_id)
 JOIN public.participants p ON p.id=a.participant AND p.status='ACTIVE'
 LEFT JOIN public.verified_cop_receipts r USING(participant,request_id)
 LEFT JOIN public.native_dispatch_leases l USING(participant,request_id)
 WHERE a.participant=actor AND a.operation IN ('ipn.cop.request','ipn.cop.answer')
 AND r.request_id IS NULL AND (l.request_id IS NULL OR l.next_attempt<=clock_timestamp())
 ORDER BY a.accepted_at,a.request_id LIMIT 1
 )
 INSERT INTO public.native_dispatch_leases AS l(participant,request_id,next_attempt,attempts)
 SELECT actor,c.request_id,clock_timestamp()+public.ipn_setting('dispatch_lease_seconds')*interval '1 second',1 FROM candidate c
 ON CONFLICT(participant,request_id) DO UPDATE SET next_attempt=clock_timestamp()+public.ipn_setting('dispatch_lease_seconds')*interval '1 second',attempts=l.attempts+1
 WHERE l.next_attempt<=clock_timestamp() RETURNING request_id
 INTO result;
 RETURN result;
END $plan$;

-- from V019__queued_credential_security.sql
CREATE OR REPLACE FUNCTION native_locked_dispatch(actor text,req uuid)
RETURNS TABLE(operation text,body bytea,signed_exact text,verified_at timestamptz,key_id text,
 ml_dsa bytea,ecdsa bytea,valid_from timestamptz,valid_until timestamptz,
 cert_from timestamptz,cert_until timestamptz,revoked boolean,participant_status text,
 digest bytea,pq_signature bytea,ec_signature bytea)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $plan$
#variable_conflict use_column
BEGIN
 RETURN QUERY
 SELECT a.operation,i.body,a.signed_at_exact,a.verified_at,a.key_id,k.ml_dsa,k.ecdsa,k.valid_from,k.valid_until,
 c.valid_from,c.valid_until,(k.revoked_at IS NOT NULL OR c.revoked_at IS NOT NULL),
 p.status,a.message_digest,i.pq_signature,i.ec_signature
 FROM public.authenticated_requests a JOIN public.ingress_inbox i USING(participant,request_id)
 JOIN public.participants p ON p.id=a.participant
 JOIN public.participant_signing_keys k ON k.participant=a.participant AND k.key_id=a.key_id
 JOIN public.participant_certificates c ON c.fingerprint=a.cert_fingerprint AND c.participant=a.participant
 WHERE a.participant=actor AND a.request_id=req
 FOR SHARE OF p,k,c;
END $plan$;
