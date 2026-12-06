-- Database operating parameters, changeable without a migration.
-- Before: these values were literals inside functions and defaults, so changing one meant writing a migration
-- that copied a whole function. Now each lives in ipn_settings with hard bounds, a description and an
-- append-only change history. Only the owner can change them (UPDATE ipn_settings SET value=... WHERE key=...);
-- see docs/CONFIGURATION.md.
CREATE TABLE ipn_settings(
 key text PRIMARY KEY CHECK (key ~ '^[a-z][a-z0-9_]{2,63}$'),
 value numeric NOT NULL,
 unit text NOT NULL CHECK (unit IN ('seconds','count')),
 min_value numeric NOT NULL,
 max_value numeric NOT NULL,
 description text NOT NULL CHECK (length(description) BETWEEN 10 AND 500),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CHECK (min_value <= max_value AND value BETWEEN min_value AND max_value),
 CHECK (unit <> 'count' OR value = trunc(value))
);
CREATE TABLE ipn_settings_history(
 sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 key text NOT NULL,
 old_value numeric,
 new_value numeric NOT NULL,
 changed_by name NOT NULL DEFAULT session_user,
 changed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TRIGGER ipn_settings_history_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON ipn_settings_history
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE FUNCTION ipn_settings_audit() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'settings cannot be deleted' USING ERRCODE='23514'; END IF;
 IF TG_OP='UPDATE' AND (NEW.key<>OLD.key OR NEW.unit<>OLD.unit OR NEW.min_value<>OLD.min_value OR NEW.max_value<>OLD.max_value) THEN
   RAISE EXCEPTION 'only a setting''s value can change; bounds change by migration' USING ERRCODE='23514';
 END IF;
 NEW.updated_at := clock_timestamp();
 INSERT INTO public.ipn_settings_history(key,old_value,new_value)
 VALUES (NEW.key,CASE WHEN TG_OP='UPDATE' THEN OLD.value END,NEW.value);
 RETURN NEW;
END $f$;
CREATE TRIGGER ipn_settings_audit BEFORE INSERT OR UPDATE OR DELETE ON ipn_settings FOR EACH ROW EXECUTE FUNCTION ipn_settings_audit();
REVOKE ALL ON ipn_settings,ipn_settings_history FROM PUBLIC;
GRANT SELECT ON ipn_settings,ipn_settings_history TO ipn_app,ipn_recovery_reader;

CREATE FUNCTION ipn_setting(k text) RETURNS numeric
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE v numeric;
BEGIN
 SELECT value INTO v FROM public.ipn_settings WHERE key=k;
 IF v IS NULL THEN RAISE EXCEPTION 'unknown IPN setting %',k USING ERRCODE='22023'; END IF;
 RETURN v;
END $f$;
REVOKE ALL ON FUNCTION ipn_setting(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ipn_setting(text) TO ipn_app;

INSERT INTO ipn_settings(key,value,unit,min_value,max_value,description) VALUES
 ('payee_response_deadline_seconds',3,'seconds',1,60,'Time the receiving bank has to answer before a transfer moves to PENDING_INQUIRY. Funds stay reserved either way.'),
 ('debit_mandate_window_seconds',120,'seconds',10,900,'How long a bank''s signed debit instruction stays usable after admission. Older instructions fail as instruction_expired.'),
 ('dispatch_lease_seconds',15,'seconds',1,300,'How long a worker holds a queued message before another worker may retry it (clearing, customer review, CoP).'),
 ('authority_batch_size',64,'count',1,1000,'How many unverified messages the independent authority takes per poll.');

ALTER TABLE transfers ALTER COLUMN deadline SET DEFAULT
 (clock_timestamp() + public.ipn_setting('payee_response_deadline_seconds')*interval '1 second');

CREATE OR REPLACE FUNCTION require_debit_mandate() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE m public.debit_mandates;
BEGIN
 IF TG_OP='UPDATE' THEN
   IF NEW.source_request IS DISTINCT FROM OLD.source_request THEN
     RAISE EXCEPTION 'transfer mandate is immutable' USING ERRCODE='23514';
   END IF;
   RETURN NEW;
 END IF;
 IF NEW.source_request IS NOT NULL THEN
   SELECT * INTO m FROM public.debit_mandates WHERE participant=NEW.sender AND request_id=NEW.source_request;
 END IF;
 IF m.participant IS NULL OR m.receiver<>NEW.receiver OR m.amount<>NEW.amount
    OR (m.transfer_id IS NOT NULL AND m.transfer_id<>NEW.id) THEN
   RAISE EXCEPTION 'debit is not authorized by the sending participant' USING ERRCODE='P3402';
 END IF;
 IF clock_timestamp() > m.created_at + public.ipn_setting('debit_mandate_window_seconds')*interval '1 second' THEN
   RAISE EXCEPTION 'signed debit instruction expired; resubmit' USING ERRCODE='P3409';
 END IF;
 RETURN NEW;
END;
$f$;

CREATE OR REPLACE FUNCTION authority_pending() RETURNS TABLE(participant text,request_id uuid)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT a.participant,a.request_id FROM public.authenticated_requests a JOIN public.ingress_inbox i USING(participant,request_id)
 JOIN public.participants p ON p.id=a.participant AND p.status='ACTIVE'
 LEFT JOIN public.financial_authorizations f USING(participant,request_id)
 WHERE a.operation IN ('pacs.008','pacs.004','pacs.002','ipn.customer.review','ipn.transfer','ipn.decision') AND f.request_id IS NULL
 ORDER BY a.accepted_at,a.request_id LIMIT public.ipn_setting('authority_batch_size')::int;
END $$;

CREATE OR REPLACE FUNCTION claim_native_dispatch(actor text) RETURNS uuid
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 WITH candidate AS (
  SELECT a.request_id FROM public.authenticated_requests a
  JOIN public.ingress_inbox i USING(participant,request_id)
  JOIN public.participants p ON p.id=a.participant AND p.status='ACTIVE'
  LEFT JOIN public.iso_processing_results r USING(participant,request_id)
  LEFT JOIN public.native_dispatch_leases l USING(participant,request_id)
  WHERE a.participant=actor AND a.operation IN ('pacs.008','pacs.002','pacs.028','pacs.004')
    AND (a.operation='pacs.028' OR EXISTS(SELECT 1 FROM public.financial_authorizations f WHERE f.participant=a.participant AND f.request_id=a.request_id))
    AND r.request_id IS NULL AND (l.request_id IS NULL OR l.next_attempt<=clock_timestamp())
  ORDER BY a.accepted_at,a.request_id LIMIT 1
 )
 INSERT INTO public.native_dispatch_leases AS l(participant,request_id,next_attempt,attempts)
 SELECT actor,c.request_id,clock_timestamp()+public.ipn_setting('dispatch_lease_seconds')*interval '1 second',1 FROM candidate c
 ON CONFLICT(participant,request_id) DO UPDATE
 SET next_attempt=clock_timestamp()+public.ipn_setting('dispatch_lease_seconds')*interval '1 second',attempts=l.attempts+1
 WHERE l.next_attempt<=clock_timestamp()
 RETURNING request_id
$$;

CREATE OR REPLACE FUNCTION claim_customer_review(actor text) RETURNS uuid
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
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
$$;

CREATE OR REPLACE FUNCTION claim_verified_cop(actor text) RETURNS uuid
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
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
$$;
