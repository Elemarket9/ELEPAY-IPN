-- Partner (bank / EMI) access to claim lookup, redemption authorization, credit receipts and attempt status
-- over the existing participant gateway. The gateway only admits signed submissions; a separate claim gateway
-- authority process verifies the embedded evidence through the existing authority-only functions.
-- No money function, ledger table or new balance path is reachable from any of this.

INSERT INTO ipn_settings(key,value,unit,min_value,max_value,description) VALUES
 ('claim_institution_identity_verification',1,'count',0,1,
  'Set to 1 to accept claim identity checks signed by a bank or EMI under its own NIA identity-verification credential, for that institution''s own customers only. 0 accepts only independent identity providers.'),
 ('claim_gateway_lease_seconds',30,'seconds',5,600,
  'How long a claim gateway authority process holds partner submissions it took from the queue. A crashed process''s work, or work that hit a temporary failure, is retried after this.'),
 ('claim_submission_retention_seconds',2592000,'seconds',86400,315360000,
  'How long signed claim lookup and redemption bodies (which carry the protected Ghana Card identity tag) are kept after receipt. After this the erase job clears them; outcomes and the request trail stay for audit.');

-- An identity-verification credential may be operated by a participant that is itself onboarded to NIA's
-- verification platform (for example a bank or mobile money issuer). It stays a separate IVSP-… credential
-- with its own scheme-attested keys; it is never the institution's payment, ownership or discovery key.
-- Immutable like every other column of this table (immutable_credential).
ALTER TABLE claim_ivsp_keys ADD COLUMN operated_by text REFERENCES participants(id);

-- Same as V077, plus: an institution-operated identity credential is usable only while the setting allows it
-- and only for a redemption into that same institution.
CREATE OR REPLACE FUNCTION claim_redemption_context(cid uuid,receiver_id text,rkid text,provider_id text,pkid text)
RETURNS TABLE(platform text,platform_reference uuid,sponsor text,identity_key_version integer,identity_tag text,
 amount numeric,purpose text,expires_at timestamptz,intent_digest text,
 receiver_pq bytea,receiver_ec bytea,receiver_from timestamptz,receiver_until timestamptz,receiver_attestation text,
 provider_pq bytea,provider_ec bytea,provider_from timestamptz,provider_until timestamptz,provider_attestation text,
 checked_at timestamptz,max_age_seconds integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE debtor text; stamp timestamptz;
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 SELECT h.sponsor INTO debtor FROM public.id_claim_holds h WHERE h.claim_id=cid;
 IF NOT FOUND THEN RETURN; END IF;
 PERFORM public.gov_assert_open(debtor,receiver_id);
 PERFORM pg_advisory_xact_lock(hashtextextended('claim-hold:'||cid::text,730073));
 PERFORM 1 FROM public.participants p WHERE p.id IN (debtor,receiver_id) ORDER BY p.id FOR SHARE;
 IF EXISTS(SELECT 1 FROM public.participants p WHERE p.id IN (debtor,receiver_id) AND p.status<>'ACTIVE')
 OR EXISTS(SELECT 1 FROM public.participant_lifecycle l WHERE l.participant IN (debtor,receiver_id))
 OR EXISTS(SELECT 1 FROM public.id_claim_expirations e WHERE e.claim_id=cid)
 OR EXISTS(SELECT 1 FROM public.id_claim_conversions x WHERE x.claim_id=cid)
 OR EXISTS(SELECT 1 FROM public.id_claim_local_dispatch x WHERE x.claim_id=cid) THEN RETURN; END IF;
 PERFORM 1 FROM public.ipn_settings WHERE key='claim_institution_identity_verification' FOR SHARE;
 stamp:=clock_timestamp();
 RETURN QUERY SELECT i.platform,i.platform_reference,i.sponsor,i.identity_key_version,i.identity_tag,i.amount,i.purpose,i.expires_at,i.intent_digest,
 k.ml_dsa,k.ecdsa,k.valid_from,k.valid_until,at.attestation,v.ml_dsa,v.ecdsa,v.valid_from,v.valid_until,v.attestation,
 stamp,public.ipn_setting('claim_redemption_max_age_seconds')::integer
 FROM public.id_claim_intents i
 JOIN public.id_claim_holds h ON h.claim_id=i.claim_id AND h.sponsor=i.sponsor AND h.amount=i.amount
 JOIN public.claim_payout_keys rk ON rk.receiver=receiver_id AND rk.key_id=rkid
 JOIN public.participant_signing_keys k ON k.participant=rk.receiver AND k.key_id=rk.key_id
 JOIN public.participant_key_attestations at ON at.participant=k.participant AND at.key_id=k.key_id
 JOIN public.claim_ivsp_keys v ON v.provider=provider_id AND v.key_id=pkid
 WHERE i.claim_id=cid AND i.expires_at>stamp AND rk.disabled_at IS NULL AND k.revoked_at IS NULL AND v.revoked_at IS NULL
 AND (v.operated_by IS NULL OR (v.operated_by=receiver_id AND public.ipn_setting('claim_institution_identity_verification')=1))
 AND stamp>=greatest(k.valid_from,v.valid_from) AND stamp<least(k.valid_until,v.valid_until)
 FOR SHARE OF rk,k,at,v;
END $$;
REVOKE ALL ON FUNCTION claim_redemption_context(uuid,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_redemption_context(uuid,text,text,text,text) TO ipn_authority;

-- Same as V078 with the institution-operated credential rule (the operator must be the requesting institution).
CREATE OR REPLACE FUNCTION claim_discovery_context(actor text,kid text,provider_id text,pkid text)
RETURNS TABLE(bank_pq bytea,bank_ec bytea,bank_from timestamptz,bank_until timestamptz,bank_attestation text,
 provider_pq bytea,provider_ec bytea,provider_from timestamptz,provider_until timestamptz,provider_attestation text,
 checked_at timestamptz,max_age_seconds integer,page_limit integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE stamp timestamptz;
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 PERFORM public.gov_assert_open(actor,actor);
 PERFORM 1 FROM public.ipn_settings WHERE key IN ('claim_discovery_max_age_seconds','claim_discovery_page_size','claim_institution_identity_verification')
 ORDER BY key FOR SHARE;
 stamp:=clock_timestamp();
 RETURN QUERY SELECT k.ml_dsa,k.ecdsa,k.valid_from,k.valid_until,a.attestation,
 v.ml_dsa,v.ecdsa,v.valid_from,v.valid_until,v.attestation,stamp,public.ipn_setting('claim_discovery_max_age_seconds')::integer,public.ipn_setting('claim_discovery_page_size')::integer
 FROM public.claim_discovery_keys dk
 JOIN public.participants p ON p.id=dk.participant
 JOIN public.participant_signing_keys k ON k.participant=dk.participant AND k.key_id=dk.key_id
 JOIN public.participant_key_attestations a ON a.participant=k.participant AND a.key_id=k.key_id
 JOIN public.claim_ivsp_keys v ON v.provider=provider_id AND v.key_id=pkid
 WHERE dk.participant=actor AND dk.key_id=kid AND p.status='ACTIVE'
 AND NOT EXISTS(SELECT 1 FROM public.participant_lifecycle l WHERE l.participant=p.id)
 AND dk.disabled_at IS NULL AND k.revoked_at IS NULL AND v.revoked_at IS NULL
 AND (v.operated_by IS NULL OR (v.operated_by=actor AND public.ipn_setting('claim_institution_identity_verification')=1))
 AND stamp>=greatest(k.valid_from,v.valid_from) AND stamp<least(k.valid_until,v.valid_until)
 FOR SHARE OF p,dk,k,a,v;
END $$;
REVOKE ALL ON FUNCTION claim_discovery_context(text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_discovery_context(text,text,text,text) TO ipn_authority;

-- Lookup by claim reference: the signed request may name one claim. It is still answered only for the
-- biometrically verified person (same identity tag), so a reference alone reveals nothing. The page also
-- returns the intent digest the institution and identity provider must sign for a redemption attempt.
ALTER TABLE id_claim_discovery_audit ADD COLUMN only_claim uuid;
DROP FUNCTION claim_discovery_read(uuid,text,text,text,text,integer,text,uuid,text,text,uuid,uuid,bytea,bytea,bytea,bytea);
CREATE FUNCTION claim_discovery_read(rid uuid,actor text,kid text,provider_id text,pkid text,kv integer,tag text,after_id uuid,
 only_id uuid,biometric_stamp text,issued_stamp text,iref uuid,bref uuid,ipq bytea,iec bytea,bpq bytea,bec bytea)
RETURNS TABLE(claim_id uuid,platform text,amount numeric,purpose text,expires_at timestamptz,intent_digest text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE ctx record; bt timestamptz; st timestamptz; page_size integer;
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 SELECT * INTO ctx FROM public.claim_discovery_context(actor,kid,provider_id,pkid);
 IF NOT FOUND THEN RAISE EXCEPTION 'discovery unavailable' USING ERRCODE='P3501'; END IF;
 IF biometric_stamp IS NULL OR issued_stamp IS NULL OR biometric_stamp !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$'
 OR issued_stamp !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$'
 THEN RAISE EXCEPTION 'invalid discovery time' USING ERRCODE='22023'; END IF;
 IF only_id IS NOT NULL AND after_id IS NOT NULL THEN RAISE EXCEPTION 'single-claim lookup has no pages' USING ERRCODE='22023'; END IF;
 bt:=biometric_stamp::timestamptz; st:=issued_stamp::timestamptz;
 IF bt>st OR st>ctx.checked_at OR bt<ctx.checked_at-ctx.max_age_seconds*interval '1 second'
 OR st<ctx.checked_at-interval '30 seconds'
 OR st<greatest(ctx.bank_from,ctx.provider_from) OR st>=least(ctx.bank_until,ctx.provider_until)
 THEN RAISE EXCEPTION 'discovery evidence expired' USING ERRCODE='P3503'; END IF;
 INSERT INTO public.id_claim_discovery_audit(request_id,institution,key_id,provider,provider_key,identity_key_version,identity_tag,
 after_claim,biometric_at_exact,issued_at_exact,identity_reference,bank_reference,identity_pq,identity_ec,bank_pq,bank_ec,consumed_at,only_claim)
 VALUES(rid,actor,kid,provider_id,pkid,kv,tag,after_id,biometric_stamp,issued_stamp,iref,bref,ipq,iec,bpq,bec,ctx.checked_at,only_id);
 INSERT INTO public.id_claim_discovery_references VALUES(iref,rid,'IDENTITY_PROVIDER'),(bref,rid,'REQUESTING_INSTITUTION');
 page_size:=ctx.page_limit;
 RETURN QUERY SELECT i.claim_id,i.platform,i.amount,i.purpose,i.expires_at,i.intent_digest
 FROM public.id_claim_intents i
 JOIN public.id_claim_holds h ON h.claim_id=i.claim_id AND h.sponsor=i.sponsor AND h.amount=i.amount
 JOIN public.participants p ON p.id=i.sponsor AND p.status='ACTIVE'
 WHERE i.identity_key_version=kv AND i.identity_tag=tag AND i.expires_at>ctx.checked_at
 AND (after_id IS NULL OR i.claim_id>after_id)
 AND (only_id IS NULL OR i.claim_id=only_id)
 AND NOT EXISTS(SELECT 1 FROM public.participant_lifecycle l WHERE l.participant=i.sponsor)
 AND NOT EXISTS(SELECT 1 FROM public.governance_controls g WHERE g.scope=i.sponsor AND g.paused)
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_expirations e WHERE e.claim_id=i.claim_id)
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_conversions x WHERE x.claim_id=i.claim_id)
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_local_dispatch x WHERE x.claim_id=i.claim_id)
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_redemption_authorizations a WHERE a.claim_id=i.claim_id AND a.usable_until>ctx.checked_at)
 ORDER BY i.claim_id LIMIT page_size+1;
END $$;
REVOKE ALL ON FUNCTION claim_discovery_read(uuid,text,text,text,text,integer,text,uuid,uuid,text,text,uuid,uuid,bytea,bytea,bytea,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_discovery_read(uuid,text,text,text,text,integer,text,uuid,uuid,text,text,uuid,uuid,bytea,bytea,bytea,bytea) TO ipn_authority;

-- Wire contract: three submissions and two reads.
ALTER TABLE authenticated_requests DROP CONSTRAINT native_operation_allowlist;
ALTER TABLE authenticated_requests ADD CONSTRAINT native_operation_allowlist CHECK(operation IN
 ('pacs.008','pacs.002','pacs.028','pacs.004','camt.056','camt.029','pain.013','pain.014','ipn.status','ipn.events',
 'ipn.delivery','ipn.directory','ipn.directory.list','ipn.cop.request','ipn.cop.pending','ipn.cop.answer','ipn.cop.status','ipn.liquidity','ipn.finality',
 'ipn.customer.alerts','ipn.customer.review','ipn.customer.review.status','ipn.transfer','ipn.decision','ipn.settlement.proof',
 'ipn.liquidity.alerts','ipn.claim.local.dispatch','ipn.claim.lookup','ipn.claim.redeem','ipn.claim.credit.submit','ipn.claim.result','ipn.claim.status'));

CREATE OR REPLACE FUNCTION production_inbox_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF public.ipn_network_id() IS NOT NULL THEN
   PERFORM public.gov_read_committed();
   PERFORM pg_advisory_xact_lock_shared(140014,1);
   IF pg_is_in_recovery() OR NOT EXISTS(SELECT 1 FROM public.recovery_state WHERE singleton AND NOT recovering)
   THEN RAISE EXCEPTION 'recovery fence active' USING ERRCODE='P3001'; END IF;
   IF NEW.operation NOT IN (
    'pacs.008','pacs.002','pacs.028','pacs.004','ipn.status','ipn.events','ipn.delivery',
    'ipn.directory','ipn.directory.list','ipn.cop.request','ipn.cop.pending','ipn.cop.answer',
    'ipn.cop.status','ipn.liquidity','ipn.finality','ipn.settlement.proof',
    'ipn.customer.alerts','ipn.customer.review','ipn.customer.review.status','ipn.liquidity.alerts','ipn.claim.local.dispatch',
    'ipn.claim.lookup','ipn.claim.redeem','ipn.claim.credit.submit','ipn.claim.result','ipn.claim.status')
   THEN RAISE EXCEPTION 'operation outside production wire contract' USING ERRCODE='23514'; END IF;
 END IF;
 RETURN NEW;
END $$;

-- Admitted claim submissions wait here for the claim gateway authority; financial messages never enter.
CREATE TABLE claim_gateway_queue(
 participant text NOT NULL,
 request_id uuid NOT NULL,
 operation text NOT NULL CHECK(operation IN ('ipn.claim.lookup','ipn.claim.redeem','ipn.claim.credit.submit')),
 accepted_at timestamptz NOT NULL,
 claimed_until timestamptz,
 PRIMARY KEY(participant,request_id),
 FOREIGN KEY(participant,request_id) REFERENCES ingress_inbox(participant,request_id)
);
CREATE INDEX claim_gateway_queue_order ON claim_gateway_queue(accepted_at,participant,request_id);
-- One immutable outcome per submission, kept as the exact compact JSON the partner reads. Results hold claim IDs, amounts, purposes and digests only:
-- no Ghana Card number, identity tag, account token or proof material.
CREATE TABLE claim_gateway_results(
 participant text NOT NULL,
 request_id uuid NOT NULL,
 operation text NOT NULL CHECK(operation IN ('ipn.claim.lookup','ipn.claim.redeem','ipn.claim.credit.submit')),
 outcome text NOT NULL CHECK(outcome IN ('COMPLETED','REJECTED')),
 error_code text CHECK(error_code ~ '^[a-z_]{1,40}$'),
 result text CHECK(result IS NULL OR jsonb_typeof(result::jsonb)='object'),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(participant,request_id),
 FOREIGN KEY(participant,request_id) REFERENCES ingress_inbox(participant,request_id),
 CHECK((outcome='COMPLETED' AND error_code IS NULL AND result IS NOT NULL) OR (outcome='REJECTED' AND error_code IS NOT NULL AND result IS NULL)),
 CHECK(result IS NULL OR octet_length(result)<=65536)
);
CREATE TRIGGER claim_gateway_results_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON claim_gateway_results
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
REVOKE ALL ON claim_gateway_queue,claim_gateway_results FROM PUBLIC,ipn_app,ipn_gateway,ipn_claim_intake,ipn_authority;
GRANT SELECT ON claim_gateway_queue,claim_gateway_results TO ipn_recovery_reader;

CREATE FUNCTION claim_gateway_enqueue() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 INSERT INTO public.claim_gateway_queue(participant,request_id,operation,accepted_at)
 SELECT a.participant,a.request_id,a.operation,a.accepted_at FROM public.authenticated_requests a
 WHERE a.participant=NEW.participant AND a.request_id=NEW.request_id
   AND a.operation IN ('ipn.claim.lookup','ipn.claim.redeem','ipn.claim.credit.submit')
 ON CONFLICT DO NOTHING;
 RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION claim_gateway_enqueue() FROM PUBLIC;
CREATE TRIGGER claim_gateway_enqueue AFTER INSERT ON ingress_inbox FOR EACH ROW EXECUTE FUNCTION claim_gateway_enqueue();

-- Oldest first, leased so two authority processes never verify the same submission at once.
CREATE FUNCTION claim_gateway_pending(lim integer) RETURNS TABLE(participant text,request_id uuid,operation text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE lease interval:=public.ipn_setting('claim_gateway_lease_seconds')*interval '1 second';
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 IF lim IS NULL OR lim NOT BETWEEN 1 AND 100 THEN RAISE EXCEPTION 'claim gateway page' USING ERRCODE='22023'; END IF;
 RETURN QUERY
 WITH candidates AS (
   -- Fair: each participant's oldest first, participants interleaved, so one busy institution cannot starve others.
   SELECT r.participant,r.request_id,r.operation,r.accepted_at FROM (
     SELECT q.participant,q.request_id,q.operation,q.accepted_at,
            row_number() OVER (PARTITION BY q.participant ORDER BY q.accepted_at,q.request_id) AS priority
     FROM public.claim_gateway_queue q JOIN public.participants p ON p.id=q.participant AND p.status='ACTIVE'
     WHERE q.claimed_until IS NULL OR q.claimed_until<clock_timestamp()) r
   ORDER BY r.priority,r.accepted_at,r.participant,r.request_id LIMIT lim),
 claimed AS (
   UPDATE public.claim_gateway_queue q SET claimed_until=clock_timestamp()+lease
   FROM candidates c WHERE q.participant=c.participant AND q.request_id=c.request_id
     AND (q.claimed_until IS NULL OR q.claimed_until<clock_timestamp())
   RETURNING q.participant,q.request_id,q.operation,q.accepted_at)
 SELECT k.participant,k.request_id,k.operation FROM claimed k ORDER BY k.accepted_at,k.participant,k.request_id;
END $$;
REVOKE ALL ON FUNCTION claim_gateway_pending(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_gateway_pending(integer) TO ipn_authority;

CREATE FUNCTION claim_gateway_record(actor text,req uuid,verdict text,code text,body text) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE op text;
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 SELECT q.operation INTO op FROM public.claim_gateway_queue q WHERE q.participant=actor AND q.request_id=req FOR UPDATE;
 IF NOT FOUND THEN
   -- Another process already recorded it: accept only the identical outcome.
   IF EXISTS(SELECT 1 FROM public.claim_gateway_results r WHERE r.participant=actor AND r.request_id=req
     AND r.outcome=verdict AND r.error_code IS NOT DISTINCT FROM code AND r.result IS NOT DISTINCT FROM body) THEN RETURN; END IF;
   RAISE EXCEPTION 'claim submission not queued' USING ERRCODE='P3501';
 END IF;
 INSERT INTO public.claim_gateway_results(participant,request_id,operation,outcome,error_code,result)
 VALUES(actor,req,op,verdict,code,body);
 DELETE FROM public.claim_gateway_queue WHERE participant=actor AND request_id=req;
END $$;
REVOKE ALL ON FUNCTION claim_gateway_record(text,uuid,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_gateway_record(text,uuid,text,text,text) TO ipn_authority;

CREATE FUNCTION claim_gateway_release(actor text,req uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 UPDATE public.claim_gateway_queue SET claimed_until=NULL WHERE participant=actor AND request_id=req;
END $$;
REVOKE ALL ON FUNCTION claim_gateway_release(text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_gateway_release(text,uuid) TO ipn_authority;

CREATE FUNCTION claim_gateway_backlog() RETURNS bigint
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT CASE WHEN public.authority_role_ok() THEN (SELECT count(*) FROM public.claim_gateway_queue) END
$$;
REVOKE ALL ON FUNCTION claim_gateway_backlog() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_gateway_backlog() TO ipn_authority;

-- The submitting participant reads its own outcome; QUEUED while waiting.
CREATE FUNCTION gateway_claim_result(actor text,req uuid)
RETURNS TABLE(operation text,outcome text,error_code text,result text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF public.gateway_bound_actor() IS DISTINCT FROM actor THEN RAISE EXCEPTION 'participant scope rejected' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT r.operation,r.outcome,r.error_code,r.result FROM public.claim_gateway_results r
 WHERE r.participant=actor AND r.request_id=req;
 IF FOUND THEN RETURN; END IF;
 RETURN QUERY SELECT q.operation,'QUEUED'::text,NULL::text,NULL::text FROM public.claim_gateway_queue q
 WHERE q.participant=actor AND q.request_id=req;
END $$;
REVOKE ALL ON FUNCTION gateway_claim_result(text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION gateway_claim_result(text,uuid) TO ipn_gateway;

-- Attempt status for the receiving institution or the funding sponsor. Read-only; never a payment instruction.
-- PAID only once the receiving institution's customer-ledger credit receipt has been independently verified.
CREATE FUNCTION gateway_claim_status(actor text,aid uuid)
RETURNS TABLE(claim_id uuid,receiver text,amount numeric,route text,state text,usable_until timestamptz,paid_at timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF public.gateway_bound_actor() IS DISTINCT FROM actor THEN RAISE EXCEPTION 'participant scope rejected' USING ERRCODE='42501'; END IF;
 RETURN QUERY
 SELECT a.claim_id,a.receiver,h.amount,
  CASE WHEN a.receiver=h.sponsor THEN 'LOCAL' ELSE 'INTERBANK' END,
  CASE
   WHEN lr.claim_id IS NOT NULL OR cr.claim_id IS NOT NULL THEN 'PAID'
   WHEN x.claim_id IS NOT NULL AND t.state='REJECTED' THEN 'RETURNED'
   WHEN x.claim_id IS NOT NULL OR d.claim_id IS NOT NULL THEN 'PROCESSING'
   WHEN e.claim_id IS NOT NULL THEN 'EXPIRED'
   WHEN a.usable_until>clock_timestamp() THEN 'AUTHORIZED'
   ELSE 'AUTHORIZATION_EXPIRED' END,
  a.usable_until,coalesce(lr.credited_at,cr.credited_at)
 FROM public.id_claim_redemption_authorizations a
 JOIN public.id_claim_holds h ON h.claim_id=a.claim_id
 LEFT JOIN public.id_claim_conversions x ON x.claim_id=a.claim_id AND x.attempt_id=a.attempt_id
 LEFT JOIN public.transfers t ON t.id=x.attempt_id
 LEFT JOIN public.id_claim_credit_receipts cr ON cr.claim_id=a.claim_id AND cr.attempt_id=a.attempt_id
 LEFT JOIN public.id_claim_local_dispatch d ON d.claim_id=a.claim_id AND d.attempt_id=a.attempt_id
 LEFT JOIN public.id_claim_local_receipts lr ON lr.claim_id=a.claim_id AND lr.attempt_id=a.attempt_id
 LEFT JOIN public.id_claim_expirations e ON e.claim_id=a.claim_id
 WHERE a.attempt_id=aid AND (a.receiver=actor OR h.sponsor=actor);
END $$;
REVOKE ALL ON FUNCTION gateway_claim_status(text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION gateway_claim_status(text,uuid) TO ipn_gateway;

-- Personal data (V043 rule): processed claim lookup and redemption bodies are erased after retention.
CREATE OR REPLACE FUNCTION personal_data_erase_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF coalesce(current_setting('ipn.personal_data_erase',true),'')<>'on' THEN
   RAISE EXCEPTION 'append-only table' USING ERRCODE='55000';
 END IF;
 IF TG_TABLE_NAME='native_cop_queries' THEN
   IF OLD.erased_at IS NOT NULL OR NEW.erased_at IS NULL OR NEW.account IS NOT NULL
      OR (NEW.lookup_id,NEW.requester,NEW.recipient,NEW.request_id,NEW.created_at,NEW.expires_at)
         IS DISTINCT FROM (OLD.lookup_id,OLD.requester,OLD.recipient,OLD.request_id,OLD.created_at,OLD.expires_at)
   THEN RAISE EXCEPTION 'erase may only clear the account number' USING ERRCODE='55000'; END IF;
 ELSIF TG_TABLE_NAME='native_cop_answers' THEN
   IF OLD.erased_at IS NOT NULL OR NEW.erased_at IS NULL OR NEW.name IS NOT NULL
      OR (NEW.lookup_id,NEW.responder,NEW.request_id,NEW.outcome,NEW.answered_at)
         IS DISTINCT FROM (OLD.lookup_id,OLD.responder,OLD.request_id,OLD.outcome,OLD.answered_at)
   THEN RAISE EXCEPTION 'erase may only clear the account name' USING ERRCODE='55000'; END IF;
 ELSIF TG_TABLE_NAME='customer_payment_observations' THEN
   IF OLD.identity_subject IS NULL OR NEW.identity_subject IS NOT NULL OR NEW.identity_provider IS NOT NULL
      OR (NEW.transfer,NEW.sender,NEW.receiver,NEW.payer_token,NEW.payee_token,NEW.amount,NEW.observed_at,NEW.channel,NEW.payee_added_at,NEW.verification_ref,NEW.verified_at,NEW.source_request)
         IS DISTINCT FROM (OLD.transfer,OLD.sender,OLD.receiver,OLD.payer_token,OLD.payee_token,OLD.amount,OLD.observed_at,OLD.channel,OLD.payee_added_at,OLD.verification_ref,OLD.verified_at,OLD.source_request)
   THEN RAISE EXCEPTION 'erase may only clear the branch identity pseudonym' USING ERRCODE='55000'; END IF;
 ELSIF TG_TABLE_NAME='ingress_inbox' THEN
   IF NEW.body IS DISTINCT FROM convert_to('ERASED','UTF8')
      OR (NEW.participant,NEW.request_id,NEW.pq_signature,NEW.ec_signature)
         IS DISTINCT FROM (OLD.participant,OLD.request_id,OLD.pq_signature,OLD.ec_signature)
      OR NOT EXISTS(SELECT 1 FROM public.authenticated_requests a WHERE a.participant=OLD.participant
                    AND a.request_id=OLD.request_id AND a.operation IN ('ipn.cop.request','ipn.cop.answer','ipn.claim.lookup','ipn.claim.redeem'))
      -- A claim submission is erased only after the claim gateway authority has recorded its outcome.
      OR EXISTS(SELECT 1 FROM public.claim_gateway_queue q WHERE q.participant=OLD.participant AND q.request_id=OLD.request_id)
   THEN RAISE EXCEPTION 'erase may only clear a name enquiry or processed claim submission body' USING ERRCODE='55000'; END IF;
 END IF;
 RETURN NEW;
END $$;


CREATE OR REPLACE FUNCTION ipn_erase_expired_personal_data() RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE cutoff timestamptz:=clock_timestamp()-public.ipn_setting('name_enquiry_retention_seconds')*interval '1 second';
 ids uuid[]; n integer; orphans integer;
BEGIN
 PERFORM set_config('ipn.personal_data_erase','on',true);
 SELECT array_agg(lookup_id) INTO ids FROM (
   SELECT q.lookup_id FROM public.native_cop_queries q
   WHERE q.erased_at IS NULL AND q.created_at<cutoff
   ORDER BY q.created_at LIMIT public.ipn_setting('personal_data_erase_batch')::integer FOR UPDATE SKIP LOCKED) d;
 n:=coalesce(cardinality(ids),0);
 IF n>0 THEN
   UPDATE public.ingress_inbox i SET body=convert_to('ERASED','UTF8')
    FROM public.native_cop_queries q WHERE q.lookup_id=ANY(ids) AND i.participant=q.requester AND i.request_id=q.request_id;
   UPDATE public.ingress_inbox i SET body=convert_to('ERASED','UTF8')
    FROM public.native_cop_answers a WHERE a.lookup_id=ANY(ids) AND i.participant=a.responder AND i.request_id=a.request_id
    AND i.body IS DISTINCT FROM convert_to('ERASED','UTF8');
   UPDATE public.native_cop_answers SET name=NULL,erased_at=clock_timestamp() WHERE lookup_id=ANY(ids);
   UPDATE public.native_cop_queries SET account=NULL,erased_at=clock_timestamp() WHERE lookup_id=ANY(ids);
   INSERT INTO public.personal_data_erasures(cutoff,lookups) VALUES(cutoff,n);
 END IF;
 -- Name enquiry bodies with no lookup behind them (denied requests, refused or conflicting answers) go too.
 WITH due AS (
   SELECT i.participant,i.request_id FROM public.authenticated_requests a JOIN public.ingress_inbox i USING(participant,request_id)
   WHERE a.operation IN ('ipn.cop.request','ipn.cop.answer') AND a.accepted_at<cutoff
     AND i.body IS DISTINCT FROM convert_to('ERASED','UTF8')
   LIMIT public.ipn_setting('personal_data_erase_batch')::integer)
 UPDATE public.ingress_inbox i SET body=convert_to('ERASED','UTF8') FROM due
  WHERE i.participant=due.participant AND i.request_id=due.request_id;
 GET DIAGNOSTICS orphans=ROW_COUNT;
 IF orphans>0 THEN INSERT INTO public.personal_data_erasures(cutoff,lookups) VALUES(cutoff,0); END IF;
 n:=n+orphans;
 -- Branch identity pseudonyms on payment observations go after branch_identity_retention_seconds.
 WITH due AS (
   SELECT o.transfer FROM public.customer_payment_observations o
   WHERE o.identity_subject IS NOT NULL
     AND o.observed_at<clock_timestamp()-public.ipn_setting('branch_identity_retention_seconds')*interval '1 second'
   ORDER BY o.observed_at LIMIT public.ipn_setting('personal_data_erase_batch')::integer FOR UPDATE SKIP LOCKED)
 UPDATE public.customer_payment_observations o SET identity_subject=NULL,identity_provider=NULL FROM due WHERE o.transfer=due.transfer;
 GET DIAGNOSTICS orphans=ROW_COUNT;
 n:=n+orphans;
 -- Claim lookup and redemption submissions carry the protected Ghana Card identity tag (and the account digest):
 -- erase the signed body once processed and older than claim_submission_retention_seconds. The outcome and
 -- who submitted what, when, stay for audit.
 WITH due AS (
   SELECT i.participant,i.request_id FROM public.authenticated_requests a JOIN public.ingress_inbox i USING(participant,request_id)
   WHERE a.operation IN ('ipn.claim.lookup','ipn.claim.redeem')
     AND a.accepted_at<clock_timestamp()-public.ipn_setting('claim_submission_retention_seconds')*interval '1 second'
     AND i.body IS DISTINCT FROM convert_to('ERASED','UTF8')
     AND NOT EXISTS(SELECT 1 FROM public.claim_gateway_queue q WHERE q.participant=i.participant AND q.request_id=i.request_id)
   LIMIT public.ipn_setting('personal_data_erase_batch')::integer)
 UPDATE public.ingress_inbox i SET body=convert_to('ERASED','UTF8') FROM due
  WHERE i.participant=due.participant AND i.request_id=due.request_id;
 GET DIAGNOSTICS orphans=ROW_COUNT;
 n:=n+orphans;
 PERFORM set_config('ipn.personal_data_erase','off',true);
 RETURN n;
END $$;

