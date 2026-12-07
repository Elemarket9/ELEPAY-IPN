-- Definitive non-credit is not a timeout. The institution must atomically close the attempt
-- against all future postings and independently reconcile its ledger. No balance release in this migration.
CREATE TABLE claim_local_noncredit_keys(
 receiver text NOT NULL,key_id text NOT NULL,
 purpose text NOT NULL CHECK(purpose IN ('POSTING_CONTROL','INDEPENDENT_RECONCILIATION')),
 disabled_at timestamptz,
 PRIMARY KEY(receiver,key_id),
 FOREIGN KEY(receiver,key_id) REFERENCES participant_signing_keys(participant,key_id)
);
CREATE FUNCTION claim_noncredit_key_identity() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF (NEW.receiver,NEW.key_id,NEW.purpose) IS DISTINCT FROM (OLD.receiver,OLD.key_id,OLD.purpose)
 OR (OLD.disabled_at IS NOT NULL AND NEW.disabled_at IS DISTINCT FROM OLD.disabled_at)
 THEN RAISE EXCEPTION 'noncredit key identity immutable' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION claim_noncredit_key_identity() FROM PUBLIC;
CREATE TRIGGER noncredit_key_immutable BEFORE UPDATE ON claim_local_noncredit_keys FOR EACH ROW EXECUTE FUNCTION claim_noncredit_key_identity();
CREATE TRIGGER noncredit_key_no_delete BEFORE DELETE OR TRUNCATE ON claim_local_noncredit_keys FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();

CREATE TABLE id_claim_local_noncredit(
 claim_id uuid PRIMARY KEY REFERENCES id_claim_local_dispatch(claim_id),
 attempt_id uuid NOT NULL UNIQUE REFERENCES id_claim_local_dispatch(attempt_id),
 receiver text NOT NULL,control_key text NOT NULL,reconcile_key text NOT NULL CHECK(control_key<>reconcile_key),
 closure_reference uuid NOT NULL,control_reference uuid NOT NULL UNIQUE,reconcile_reference uuid NOT NULL UNIQUE CHECK(control_reference<>reconcile_reference),
 intent_digest text NOT NULL CHECK(intent_digest ~ '^[0-9a-f]{64}$'),
 account_digest text NOT NULL CHECK(account_digest ~ '^[0-9a-f]{64}$'),
 amount numeric(20,4) NOT NULL CHECK(amount>0),
 closed_at timestamptz NOT NULL,closed_exact text NOT NULL,
 signed_at timestamptz NOT NULL,signed_exact text NOT NULL,
 control_pq bytea NOT NULL CHECK(octet_length(control_pq)=3309),
 control_ec bytea NOT NULL CHECK(octet_length(control_ec) BETWEEN 8 AND 72),
 reconcile_pq bytea NOT NULL CHECK(octet_length(reconcile_pq)=3309),
 reconcile_ec bytea NOT NULL CHECK(octet_length(reconcile_ec) BETWEEN 8 AND 72),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 FOREIGN KEY(receiver,control_key) REFERENCES claim_local_noncredit_keys(receiver,key_id),
 FOREIGN KEY(receiver,reconcile_key) REFERENCES claim_local_noncredit_keys(receiver,key_id),
 UNIQUE(receiver,closure_reference),CHECK(closed_at<=signed_at AND signed_at<=recorded_at)
);
CREATE TABLE id_claim_local_noncredit_refs(
 reference uuid PRIMARY KEY,claim_id uuid NOT NULL REFERENCES id_claim_local_noncredit(claim_id),
 purpose text NOT NULL CHECK(purpose IN ('POSTING_CONTROL','INDEPENDENT_RECONCILIATION')),
 UNIQUE(claim_id,purpose)
);
REVOKE ALL ON claim_local_noncredit_keys,id_claim_local_noncredit,id_claim_local_noncredit_refs FROM PUBLIC,ipn_app,ipn_authority,ipn_gateway,ipn_claim_intake,ipn_claim_webhook;
GRANT SELECT ON claim_local_noncredit_keys,id_claim_local_noncredit,id_claim_local_noncredit_refs TO ipn_recovery_reader;
CREATE TRIGGER noncredit_evidence_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON id_claim_local_noncredit FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE TRIGGER noncredit_refs_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON id_claim_local_noncredit_refs FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();

CREATE FUNCTION claim_local_noncredit_context(cid uuid,aid uuid,actor text,ckid text,rkid text)
RETURNS TABLE(intent_digest text,account_digest text,amount numeric,dispatched_at timestamptz,
 control_pq bytea,control_ec bytea,control_from timestamptz,control_until timestamptz,control_attestation text,
 reconcile_pq bytea,reconcile_ec bytea,reconcile_from timestamptz,reconcile_until timestamptz,reconcile_attestation text,checked_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE stamp timestamptz;
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 PERFORM pg_advisory_xact_lock_shared(140014,1);
 IF pg_is_in_recovery() OR NOT EXISTS(SELECT 1 FROM public.recovery_state WHERE singleton AND NOT recovering)
 THEN RAISE EXCEPTION 'recovery fence active' USING ERRCODE='P3001'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('claim-hold:'||cid::text,730073));
 stamp:=clock_timestamp();
 RETURN QUERY SELECT a.intent_digest,a.account_digest,h.amount,d.dispatched_at,
 c.ml_dsa,c.ecdsa,c.valid_from,c.valid_until,ca.attestation,r.ml_dsa,r.ecdsa,r.valid_from,r.valid_until,ra.attestation,stamp
 FROM public.id_claim_local_dispatch d
 JOIN public.id_claim_redemption_authorizations a ON a.attempt_id=d.attempt_id AND a.claim_id=d.claim_id
 JOIN public.id_claim_holds h ON h.claim_id=d.claim_id AND h.sponsor=a.receiver
 JOIN public.claim_local_noncredit_keys ck ON ck.receiver=actor AND ck.key_id=ckid AND ck.purpose='POSTING_CONTROL'
 JOIN public.claim_local_noncredit_keys rk ON rk.receiver=actor AND rk.key_id=rkid AND rk.purpose='INDEPENDENT_RECONCILIATION'
 JOIN public.participant_signing_keys c ON c.participant=ck.receiver AND c.key_id=ck.key_id
 JOIN public.participant_signing_keys r ON r.participant=rk.receiver AND r.key_id=rk.key_id
 JOIN public.participant_key_attestations ca ON ca.participant=c.participant AND ca.key_id=c.key_id
 JOIN public.participant_key_attestations ra ON ra.participant=r.participant AND ra.key_id=r.key_id
 WHERE d.claim_id=cid AND d.attempt_id=aid AND h.sponsor=actor AND ck.disabled_at IS NULL AND rk.disabled_at IS NULL
 AND c.revoked_at IS NULL AND r.revoked_at IS NULL AND c.ml_dsa<>r.ml_dsa AND c.ecdsa<>r.ecdsa
 AND stamp>=greatest(c.valid_from,r.valid_from) AND stamp<least(c.valid_until,r.valid_until)
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_local_receipts x WHERE x.claim_id=cid)
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_local_releases x WHERE x.claim_id=cid)
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_expirations x WHERE x.claim_id=cid)
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_conversions x WHERE x.claim_id=cid)
 FOR SHARE OF ck,rk,c,r,ca,ra;
END $$;
REVOKE ALL ON FUNCTION claim_local_noncredit_context(uuid,uuid,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_local_noncredit_context(uuid,uuid,text,text,text) TO ipn_authority;

CREATE FUNCTION claim_local_noncredit_record(cid uuid,aid uuid,actor text,ckid text,rkid text,closure uuid,cr uuid,rr uuid,
 digest text,account_hash text,amt numeric,closed_stamp text,sign_stamp text,cpq bytea,cec bytea,rpq bytea,rec bytea)
RETURNS uuid LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE ctx record;ct timestamptz;st timestamptz;prior public.id_claim_local_noncredit%ROWTYPE;
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 SELECT * INTO ctx FROM public.claim_local_noncredit_context(cid,aid,actor,ckid,rkid);
 IF NOT FOUND OR (ctx.intent_digest,ctx.account_digest,ctx.amount) IS DISTINCT FROM (digest,account_hash,amt)
 THEN RAISE EXCEPTION 'local noncredit terms unavailable' USING ERRCODE='P3501'; END IF;
 IF closed_stamp IS NULL OR sign_stamp IS NULL OR closed_stamp !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$'
 OR sign_stamp !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$'
 THEN RAISE EXCEPTION 'invalid noncredit timestamps' USING ERRCODE='22023'; END IF;
 ct:=closed_stamp::timestamptz;st:=sign_stamp::timestamptz;
 IF ct<ctx.dispatched_at OR ct>st OR st>ctx.checked_at OR st<ctx.checked_at-interval '30 seconds'
 OR st<greatest(ctx.control_from,ctx.reconcile_from) OR st>=least(ctx.control_until,ctx.reconcile_until)
 THEN RAISE EXCEPTION 'stale or invalid noncredit evidence' USING ERRCODE='P3503'; END IF;
 SELECT * INTO prior FROM public.id_claim_local_noncredit WHERE claim_id=cid;
 IF FOUND THEN
  IF (prior.attempt_id,prior.receiver,prior.closure_reference,prior.intent_digest,prior.account_digest,prior.amount,prior.closed_exact)
  IS DISTINCT FROM (aid,actor,closure,digest,account_hash,amt,closed_stamp)
  THEN RAISE EXCEPTION 'conflicting noncredit closure' USING ERRCODE='23505'; END IF;
  RETURN prior.closure_reference;
 END IF;
 INSERT INTO public.id_claim_local_noncredit(claim_id,attempt_id,receiver,control_key,reconcile_key,closure_reference,control_reference,reconcile_reference,
 intent_digest,account_digest,amount,closed_at,closed_exact,signed_at,signed_exact,control_pq,control_ec,reconcile_pq,reconcile_ec)
 VALUES(cid,aid,actor,ckid,rkid,closure,cr,rr,digest,account_hash,amt,ct,closed_stamp,st,sign_stamp,cpq,cec,rpq,rec);
 INSERT INTO public.id_claim_local_noncredit_refs VALUES(cr,cid,'POSTING_CONTROL'),(rr,cid,'INDEPENDENT_RECONCILIATION');
 RETURN closure;
END $$;
REVOKE ALL ON FUNCTION claim_local_noncredit_record(uuid,uuid,text,text,text,uuid,uuid,uuid,text,text,numeric,text,text,bytea,bytea,bytea,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_local_noncredit_record(uuid,uuid,text,text,text,uuid,uuid,uuid,text,text,numeric,text,text,bytea,bytea,bytea,bytea) TO ipn_authority;

CREATE OR REPLACE FUNCTION claim_local_credit_context(cid uuid,aid uuid,actor text,kid text)
RETURNS TABLE(intent_digest text,account_digest text,amount numeric,dispatched_at timestamptz,
 ml_dsa bytea,ecdsa bytea,valid_from timestamptz,valid_until timestamptz,attestation text,checked_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE stamp timestamptz;
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 PERFORM pg_advisory_xact_lock_shared(140014,1);
 IF pg_is_in_recovery() OR NOT EXISTS(SELECT 1 FROM public.recovery_state WHERE singleton AND NOT recovering)
 THEN RAISE EXCEPTION 'recovery fence active' USING ERRCODE='P3001'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('claim-hold:'||cid::text,730073));
 stamp:=clock_timestamp();
 RETURN QUERY SELECT a.intent_digest,a.account_digest,h.amount,d.dispatched_at,k.ml_dsa,k.ecdsa,k.valid_from,k.valid_until,at.attestation,stamp
 FROM public.id_claim_local_dispatch d
 JOIN public.id_claim_redemption_authorizations a ON a.attempt_id=d.attempt_id AND a.claim_id=d.claim_id
 JOIN public.id_claim_holds h ON h.claim_id=d.claim_id AND h.sponsor=a.receiver
 JOIN public.claim_credit_keys ck ON ck.receiver=actor AND ck.key_id=kid
 JOIN public.participant_signing_keys k ON k.participant=ck.receiver AND k.key_id=ck.key_id
 JOIN public.participant_key_attestations at ON at.participant=k.participant AND at.key_id=k.key_id
 WHERE d.claim_id=cid AND d.attempt_id=aid AND h.sponsor=actor AND ck.disabled_at IS NULL AND k.revoked_at IS NULL
 AND stamp>=k.valid_from AND stamp<k.valid_until
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_local_noncredit WHERE claim_id=cid)
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_expirations e WHERE e.claim_id=cid)
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_conversions x WHERE x.claim_id=cid)
 FOR SHARE OF ck,k,at;
END $$;
REVOKE ALL ON FUNCTION claim_local_credit_context(uuid,uuid,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_local_credit_context(uuid,uuid,text,text) TO ipn_authority;


CREATE OR REPLACE FUNCTION gateway_claim_local_dispatch(actor text,aid uuid)
RETURNS TABLE(claim_id uuid,attempt_id uuid,receiver text,amount numeric,intent_digest text,account_digest text,
 identity_reference uuid,ownership_reference uuid,dispatched_at timestamptz,post_until timestamptz,state text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE cid uuid;stamp timestamptz;
BEGIN
 IF public.gateway_bound_actor() IS DISTINCT FROM actor THEN RAISE EXCEPTION 'participant scope rejected' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 PERFORM public.gov_assert_open(actor,actor);
 SELECT d.claim_id INTO cid FROM public.id_claim_local_dispatch d
 JOIN public.id_claim_holds h ON h.claim_id=d.claim_id
 JOIN public.id_claim_redemption_authorizations a ON a.attempt_id=d.attempt_id AND a.claim_id=d.claim_id
 WHERE d.attempt_id=aid AND h.sponsor=actor AND a.receiver=actor;
 IF NOT FOUND THEN RETURN; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('claim-hold:'||cid::text,730073));
 stamp:=clock_timestamp();
 RETURN QUERY SELECT d.claim_id,d.attempt_id,a.receiver,h.amount,a.intent_digest,a.account_digest,
 a.identity_reference,a.ownership_reference,d.dispatched_at,
 CASE WHEN n.claim_id IS NULL AND r.claim_id IS NULL AND l.claim_id IS NULL AND k.revoked_at IS NULL AND v.revoked_at IS NULL
 AND rk.disabled_at IS NULL AND stamp>=greatest(k.valid_from,v.valid_from)
 AND stamp<least(a.usable_until,i.expires_at,k.valid_until,v.valid_until,
 a.identity_issued::timestamptz+public.ipn_setting('claim_redemption_max_age_seconds')*interval '1 second',
 a.ownership_issued::timestamptz+public.ipn_setting('claim_redemption_max_age_seconds')*interval '1 second')
 THEN least(a.usable_until,i.expires_at,k.valid_until,v.valid_until,
 a.identity_issued::timestamptz+public.ipn_setting('claim_redemption_max_age_seconds')*interval '1 second',
 a.ownership_issued::timestamptz+public.ipn_setting('claim_redemption_max_age_seconds')*interval '1 second')
 ELSE NULL END,
 CASE WHEN l.claim_id IS NOT NULL THEN 'LOCAL_COMPLETED'
 WHEN r.claim_id IS NOT NULL THEN 'LOCAL_CREDIT_ATTESTED'
 WHEN n.claim_id IS NOT NULL THEN 'LOCAL_NONCREDIT_ATTESTED'
 ELSE 'LOCAL_PENDING' END
 FROM public.id_claim_local_dispatch d JOIN public.id_claim_holds h ON h.claim_id=d.claim_id
 JOIN public.id_claim_intents i ON i.claim_id=d.claim_id AND i.sponsor=h.sponsor AND i.amount=h.amount
 JOIN public.id_claim_redemption_authorizations a ON a.claim_id=d.claim_id AND a.attempt_id=d.attempt_id AND a.intent_digest=i.intent_digest
 JOIN public.claim_payout_keys rk ON rk.receiver=a.receiver AND rk.key_id=a.receiver_key
 JOIN public.participant_signing_keys k ON k.participant=rk.receiver AND k.key_id=rk.key_id
 JOIN public.claim_ivsp_keys v ON v.provider=a.provider AND v.key_id=a.provider_key
 LEFT JOIN public.id_claim_local_noncredit n ON n.claim_id=d.claim_id
 LEFT JOIN public.id_claim_local_receipts r ON r.claim_id=d.claim_id
 LEFT JOIN public.id_claim_local_releases l ON l.claim_id=d.claim_id
 WHERE d.claim_id=cid AND d.attempt_id=aid AND h.sponsor=actor AND a.receiver=actor
 AND d.dispatched_at>=a.authorized_at AND d.dispatched_at<a.usable_until
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_expirations e WHERE e.claim_id=d.claim_id)
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_conversions x WHERE x.claim_id=d.claim_id)
 FOR SHARE OF rk,k,v;
END $$;
REVOKE ALL ON FUNCTION gateway_claim_local_dispatch(text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION gateway_claim_local_dispatch(text,uuid) TO ipn_gateway;

CREATE OR REPLACE FUNCTION claim_platform_status(cert text,ref uuid)
RETURNS TABLE(claim_id uuid,amount numeric,expires_at timestamptz,state text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE scope record;
BEGIN
 SELECT * INTO scope FROM public.claim_platform_auth(cert);
 IF NOT FOUND THEN RAISE EXCEPTION 'platform scope rejected' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT i.claim_id,i.amount,i.expires_at,
 CASE WHEN lr.claim_id IS NOT NULL THEN 'LOCAL_COMPLETED'
 WHEN ld.claim_id IS NOT NULL AND lc.claim_id IS NOT NULL THEN 'LOCAL_CREDIT_ATTESTED'
 WHEN n.claim_id IS NOT NULL THEN 'LOCAL_NONCREDIT_ATTESTED'
 WHEN ld.claim_id IS NOT NULL THEN 'LOCAL_PENDING'
 WHEN e.claim_id IS NOT NULL THEN 'EXPIRED'
 WHEN cr.claim_id IS NOT NULL AND t.state='SETTLED_FINAL' THEN 'BENEFICIARY_CREDIT_ATTESTED'
 WHEN t.state='SETTLED_FINAL' THEN 'INTERBANK_SETTLED'
 WHEN t.state='REJECTED' THEN 'REJECTED'
 WHEN t.state='PENDING_INQUIRY' THEN 'PENDING_INQUIRY'
 WHEN x.claim_id IS NOT NULL THEN 'INTERBANK_PENDING'
 WHEN h.claim_id IS NOT NULL AND i.expires_at<=statement_timestamp() THEN 'EXPIRY_PENDING_RELEASE'
 WHEN h.claim_id IS NOT NULL THEN 'RESERVED'
 WHEN i.expires_at<=statement_timestamp() THEN 'INTENT_EXPIRED'
 WHEN a.claim_id IS NOT NULL THEN 'FUNDING_AUTHORIZED'
 WHEN b.claim_id IS NOT NULL AND fx.claim_id IS NULL THEN 'AWAITING_FX_EXECUTION'
 ELSE 'PENDING_FUNDING' END
 FROM public.id_claim_intents i
 LEFT JOIN public.claim_fx_bindings b ON b.claim_id=i.claim_id
 LEFT JOIN public.claim_fx_execution_receipts fx ON fx.claim_id=i.claim_id
 LEFT JOIN public.id_claim_funding_authorizations a ON a.claim_id=i.claim_id
 LEFT JOIN public.id_claim_holds h ON h.claim_id=i.claim_id
 LEFT JOIN public.id_claim_expirations e ON e.claim_id=i.claim_id
 LEFT JOIN public.id_claim_conversions x ON x.claim_id=i.claim_id
 LEFT JOIN public.transfers t ON t.id=x.attempt_id
 LEFT JOIN public.id_claim_credit_receipts cr ON cr.claim_id=i.claim_id
 LEFT JOIN public.id_claim_local_dispatch ld ON ld.claim_id=i.claim_id
 LEFT JOIN public.id_claim_local_noncredit n ON n.claim_id=i.claim_id
 LEFT JOIN public.id_claim_local_receipts lc ON lc.claim_id=i.claim_id
 LEFT JOIN public.id_claim_local_releases lr ON lr.claim_id=i.claim_id
 WHERE i.platform=scope.platform AND i.sponsor=scope.sponsor AND i.platform_reference=ref;
END $$;
REVOKE ALL ON FUNCTION claim_platform_status(text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_platform_status(text,uuid) TO ipn_claim_intake;

ALTER TABLE claim_webhook_events DROP CONSTRAINT claim_webhook_events_kind_check;
ALTER TABLE claim_webhook_events ADD CONSTRAINT claim_webhook_events_kind_check CHECK(kind IN
 ('CLAIM_CREATED','FX_BOUND','FX_EXECUTION_ATTESTED','FUNDING_AUTHORIZED','RESERVED','EXPIRED','REDEMPTION_AUTHORIZED',
 'INTERBANK_PENDING','PENDING_INQUIRY','INTERBANK_SETTLED','REJECTED','BENEFICIARY_CREDIT_ATTESTED','LOCAL_PENDING',
 'LOCAL_CREDIT_ATTESTED','LOCAL_COMPLETED','LOCAL_NONCREDIT_ATTESTED'));
CREATE TRIGGER claim_event_local_noncredit AFTER INSERT ON id_claim_local_noncredit FOR EACH ROW
 EXECUTE FUNCTION claim_webhook_capture('LOCAL_NONCREDIT_ATTESTED');

-- A definitive closure is no longer an unknown outcome: count it separately so operators see money that is
-- held after a confirmed non-credit (no release path yet) instead of a permanent false "unknown credit".
DROP FUNCTION claim_worker_backlog(text);
CREATE FUNCTION claim_worker_backlog(actor text)
RETURNS TABLE(stale_funding bigint,unknown_local_credit bigint,expired_unreleased bigint,noncredit_held bigint)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.ipn_exclusive_service_role('ipn_app') THEN RAISE EXCEPTION 'exclusive clearing role required' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT
 (SELECT count(*) FROM public.id_claim_intents i JOIN public.claim_effective_funding a ON a.claim_id=i.claim_id
 WHERE i.sponsor=actor AND a.signed_at<statement_timestamp()-interval '30 seconds'
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_holds h WHERE h.claim_id=i.claim_id)),
 (SELECT count(*) FROM public.id_claim_local_dispatch d JOIN public.id_claim_intents i ON i.claim_id=d.claim_id
 WHERE i.sponsor=actor AND NOT EXISTS(SELECT 1 FROM public.id_claim_local_receipts r WHERE r.claim_id=d.claim_id)
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_local_noncredit n WHERE n.claim_id=d.claim_id)),
 (SELECT count(*) FROM public.id_claim_intents i JOIN public.id_claim_holds h ON h.claim_id=i.claim_id
 WHERE i.sponsor=actor AND i.expires_at<=statement_timestamp()
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_expirations e WHERE e.claim_id=i.claim_id)
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_conversions x WHERE x.claim_id=i.claim_id)
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_local_dispatch d WHERE d.claim_id=i.claim_id)),
 (SELECT count(*) FROM public.id_claim_local_noncredit n JOIN public.id_claim_intents i ON i.claim_id=n.claim_id
 WHERE i.sponsor=actor AND NOT EXISTS(SELECT 1 FROM public.id_claim_local_releases l WHERE l.claim_id=n.claim_id));
END $$;
REVOKE ALL ON FUNCTION claim_worker_backlog(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_worker_backlog(text) TO ipn_app;
