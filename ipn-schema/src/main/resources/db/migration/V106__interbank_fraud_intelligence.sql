-- V106: Interbank Fraud Intelligence Network (privacy-preserving salted account tokens,
-- corroboration scoring, anti-false-accusation safeguards, and anti-harvesting rate limits).
--
-- Reuses V031 customer_token_secret so raw account numbers are never stored or shared across banks.
-- Peer institutions see only aggregated risk tiers, distinct reporter counts, and typologies —
-- never the identity of reporting institutions or customer PII (Act 843).

INSERT INTO public.ipn_settings(key,value,unit,min_value,max_value,description) VALUES
 ('fraud_mark_ttl_seconds',7776000,'seconds',3600,31536000,
  'Validity TTL in seconds for an active interbank fraud mark before automatic expiry (V106).'),
 ('fraud_mark_corroboration_threshold',2,'count',2,10,
  'Distinct reporting institutions required to promote an account indicator from ADVISORY to CORROBORATED (V106).'),
 ('fraud_mark_submit_per_hour_limit',100,'count',1,10000,
  'Maximum interbank fraud marks one institution may submit per hour (V106).'),
 ('fraud_mark_query_per_minute_limit',60,'count',1,10000,
  'Maximum interbank fraud-mark lookups one institution may perform per minute (V106 anti-harvesting).'),
 ('fraud_mark_retraction_guard_percent',25,'percent',5,100,
  'Retraction percentage above which a reporting institution is downgraded to ADVISORY-only until reviewed (V106 false-accusation safeguard).')
ON CONFLICT (key) DO NOTHING;

CREATE TABLE public.fraud_marks(
 mark_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 reporting_participant text NOT NULL REFERENCES public.participants(id),
 target_participant text NOT NULL REFERENCES public.participants(id),
 account_token bytea NOT NULL CHECK(octet_length(account_token)=32),
 typology text NOT NULL CHECK(typology IN ('MULE','APP_SCAM','ATO','IDENTITY_THEFT','SYNTHETIC')),
 evidence_sha256 text NOT NULL CHECK(evidence_sha256 ~ '^[0-9a-f]{64}$'),
 related_uetr uuid REFERENCES public.transfers(id),
 submitted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 expires_at timestamptz NOT NULL,
 retracted_at timestamptz,
 retraction_reason text CHECK(retraction_reason IS NULL OR retraction_reason IN ('FALSE_POSITIVE','CUSTOMER_CLEARED','DUPLICATE','SUPERSEDED')),
 disputed_at timestamptz,
 disputed_by text REFERENCES public.participants(id),
 CHECK(reporting_participant <> target_participant),
 CHECK(expires_at > submitted_at),
 CHECK((retracted_at IS NULL)=(retraction_reason IS NULL)),
 CHECK((disputed_at IS NULL)=(disputed_by IS NULL))
);
CREATE INDEX fraud_marks_token_active ON public.fraud_marks(target_participant,account_token,expires_at) WHERE retracted_at IS NULL;
CREATE UNIQUE INDEX fraud_marks_no_duplicate_active ON public.fraud_marks(reporting_participant,target_participant,account_token,typology) WHERE retracted_at IS NULL;
CREATE INDEX fraud_marks_reporter_time ON public.fraud_marks(reporting_participant,submitted_at DESC);
CREATE TRIGGER fraud_marks_no_delete BEFORE DELETE OR TRUNCATE ON public.fraud_marks
 FOR EACH STATEMENT EXECUTE FUNCTION public.deny_journal_mutation();

CREATE FUNCTION public.fraud_marks_guard_update() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NEW.mark_id <> OLD.mark_id OR NEW.reporting_participant <> OLD.reporting_participant
    OR NEW.target_participant <> OLD.target_participant OR NEW.account_token <> OLD.account_token
    OR NEW.typology <> OLD.typology OR NEW.evidence_sha256 <> OLD.evidence_sha256
    OR NEW.related_uetr IS DISTINCT FROM OLD.related_uetr OR NEW.submitted_at <> OLD.submitted_at
    OR NEW.expires_at <> OLD.expires_at THEN
   RAISE EXCEPTION 'fraud mark core fields are immutable' USING ERRCODE='P0001';
 END IF;
 IF OLD.retracted_at IS NOT NULL AND (NEW.retracted_at IS DISTINCT FROM OLD.retracted_at OR NEW.retraction_reason IS DISTINCT FROM OLD.retraction_reason) THEN
   RAISE EXCEPTION 'fraud mark retraction is immutable once recorded' USING ERRCODE='P0001';
 END IF;
 IF OLD.disputed_at IS NOT NULL AND (NEW.disputed_at IS DISTINCT FROM OLD.disputed_at OR NEW.disputed_by IS DISTINCT FROM OLD.disputed_by) THEN
   RAISE EXCEPTION 'fraud mark dispute is immutable once recorded' USING ERRCODE='P0001';
 END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION public.fraud_marks_guard_update() FROM PUBLIC;
CREATE TRIGGER fraud_marks_immutable_update BEFORE UPDATE ON public.fraud_marks
 FOR EACH ROW EXECUTE FUNCTION public.fraud_marks_guard_update();

CREATE TABLE public.fraud_mark_query_log(
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 querying_participant text NOT NULL REFERENCES public.participants(id),
 queried_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX fraud_mark_query_rate ON public.fraud_mark_query_log(querying_participant,queried_at DESC);
CREATE TRIGGER fraud_mark_query_no_delete BEFORE DELETE OR TRUNCATE ON public.fraud_mark_query_log
 FOR EACH STATEMENT EXECUTE FUNCTION public.deny_journal_mutation();

REVOKE ALL ON public.fraud_marks,public.fraud_mark_query_log FROM PUBLIC,ipn_app,ipn_gateway;
GRANT SELECT ON public.fraud_marks,public.fraud_mark_query_log TO ipn_recovery_reader;

-- Compute the exact V031 salted account token without ever persisting the raw account identifier.
CREATE FUNCTION public.fraud_account_token(target text, account_ref text) RETURNS bytea
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE secret_key bytea;
BEGIN
 IF target IS NULL OR account_ref IS NULL OR length(account_ref)<1 OR length(account_ref)>64 THEN
   RAISE EXCEPTION 'invalid account reference' USING ERRCODE='22023';
 END IF;
 SELECT secret INTO STRICT secret_key FROM public.customer_token_secret WHERE singleton;
 RETURN sha256(secret_key || sha256(convert_to(target || ':' || account_ref, 'UTF8')));
END $$;
REVOKE ALL ON FUNCTION public.fraud_account_token(text,text) FROM PUBLIC;

-- Submit an interbank fraud mark with per-hour rate limiting and strict related-transfer binding.
CREATE FUNCTION public.gateway_fraud_mark_submit(
 actor text, p_target text, p_account text, p_typology text, p_evidence_sha256 text, p_uetr uuid
) RETURNS TABLE(mark_id uuid, expires_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
#variable_conflict use_column
DECLARE
 v_now timestamptz := clock_timestamp();
 v_recent bigint;
 v_token bytea;
 v_local_token bytea;
 v_iban_token bytea;
 v_id uuid;
 v_exp timestamptz;
BEGIN
 PERFORM public.gateway_lock_actor(actor);
 PERFORM public.gov_read_committed();
 IF actor = p_target THEN
   RAISE EXCEPTION 'cannot self-report fraud mark' USING ERRCODE='22023';
 END IF;
 IF NOT EXISTS(SELECT 1 FROM public.participants WHERE id=p_target) THEN
   RAISE EXCEPTION 'unknown target participant' USING ERRCODE='22023';
 END IF;
 IF p_typology NOT IN ('MULE','APP_SCAM','ATO','IDENTITY_THEFT','SYNTHETIC') THEN
   RAISE EXCEPTION 'invalid fraud typology' USING ERRCODE='22023';
 END IF;
 IF p_evidence_sha256 IS NULL OR p_evidence_sha256 !~ '^[0-9a-f]{64}$' THEN
   RAISE EXCEPTION 'invalid evidence digest' USING ERRCODE='22023';
 END IF;

 v_token := public.fraud_account_token(p_target, p_account);
 IF p_uetr IS NOT NULL THEN
   IF NOT EXISTS(
     SELECT 1 FROM public.transfers t WHERE t.id=p_uetr AND t.sender=actor AND t.receiver=p_target
   ) THEN
     RAISE EXCEPTION 'related transfer must be sent by actor to target' USING ERRCODE='42501';
   END IF;
   v_local_token := public.fraud_account_token(p_target, 'LOCAL:' || p_account);
   v_iban_token := public.fraud_account_token(p_target, 'IBAN:' || p_account);
   IF EXISTS(SELECT 1 FROM public.customer_payment_observations o WHERE o.transfer=p_uetr)
      AND NOT EXISTS(SELECT 1 FROM public.customer_payment_observations o
                     WHERE o.transfer=p_uetr AND o.payee_token IN (v_token, v_local_token, v_iban_token)) THEN
     RAISE EXCEPTION 'related transfer payee does not match reported account' USING ERRCODE='42501';
   END IF;
 END IF;

 PERFORM pg_advisory_xact_lock(hashtextextended('fraud-submit:' || actor, 106001));
 SELECT count(*) INTO v_recent FROM public.fraud_marks
   WHERE reporting_participant=actor AND submitted_at >= v_now - interval '1 hour';
 IF v_recent >= public.ipn_setting('fraud_mark_submit_per_hour_limit') THEN
   RAISE EXCEPTION 'fraud mark submission rate limit exceeded' USING ERRCODE='P0001';
 END IF;

 v_exp := v_now + (public.ipn_setting('fraud_mark_ttl_seconds') * interval '1 second');

 INSERT INTO public.fraud_marks(reporting_participant,target_participant,account_token,typology,evidence_sha256,related_uetr,submitted_at,expires_at)
 VALUES(actor,p_target,v_token,p_typology,p_evidence_sha256,p_uetr,v_now,v_exp)
 RETURNING fraud_marks.mark_id, fraud_marks.expires_at INTO v_id, v_exp;

 RETURN QUERY SELECT v_id, v_exp;
END $$;
REVOKE ALL ON FUNCTION public.gateway_fraud_mark_submit(text,text,text,text,text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.gateway_fraud_mark_submit(text,text,text,text,text,uuid) TO ipn_gateway,ipn_app;

-- Only the original reporting institution may retract its own mark.
CREATE FUNCTION public.gateway_fraud_mark_retract(actor text, p_mark_id uuid, p_reason text)
RETURNS TABLE(retracted_at timestamptz, retraction_reason text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
#variable_conflict use_column
BEGIN
 PERFORM public.gateway_lock_actor(actor);
 PERFORM public.gov_read_committed();
 IF p_reason NOT IN ('FALSE_POSITIVE','CUSTOMER_CLEARED','DUPLICATE','SUPERSEDED') THEN
   RAISE EXCEPTION 'invalid retraction reason' USING ERRCODE='22023';
 END IF;
 RETURN QUERY
 UPDATE public.fraud_marks f
   SET retracted_at=coalesce(f.retracted_at, clock_timestamp()),
       retraction_reason=coalesce(f.retraction_reason, p_reason)
   WHERE f.mark_id=p_mark_id AND f.reporting_participant=actor
   RETURNING f.retracted_at, f.retraction_reason;
 IF NOT FOUND THEN RAISE EXCEPTION 'fraud mark not found' USING ERRCODE='P0002'; END IF;
END $$;
REVOKE ALL ON FUNCTION public.gateway_fraud_mark_retract(text,uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.gateway_fraud_mark_retract(text,uuid,text) TO ipn_gateway,ipn_app;

-- Only the target institution servicing the accused account may dispute a mark against its customer.
CREATE FUNCTION public.gateway_fraud_mark_dispute(actor text, p_mark_id uuid) RETURNS timestamptz
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE v_at timestamptz;
BEGIN
 PERFORM public.gateway_lock_actor(actor);
 PERFORM public.gov_read_committed();
 UPDATE public.fraud_marks
   SET disputed_at=coalesce(disputed_at, clock_timestamp()),
       disputed_by=coalesce(disputed_by, actor)
   WHERE mark_id=p_mark_id AND target_participant=actor AND retracted_at IS NULL
   RETURNING disputed_at INTO v_at;
 IF NOT FOUND THEN RAISE EXCEPTION 'fraud mark not found' USING ERRCODE='P0002'; END IF;
 RETURN v_at;
END $$;
REVOKE ALL ON FUNCTION public.gateway_fraud_mark_dispute(text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.gateway_fraud_mark_dispute(text,uuid) TO ipn_gateway,ipn_app;

-- Privacy-preserving query: returns aggregated risk tier, distinct reporter count, and typologies.
-- Never discloses reporting institution IDs or raw account data; enforces anti-harvesting rate limit
-- and false-accusation retraction-rate safeguard.
CREATE FUNCTION public.gateway_fraud_mark_query(actor text, p_target text, p_account text)
RETURNS TABLE(
 risk_tier text,
 distinct_reporters integer,
 typologies text[],
 has_frad_recall boolean,
 latest_reported_at timestamptz
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
 v_now timestamptz := clock_timestamp();
 v_queries bigint;
 v_token bytea;
 v_active_reporters integer;
 v_trusted_reporters integer;
 v_typos text[];
 v_frad boolean;
 v_latest timestamptz;
 v_tier text;
 v_guard numeric := public.ipn_setting('fraud_mark_retraction_guard_percent');
 v_thresh integer := public.ipn_setting('fraud_mark_corroboration_threshold')::integer;
BEGIN
 PERFORM public.gateway_lock_actor(actor);
 PERFORM public.gov_read_committed();
 IF NOT EXISTS(SELECT 1 FROM public.participants WHERE id=p_target) THEN
   RAISE EXCEPTION 'unknown target participant' USING ERRCODE='22023';
 END IF;

 PERFORM pg_advisory_xact_lock(hashtextextended('fraud-query:' || actor, 106002));
 SELECT count(*) INTO v_queries FROM public.fraud_mark_query_log
   WHERE querying_participant=actor AND queried_at >= v_now - interval '1 minute';
 IF v_queries >= public.ipn_setting('fraud_mark_query_per_minute_limit') THEN
   RAISE EXCEPTION 'fraud mark query rate limit exceeded' USING ERRCODE='P0001';
 END IF;
 INSERT INTO public.fraud_mark_query_log(querying_participant,queried_at) VALUES(actor,v_now);

 v_token := public.fraud_account_token(p_target, p_account);

 WITH active_raw AS (
   SELECT m.reporting_participant, m.typology, m.related_uetr, m.submitted_at, m.disputed_at
   FROM public.fraud_marks m
   WHERE m.target_participant = p_target
     AND m.account_token = v_token
     AND m.retracted_at IS NULL
     AND m.expires_at > v_now
 ),
 reporter_health AS (
   SELECT m.reporting_participant,
          count(*) AS total_marks,
          count(*) FILTER (WHERE m.retracted_at IS NOT NULL OR m.disputed_at IS NOT NULL) AS flagged_marks
   FROM public.fraud_marks m
   WHERE m.reporting_participant IN (SELECT DISTINCT ar.reporting_participant FROM active_raw ar)
   GROUP BY m.reporting_participant
 ),
 active AS (
   SELECT ar.reporting_participant, ar.typology, ar.related_uetr, ar.submitted_at, ar.disputed_at,
          (coalesce(h.total_marks,0) >= 4 AND (coalesce(h.flagged_marks,0) * 100.0 / h.total_marks) > v_guard) AS downgraded
   FROM active_raw ar
   LEFT JOIN reporter_health h ON h.reporting_participant = ar.reporting_participant
 )
 SELECT count(DISTINCT a.reporting_participant)::integer,
        count(DISTINCT a.reporting_participant) FILTER (WHERE NOT a.downgraded AND a.disputed_at IS NULL)::integer,
        coalesce(array_agg(DISTINCT a.typology ORDER BY a.typology), ARRAY[]::text[]),
        EXISTS(SELECT 1 FROM active a2
               JOIN public.iso_recall_cases r ON r.original_uetr = a2.related_uetr
               JOIN public.iso_recall_resolutions rr ON rr.original_uetr = r.original_uetr AND rr.outcome = 'CNCL'
               WHERE r.reason='FRAD' AND NOT a2.downgraded AND a2.disputed_at IS NULL),
        max(a.submitted_at)
 INTO v_active_reporters, v_trusted_reporters, v_typos, v_frad, v_latest
 FROM active a;

 IF v_active_reporters = 0 THEN
   v_tier := 'NONE';
 ELSIF v_trusted_reporters >= v_thresh OR (v_frad AND v_trusted_reporters >= 1) THEN
   v_tier := 'CORROBORATED';
 ELSE
   v_tier := 'ADVISORY';
 END IF;

 RETURN QUERY SELECT v_tier, v_active_reporters, v_typos, coalesce(v_frad, false), v_latest;
END $$;
REVOKE ALL ON FUNCTION public.gateway_fraud_mark_query(text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.gateway_fraud_mark_query(text,text,text) TO ipn_gateway,ipn_app;

-- Expose fraud mark operations in the wire contract allowlist and production inbox guard.
ALTER TABLE public.authenticated_requests DROP CONSTRAINT native_operation_allowlist;
ALTER TABLE public.authenticated_requests ADD CONSTRAINT native_operation_allowlist CHECK(operation IN
 ('pacs.008','pacs.002','pacs.028','pacs.004','camt.056','camt.029','pain.013','pain.014','ipn.status','ipn.events',
 'ipn.delivery','ipn.directory','ipn.directory.list','ipn.cop.request','ipn.cop.pending','ipn.cop.answer','ipn.cop.status','ipn.liquidity','ipn.finality',
 'ipn.customer.alerts','ipn.customer.review','ipn.customer.review.status','ipn.transfer','ipn.decision','ipn.settlement.proof',
 'ipn.liquidity.alerts','ipn.liquidity.forecast',
 'ipn.disputes.list','ipn.disputes.get','ipn.disputes.evidence.submit','ipn.disputes.evidence.list','ipn.disputes.escalate',
 'ipn.fraud.mark.submit','ipn.fraud.mark.retract','ipn.fraud.mark.dispute','ipn.fraud.mark.query',
 'ipn.claim.local.dispatch','ipn.claim.lookup','ipn.claim.redeem','ipn.claim.credit.submit','ipn.claim.result','ipn.claim.status'));

CREATE OR REPLACE FUNCTION public.production_inbox_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF public.ipn_network_id() IS NOT NULL THEN
   PERFORM public.gov_read_committed();
   PERFORM pg_advisory_xact_lock_shared(140014,1);
   IF pg_is_in_recovery() OR NOT EXISTS(SELECT 1 FROM public.recovery_state WHERE singleton AND NOT recovering)
   THEN RAISE EXCEPTION 'recovery fence active' USING ERRCODE='P3001'; END IF;
   IF NEW.operation NOT IN (
    'pacs.008','pacs.002','pacs.028','pacs.004','camt.056','camt.029','pain.013','pain.014',
    'ipn.status','ipn.events','ipn.delivery',
    'ipn.directory','ipn.directory.list','ipn.cop.request','ipn.cop.pending','ipn.cop.answer',
    'ipn.cop.status','ipn.liquidity','ipn.finality','ipn.settlement.proof',
    'ipn.customer.alerts','ipn.customer.review','ipn.customer.review.status','ipn.liquidity.alerts',
    'ipn.liquidity.forecast',
    'ipn.disputes.list','ipn.disputes.get','ipn.disputes.evidence.submit','ipn.disputes.evidence.list','ipn.disputes.escalate',
    'ipn.fraud.mark.submit','ipn.fraud.mark.retract','ipn.fraud.mark.dispute','ipn.fraud.mark.query',
    'ipn.claim.local.dispatch','ipn.claim.lookup','ipn.claim.redeem','ipn.claim.credit.submit','ipn.claim.result','ipn.claim.status')
   THEN RAISE EXCEPTION 'operation outside production wire contract' USING ERRCODE='23514'; END IF;
 END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION public.production_inbox_guard() FROM PUBLIC;
