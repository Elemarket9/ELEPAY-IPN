-- V114: Audit remediation for:
-- 1. Canonical account-reference normalization in fraud_account_token() (strips whitespace/hyphens, normalizes IBAN case).
-- 2. Scheme-side review of fraud-mark disputes (prevents unilateral reporter-health poisoning by accused targets).
-- 3. Exact charged_business_day persistence on transfer_sponsored_routing so V113 rejection release cannot hit the wrong day.

-- ============================================================================
-- 1. Canonical account-reference normalization in fraud_account_token()
-- ============================================================================
CREATE OR REPLACE FUNCTION public.fraud_account_token(target text, account_ref text) RETURNS bytea
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
  secret_key bytea;
  v_trimmed text;
  v_body text;
  v_norm text;
BEGIN
  IF target IS NULL OR account_ref IS NULL THEN
    RAISE EXCEPTION 'invalid account reference' USING ERRCODE='22023';
  END IF;
  v_trimmed := btrim(account_ref);
  IF v_trimmed ~* '^LOCAL:' THEN
    v_body := regexp_replace(btrim(substr(v_trimmed, 7)), '[\s-]+', '', 'g');
    v_norm := 'LOCAL:' || v_body;
  ELSIF v_trimmed ~* '^IBAN:' THEN
    v_body := upper(regexp_replace(btrim(substr(v_trimmed, 6)), '[\s-]+', '', 'g'));
    v_norm := 'IBAN:' || v_body;
  ELSE
    v_body := regexp_replace(v_trimmed, '[\s-]+', '', 'g');
    IF upper(v_body) ~ '^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$' THEN
      v_norm := upper(v_body);
    ELSE
      v_norm := v_body;
    END IF;
  END IF;
  IF length(v_body) < 1 OR length(v_norm) > 64 THEN
    RAISE EXCEPTION 'invalid account reference' USING ERRCODE='22023';
  END IF;
  SELECT secret INTO STRICT secret_key FROM public.customer_token_secret WHERE singleton;
  RETURN sha256(secret_key || sha256(convert_to(target || ':' || v_norm, 'UTF8')));
END $$;

-- ============================================================================
-- 2. Scheme-side review for fraud-mark disputes & anti-poisoning reporter health
-- ============================================================================
ALTER TABLE public.fraud_marks
  ADD COLUMN dispute_reviewed_at timestamptz,
  ADD COLUMN dispute_outcome text CHECK (dispute_outcome IS NULL OR dispute_outcome IN ('UPHELD','OVERRULED')),
  ADD COLUMN dispute_reviewed_by text,
  ADD CONSTRAINT fraud_marks_dispute_review_consistent
    CHECK ((dispute_reviewed_at IS NULL) = (dispute_outcome IS NULL)
       AND (dispute_reviewed_at IS NULL) = (dispute_reviewed_by IS NULL)
       AND (dispute_reviewed_at IS NULL OR disputed_at IS NOT NULL));

CREATE OR REPLACE FUNCTION public.fraud_marks_guard_update() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
  IF NEW.mark_id IS DISTINCT FROM OLD.mark_id
     OR NEW.reporting_participant IS DISTINCT FROM OLD.reporting_participant
     OR NEW.target_participant IS DISTINCT FROM OLD.target_participant
     OR NEW.target_institution IS DISTINCT FROM OLD.target_institution
     OR NEW.account_token IS DISTINCT FROM OLD.account_token
     OR NEW.typology IS DISTINCT FROM OLD.typology
     OR NEW.evidence_sha256 IS DISTINCT FROM OLD.evidence_sha256
     OR NEW.related_uetr IS DISTINCT FROM OLD.related_uetr
     OR NEW.submitted_at IS DISTINCT FROM OLD.submitted_at
     OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
  THEN
    RAISE EXCEPTION 'fraud mark core fields are immutable' USING ERRCODE='P0001';
  END IF;
  IF OLD.retracted_at IS NOT NULL AND (NEW.retracted_at IS DISTINCT FROM OLD.retracted_at OR NEW.retraction_reason IS DISTINCT FROM OLD.retraction_reason) THEN
    RAISE EXCEPTION 'fraud mark retraction is immutable once recorded' USING ERRCODE='P0001';
  END IF;
  IF OLD.disputed_at IS NOT NULL AND (NEW.disputed_at IS DISTINCT FROM OLD.disputed_at OR NEW.disputed_by IS DISTINCT FROM OLD.disputed_by) THEN
    RAISE EXCEPTION 'fraud mark dispute is immutable once recorded' USING ERRCODE='P0001';
  END IF;
  IF OLD.dispute_reviewed_at IS NOT NULL AND (
       NEW.dispute_reviewed_at IS DISTINCT FROM OLD.dispute_reviewed_at
       OR NEW.dispute_outcome IS DISTINCT FROM OLD.dispute_outcome
       OR NEW.dispute_reviewed_by IS DISTINCT FROM OLD.dispute_reviewed_by) THEN
    RAISE EXCEPTION 'fraud mark dispute review is immutable once recorded' USING ERRCODE='P0001';
  END IF;
  RETURN NEW;
END $$;

-- Scheme operator reviews a target-disputed fraud mark: UPHELD permanently discounts the mark and
-- counts against the reporter's false-accusation guard; OVERRULED restores full corroboration weight.
CREATE FUNCTION public.scheme_fraud_mark_review_dispute(p_mark_id uuid, p_outcome text) RETURNS timestamptz
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE v_at timestamptz;
BEGIN
  IF NOT public.scheme_operator_authorized() THEN
    RAISE EXCEPTION 'operator authority required' USING ERRCODE='42501';
  END IF;
  PERFORM public.gov_read_committed();
  IF p_mark_id IS NULL OR p_outcome IS NULL OR p_outcome NOT IN ('UPHELD','OVERRULED') THEN
    RAISE EXCEPTION 'invalid dispute review outcome' USING ERRCODE='22023';
  END IF;
  UPDATE public.fraud_marks
    SET dispute_reviewed_at = clock_timestamp(),
        dispute_outcome = p_outcome,
        dispute_reviewed_by = session_user
    WHERE mark_id = p_mark_id
      AND disputed_at IS NOT NULL
      AND dispute_reviewed_at IS NULL
      AND retracted_at IS NULL
    RETURNING dispute_reviewed_at INTO v_at;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'disputed fraud mark not found or already reviewed' USING ERRCODE='P0002';
  END IF;
  RETURN v_at;
END $$;
REVOKE ALL ON FUNCTION public.scheme_fraud_mark_review_dispute(uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.scheme_fraud_mark_review_dispute(uuid,text) TO ipn_maker,ipn_checker,ipn_emergency;

CREATE OR REPLACE FUNCTION public.gateway_fraud_mark_query(
 actor text,
 p_target text,
 p_account text,
 p_target_institution text DEFAULT NULL
) RETURNS TABLE(
 risk_tier text,
 distinct_reporters integer,
 typologies text[],
 has_frad_recall boolean,
 latest_reported_at timestamptz
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
 v_now timestamptz := clock_timestamp();
 v_target_inst text := coalesce(p_target_institution, p_target);
 v_queries bigint;
 v_token bytea;
 v_local_token bytea;
 v_iban_token bytea;
 v_active_reporters integer;
 v_trusted_reporters integer;
 v_typos text[];
 v_frad boolean := false;
 v_latest timestamptz;
 v_tier text;
 v_guard numeric := public.ipn_setting('fraud_mark_retraction_guard_percent');
 v_min_sample integer := public.ipn_setting('fraud_mark_retraction_min_sample')::integer;
 v_thresh integer := public.ipn_setting('fraud_mark_corroboration_threshold')::integer;
BEGIN
 PERFORM public.gateway_lock_actor(actor);
 PERFORM public.gov_read_committed();
 IF p_target IS NULL OR NOT EXISTS(SELECT 1 FROM public.participants WHERE id=p_target) THEN
   RAISE EXCEPTION 'unknown target participant' USING ERRCODE='22023';
 END IF;
 IF v_target_inst <> p_target AND NOT EXISTS(
   SELECT 1 FROM public.indirect_participants ip WHERE ip.indirect_id=v_target_inst AND ip.sponsor=p_target
   UNION ALL
   SELECT 1 FROM public.indirect_sponsorship_history ih WHERE ih.indirect_id=v_target_inst AND ih.sponsor=p_target
 ) THEN
   RAISE EXCEPTION 'invalid target institution' USING ERRCODE='22023';
 END IF;

 PERFORM pg_advisory_xact_lock(hashtextextended('fraud-query:' || actor, 106002));
 SELECT count(*) INTO v_queries
 FROM public.fraud_mark_query_log q
 WHERE q.querying_participant=actor AND q.queried_at >= v_now - interval '1 minute';
 IF v_queries >= public.ipn_setting('fraud_mark_query_per_minute_limit') THEN
   RAISE EXCEPTION 'fraud mark query rate limit exceeded' USING ERRCODE='P0001';
 END IF;
 INSERT INTO public.fraud_mark_query_log(querying_participant, queried_at) VALUES (actor, v_now);

 v_token := public.fraud_account_token(v_target_inst, p_account);
 v_local_token := CASE WHEN length(p_account) <= 58 THEN public.fraud_account_token(v_target_inst, 'LOCAL:' || p_account) ELSE v_token END;
 v_iban_token := CASE WHEN length(p_account) <= 59 THEN public.fraud_account_token(v_target_inst, 'IBAN:' || upper(p_account)) ELSE v_token END;

 WITH active_raw AS (
   SELECT m.reporting_participant, m.typology, m.related_uetr, m.submitted_at, m.disputed_at, m.dispute_outcome
   FROM public.fraud_marks m
   WHERE m.target_participant=p_target
     AND coalesce(m.target_institution,m.target_participant)=v_target_inst
     AND m.account_token=v_token
     AND m.retracted_at IS NULL AND m.expires_at > v_now
     AND (m.dispute_outcome IS NULL OR m.dispute_outcome <> 'UPHELD')
 ),
 reporter_health AS (
   -- Only reporter retractions or scheme-UPHELD disputes count against a reporter's track record.
   -- Unreviewed unilateral disputes from an accused target cannot poison an honest reporter.
   SELECT m.reporting_participant,
          count(*) AS total_marks,
          count(*) FILTER (WHERE m.retracted_at IS NOT NULL OR m.dispute_outcome = 'UPHELD') AS flagged_marks
   FROM public.fraud_marks m
   WHERE m.reporting_participant IN (SELECT DISTINCT ar.reporting_participant FROM active_raw ar)
   GROUP BY m.reporting_participant
 ),
 active AS (
   SELECT ar.reporting_participant, ar.typology, ar.related_uetr, ar.submitted_at, ar.disputed_at, ar.dispute_outcome,
          (coalesce(h.total_marks,0) >= v_min_sample
           AND (coalesce(h.flagged_marks,0) * 100.0 / h.total_marks) > v_guard) AS downgraded
   FROM active_raw ar
   LEFT JOIN reporter_health h ON h.reporting_participant=ar.reporting_participant
 )
 SELECT count(DISTINCT a.reporting_participant)::integer,
        count(DISTINCT a.reporting_participant) FILTER (
          WHERE NOT a.downgraded AND (a.disputed_at IS NULL OR a.dispute_outcome = 'OVERRULED')
        )::integer,
        coalesce(array_agg(DISTINCT a.typology ORDER BY a.typology), ARRAY[]::text[]),
        EXISTS(
          SELECT 1 FROM active a2
          JOIN public.transfers t ON t.id=a2.related_uetr AND t.sender=a2.reporting_participant
            AND t.receiver=p_target AND t.state='SETTLED_FINAL'
          JOIN public.customer_payment_observations o ON o.transfer=t.id AND o.sender=t.sender
            AND o.receiver=p_target AND o.payee_token IN (v_token, v_local_token, v_iban_token)
          JOIN public.financial_authorizations f ON f.participant=t.sender AND f.request_id=t.source_request
            AND f.kind='DEBIT' AND f.terms->>'operation'='pacs.008' AND f.terms->>'receiver'=p_target
            AND f.terms->>'payee' IS NOT NULL
            AND public.fraud_account_token(v_target_inst, f.terms->>'payee') IN (v_token, v_local_token, v_iban_token)
          JOIN public.iso_recall_cases r ON r.original_uetr=a2.related_uetr
            AND r.requester=a2.reporting_participant AND r.recipient=p_target AND r.reason='FRAD'
          JOIN public.iso_recall_resolutions rr ON rr.original_uetr=r.original_uetr AND rr.outcome='CNCL'
          WHERE NOT a2.downgraded AND (a2.disputed_at IS NULL OR a2.dispute_outcome = 'OVERRULED')
            AND a2.related_uetr IS NOT NULL
        ),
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

-- ============================================================================
-- 3. Persist exact charged_business_day on transfer_sponsored_routing
-- ============================================================================
ALTER TABLE public.transfer_sponsored_routing
  ADD COLUMN charged_business_day date;

CREATE OR REPLACE FUNCTION public.sponsored_validate_and_record(
 p_transfer uuid,
 p_sending_sponsor text,
 p_receiving_sponsor text,
 p_debtor_agent text,
 p_creditor_agent text,
 p_amount numeric
) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
 v_day date := (clock_timestamp() AT TIME ZONE public.ipn_text_setting('settlement_timezone'))::date;
 v_debtor_row public.indirect_participants%ROWTYPE;
 v_creditor_row public.indirect_participants%ROWTYPE;
 v_debtor_ver bigint := NULL;
 v_creditor_ver bigint := NULL;
 v_ind_used numeric(20,4);
 v_spon_used numeric(20,4);
 v_spon_cap numeric(20,4);
BEGIN
  PERFORM public.gov_read_committed();
  IF p_amount IS NULL OR p_amount <= 0 THEN
    RAISE EXCEPTION 'invalid sponsored transfer amount' USING ERRCODE='22023';
  END IF;
  IF p_sending_sponsor IS NULL OR p_receiving_sponsor IS NULL OR p_debtor_agent IS NULL OR p_creditor_agent IS NULL THEN
    RAISE EXCEPTION 'invalid sponsored routing arguments' USING ERRCODE='22023';
  END IF;
  IF p_sending_sponsor = p_receiving_sponsor THEN
    RAISE EXCEPTION 'same-sponsor transfers must settle internally outside IPN' USING ERRCODE='P3701';
  END IF;
  IF p_debtor_agent = p_creditor_agent THEN
    RAISE EXCEPTION 'debtor and creditor agents must differ' USING ERRCODE='22023';
  END IF;
  IF p_debtor_agent = p_sending_sponsor AND p_creditor_agent = p_receiving_sponsor THEN
    RETURN;
  END IF;

  IF p_debtor_agent <> p_sending_sponsor THEN
    SELECT * INTO v_debtor_row FROM public.indirect_participants WHERE indirect_id=p_debtor_agent FOR SHARE;
    IF NOT FOUND OR v_debtor_row.sponsor <> p_sending_sponsor THEN
      RAISE EXCEPTION 'originating indirect institution not sponsored by sender' USING ERRCODE='P3702';
    END IF;
    IF v_debtor_row.status <> 'ACTIVE' OR v_debtor_row.since > v_day
       OR (v_debtor_row.until IS NOT NULL AND v_debtor_row.until < v_day) THEN
      RAISE EXCEPTION 'originating indirect institution suspended or ended' USING ERRCODE='P3703';
    END IF;
    IF p_amount > v_debtor_row.per_transfer_limit THEN
      RAISE EXCEPTION 'indirect per-transfer limit exceeded' USING ERRCODE='P3704';
    END IF;
    v_debtor_ver := v_debtor_row.version;

    INSERT INTO public.indirect_daily_usage(indirect_id, business_day, admitted)
    VALUES(p_debtor_agent, v_day, 0) ON CONFLICT DO NOTHING;
    SELECT admitted INTO STRICT v_ind_used FROM public.indirect_daily_usage
    WHERE indirect_id=p_debtor_agent AND business_day=v_day FOR UPDATE;
    IF v_ind_used + p_amount > v_debtor_row.daily_limit THEN
      RAISE EXCEPTION 'indirect daily limit exceeded' USING ERRCODE='P3705';
    END IF;

    SELECT coalesce(e.max_aggregate_daily_exposure, public.ipn_setting('sponsor_default_aggregate_exposure_ghs'))
      INTO v_spon_cap
      FROM (SELECT 1) x LEFT JOIN public.sponsor_exposure_policies e ON e.sponsor=p_sending_sponsor;
    INSERT INTO public.sponsor_indirect_daily_usage(sponsor, business_day, admitted)
    VALUES(p_sending_sponsor, v_day, 0) ON CONFLICT DO NOTHING;
    SELECT admitted INTO STRICT v_spon_used FROM public.sponsor_indirect_daily_usage
    WHERE sponsor=p_sending_sponsor AND business_day=v_day FOR UPDATE;
    IF v_spon_used + p_amount > v_spon_cap THEN
      RAISE EXCEPTION 'sponsor aggregate indirect exposure cap exceeded' USING ERRCODE='P3706';
    END IF;

    UPDATE public.indirect_daily_usage SET admitted = admitted + p_amount
    WHERE indirect_id=p_debtor_agent AND business_day=v_day;
    UPDATE public.sponsor_indirect_daily_usage SET admitted = admitted + p_amount
    WHERE sponsor=p_sending_sponsor AND business_day=v_day;
  END IF;

  IF p_creditor_agent <> p_receiving_sponsor THEN
    SELECT * INTO v_creditor_row FROM public.indirect_participants WHERE indirect_id=p_creditor_agent FOR SHARE;
    IF NOT FOUND OR v_creditor_row.sponsor <> p_receiving_sponsor THEN
      RAISE EXCEPTION 'beneficiary indirect institution not sponsored by receiver' USING ERRCODE='P3702';
    END IF;
    IF v_creditor_row.status <> 'ACTIVE' OR v_creditor_row.since > v_day
       OR (v_creditor_row.until IS NOT NULL AND v_creditor_row.until < v_day) THEN
      RAISE EXCEPTION 'beneficiary indirect institution suspended or ended' USING ERRCODE='P3703';
    END IF;
    v_creditor_ver := v_creditor_row.version;
  END IF;

  INSERT INTO public.transfer_sponsored_routing(
    transfer, sending_sponsor, receiving_sponsor, debtor_agent, creditor_agent,
    debtor_sponsorship_version, creditor_sponsorship_version, charged_business_day)
  VALUES(p_transfer, p_sending_sponsor, p_receiving_sponsor, p_debtor_agent, p_creditor_agent,
    v_debtor_ver, v_creditor_ver, v_day);
END $$;

CREATE OR REPLACE FUNCTION public.release_rejected_sponsored_usage() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
  v_route public.transfer_sponsored_routing%ROWTYPE;
  v_day date;
BEGIN
  SELECT * INTO v_route FROM public.transfer_sponsored_routing WHERE transfer = NEW.id;
  IF NOT FOUND OR v_route.debtor_agent = v_route.sending_sponsor THEN
    RETURN NEW;
  END IF;
  -- Release against the exact business day stored at admission (immune to midnight crossings or timezone updates).
  v_day := coalesce(v_route.charged_business_day, (v_route.recorded_at AT TIME ZONE public.ipn_text_setting('settlement_timezone'))::date);
  UPDATE public.indirect_daily_usage
    SET admitted = greatest(admitted - NEW.amount, 0)
    WHERE indirect_id = v_route.debtor_agent AND business_day = v_day;
  UPDATE public.sponsor_indirect_daily_usage
    SET admitted = greatest(admitted - NEW.amount, 0)
    WHERE sponsor = v_route.sending_sponsor AND business_day = v_day;
  RETURN NEW;
END $$;
