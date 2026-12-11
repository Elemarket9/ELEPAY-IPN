-- V108: Eliminate remaining hardcoded policy defaults and caps across V104–V107 so every
-- operational limit is governed dynamically via public.ipn_settings.

INSERT INTO public.ipn_settings(key,value,unit,min_value,max_value,description) VALUES
 ('liquidity_webhook_max_retry_seconds',86400,'seconds',60,604800,
  'Maximum backoff retry delay in seconds accepted by liquidity_outbox_nack (V108).'),
 ('fraud_mark_retraction_min_sample',4,'count',1,1000,
  'Minimum total fraud marks filed by a reporting institution before the retraction/dispute guard ratio downgrades it (V108).')
ON CONFLICT (key) DO NOTHING;

-- Bind indirect_participants column defaults dynamically to governed ipn_settings instead of static literals.
ALTER TABLE public.indirect_participants
  ALTER COLUMN per_transfer_limit SET DEFAULT public.ipn_setting('indirect_default_per_transfer_ghs'),
  ALTER COLUMN daily_limit SET DEFAULT public.ipn_setting('indirect_default_daily_limit_ghs'),
  ALTER COLUMN max_per_transfer_limit SET DEFAULT public.ipn_setting('indirect_default_per_transfer_ghs'),
  ALTER COLUMN max_daily_limit SET DEFAULT public.ipn_setting('indirect_default_daily_limit_ghs');

-- V104: Read lease bounds from ipn_settings instead of hardcoded 1..600.
CREATE OR REPLACE FUNCTION public.liquidity_outbox_lease(actor text, lease_seconds integer)
RETURNS TABLE(alert_id uuid,participant text,sequence bigint,severity text,payload jsonb,created_at timestamptz,lease_token uuid,attempts bigint,lease_until timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
#variable_conflict use_column
DECLARE
 v_lease integer := coalesce(lease_seconds, public.ipn_setting('liquidity_webhook_lease_seconds')::integer);
 v_min integer;
 v_max integer;
 v_now timestamptz := clock_timestamp();
 v_until timestamptz;
 v_token uuid := gen_random_uuid();
BEGIN
 IF actor IS NULL OR NOT EXISTS(SELECT 1 FROM public.participants WHERE id=actor) THEN
   RAISE EXCEPTION 'unknown participant' USING ERRCODE='22023';
 END IF;
 SELECT min_value::integer, max_value::integer INTO STRICT v_min, v_max
   FROM public.ipn_settings WHERE key='liquidity_webhook_lease_seconds';
 IF v_lease < v_min OR v_lease > v_max THEN
   RAISE EXCEPTION 'invalid lease seconds' USING ERRCODE='22023';
 END IF;
 v_until := v_now + (v_lease * interval '1 second');

 RETURN QUERY
 WITH candidate AS (
   SELECT o.alert_id
   FROM public.liquidity_alert_outbox o
   LEFT JOIN public.liquidity_alert_delivery d ON d.alert_id=o.alert_id
   WHERE o.participant=actor
     AND (d.alert_id IS NULL OR (d.acknowledged_at IS NULL AND d.next_at<=v_now AND d.lease_until<=v_now))
   ORDER BY o.created_at, o.alert_id
   LIMIT 1
   FOR UPDATE OF o SKIP LOCKED
 ),
 leased AS (
   INSERT INTO public.liquidity_alert_delivery AS d(alert_id,attempts,lease_token,lease_until,next_at)
   SELECT c.alert_id, 1, v_token, v_until, v_until FROM candidate c
   ON CONFLICT(alert_id) DO UPDATE
     SET attempts=d.attempts+1, lease_token=v_token, lease_until=v_until, next_at=v_until
     WHERE d.acknowledged_at IS NULL AND d.next_at<=v_now AND d.lease_until<=v_now
   RETURNING d.alert_id, d.lease_token, d.attempts, d.lease_until
 )
 SELECT o.alert_id, o.participant, o.sequence, o.severity, o.payload, o.created_at, l.lease_token, l.attempts, l.lease_until
 FROM leased l JOIN public.liquidity_alert_outbox o ON o.alert_id=l.alert_id;
END $$;

-- V104: Read max retry delay from ipn_settings instead of hardcoded 86400.
CREATE OR REPLACE FUNCTION public.liquidity_outbox_nack(actor text, p_alert_id uuid, p_lease_token uuid, retry_seconds integer) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
 v_now timestamptz := clock_timestamp();
 v_max_retry integer := public.ipn_setting('liquidity_webhook_max_retry_seconds')::integer;
 v_updated integer;
BEGIN
 IF retry_seconds IS NULL OR retry_seconds < 0 OR retry_seconds > v_max_retry THEN
   RAISE EXCEPTION 'invalid retry seconds' USING ERRCODE='22023';
 END IF;
 UPDATE public.liquidity_alert_delivery d
   SET lease_until=v_now, next_at=v_now + (retry_seconds * interval '1 second')
   FROM public.liquidity_alert_outbox o
   WHERE d.alert_id=o.alert_id AND o.participant=actor
     AND d.alert_id=p_alert_id AND d.lease_token=p_lease_token
     AND d.acknowledged_at IS NULL AND v_now<=d.lease_until;
 GET DIAGNOSTICS v_updated = ROW_COUNT;
 RETURN v_updated = 1;
END $$;

-- V105: Read overdue sweep max batch bound from ipn_settings instead of hardcoded 1000.
CREATE OR REPLACE FUNCTION public.dispute_escalate_overdue(p_limit integer) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
 v_min integer;
 v_max integer;
 lim integer;
 rec record;
 moved integer := 0;
BEGIN
 PERFORM public.ipn_exclusive_service_role('ipn_app');
 PERFORM public.gov_read_committed();
 SELECT min_value::integer, max_value::integer INTO STRICT v_min, v_max
   FROM public.ipn_settings WHERE key='dispute_overdue_sweep_batch';
 lim := least(greatest(coalesce(p_limit, public.ipn_setting('dispute_overdue_sweep_batch')::integer), v_min), v_max);
 FOR rec IN
   SELECT d.original_uetr
   FROM public.dispute_case_deadlines d
   WHERE d.escalated_at IS NULL
     AND d.response_deadline_at <= clock_timestamp()
     AND NOT EXISTS(SELECT 1 FROM public.iso_recall_resolutions r WHERE r.original_uetr=d.original_uetr AND r.outcome<>'PDCR')
   ORDER BY d.response_deadline_at, d.original_uetr
   LIMIT lim
   FOR UPDATE OF d SKIP LOCKED
 LOOP
   PERFORM public.lock_ipn_transfer(rec.original_uetr);
   IF NOT EXISTS(SELECT 1 FROM public.iso_recall_resolutions r WHERE r.original_uetr=rec.original_uetr AND r.outcome<>'PDCR') THEN
     UPDATE public.dispute_case_deadlines d
       SET escalated_at=clock_timestamp(), escalated_by='SYSTEM_SLA', escalation_reason='SLA_BREACHED'
       WHERE d.original_uetr=rec.original_uetr AND d.escalated_at IS NULL;
     IF FOUND THEN moved := moved + 1; END IF;
   END IF;
 END LOOP;
 RETURN moved;
END $$;

-- V106: Read retraction guard minimum sample size from ipn_settings instead of hardcoded 4.
CREATE OR REPLACE FUNCTION public.gateway_fraud_mark_query(actor text, p_target text, p_account text)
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
 v_min_sample integer := public.ipn_setting('fraud_mark_retraction_min_sample')::integer;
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
          (coalesce(h.total_marks,0) >= v_min_sample AND (coalesce(h.flagged_marks,0) * 100.0 / h.total_marks) > v_guard) AS downgraded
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
