-- V112: Eliminate all remaining live hardcoded operational policies, timezones,
-- fallback thresholds, windows, and page/lease limits across PostgreSQL functions and table defaults.
-- All operational settings are governed in public.ipn_settings / public.ipn_text_settings.

-- ============================================================================
-- 1. Register newly governed operational settings in public.ipn_settings
-- ============================================================================
ALTER TABLE public.ipn_settings DROP CONSTRAINT ipn_settings_unit_check;
ALTER TABLE public.ipn_settings ADD CONSTRAINT ipn_settings_unit_check
  CHECK (unit IN ('seconds','count','GHS','currency','percent','basis_points','days'));

INSERT INTO public.ipn_settings(key,value,unit,min_value,max_value,description) VALUES
 ('participant_default_per_transfer',10000,'currency',1,1000000000,
  'Default per-transfer limit applied to newly onboarded participants when omitted (V112).'),
 ('participant_default_daily_limit',100000,'currency',1,100000000000,
  'Default daily settlement limit applied to newly onboarded participants when omitted (V112).'),
 ('risk_default_large_amount',5000,'currency',1,1000000000,
  'Default large-payment threshold for participants without an explicit risk_policy_v1 row (V112).'),
 ('risk_default_burst_count',50,'count',2,1000,
  'Default velocity burst count threshold for participants without an explicit risk_policy_v1 row (V112).'),
 ('risk_default_repeat_count',20,'count',2,1000,
  'Default repeated corridor count threshold for participants without an explicit risk_policy_v1 row (V112).'),
 ('risk_default_fanout_count',10,'count',2,1000,
  'Default counterparty fanout threshold for participants without an explicit risk_policy_v1 row (V112).'),
 ('risk_default_minimum_available',0,'currency',0,1000000000,
  'Default minimum available liquidity threshold for risk evaluation and liquidity observation (V112).'),
 ('risk_default_reserved_percent',80,'percent',1,100,
  'Default reserved-liquidity pressure percentage for risk evaluation and liquidity observation (V112).'),
 ('risk_history_window_seconds',660,'seconds',60,86400,
  'Total lookback window in seconds sampled by risk_evaluate for baseline and recent activity (V112).'),
 ('risk_recent_window_seconds',60,'seconds',10,3600,
  'Recent burst/repeat/fanout window in seconds inside risk_evaluate (V112).'),
 ('risk_graph_window_seconds',900,'seconds',60,86400,
  'Lookback window in seconds for reciprocal flow and 3-member cycle detection in risk_evaluate (V112).'),
 ('risk_history_sample_limit',1001,'count',100,50000,
  'Maximum recent participant events sampled by risk_evaluate before marking historyCapped (V112).'),
 ('risk_graph_sample_limit',2001,'count',100,50000,
  'Maximum recent journal entries sampled by risk_evaluate before marking graphCapped (V112).'),
 ('risk_surge_min_baseline',10,'count',1,10000,
  'Minimum baseline events required before BASELINE_SURGE can trigger in risk_evaluate (V112).'),
 ('risk_surge_min_recent',5,'count',1,10000,
  'Minimum recent events required before BASELINE_SURGE can trigger in risk_evaluate (V112).'),
 ('risk_surge_ratio_percent',30,'percent',1,1000,
  'Minimum recent-to-baseline ratio percentage required to trigger BASELINE_SURGE (V112).'),
 ('risk_liquidity_drain_window_seconds',300,'seconds',60,3600,
  'Maximum gap in seconds between consecutive liquidity observations to detect rapid balance drain (V112).'),
 ('risk_liquidity_drain_min_amount',50,'currency',1,1000000000,
  'Minimum absolute available-balance drop required to emit AVAILABLE_BALANCE_DROP (V112).'),
 ('risk_liquidity_drain_drop_percent',50,'percent',1,100,
  'Minimum percentage drop of prior available balance required to emit AVAILABLE_BALANCE_DROP (V112).'),
 ('risk_network_window_seconds',60,'seconds',10,3600,
  'Lookback window in seconds for cross-participant hard cryptographic failure correlation (V112).'),
 ('risk_network_sample_limit',1001,'count',100,50000,
  'Maximum security events sampled by risk_network_observe before marking sample_capped (V112).'),
 ('risk_network_min_events',4,'count',1,1000,
  'Minimum distinct hard-failure requests required to raise a network-wide security signal (V112).'),
 ('risk_network_min_participants',2,'count',1,1000,
  'Minimum distinct affected participants required to raise a network-wide security signal (V112).'),
 ('security_default_hard_threshold',3,'count',2,1000,
  'Default hard cryptographic failure threshold for participants without a security_policy row (V112).'),
 ('security_default_soft_threshold',20,'count',2,10000,
  'Default soft security failure threshold for participants without a security_policy row (V112).'),
 ('security_default_window_seconds',60,'seconds',10,600,
  'Default observation window in seconds for participants without a security_policy row (V112).'),
 ('gateway_claim_max_age_seconds',10,'seconds',1,300,
  'Maximum age in seconds of a gateway verification timestamp accepted by gateway_claim and gateway_mandate (V112).'),
 ('gateway_claim_clock_skew_seconds',1,'seconds',0,60,
  'Maximum forward clock skew in seconds tolerated for verified_at in gateway_claim (V112).'),
 ('gateway_claim_signature_drift_seconds',30,'seconds',1,600,
  'Maximum allowed drift in seconds between signed_at and verified_at in gateway_claim (V112).'),
 ('native_cop_pending_limit',20,'count',1,1000,
  'Maximum pending Confirmation-of-Payee enquiries returned per native_cop_pending poll (V112).'),
 ('claim_webhook_lease_seconds',30,'seconds',5,600,
  'Default and permitted min/max lease duration in seconds for claim webhook delivery (V112).'),
 ('claim_webhook_max_retry_seconds',3600,'seconds',10,86400,
  'Maximum retry backoff delay in seconds permitted by claim_webhook_finish (V112).'),
 ('claim_queue_page_limit',100,'count',1,1000,
  'Maximum page size permitted by claim_gateway_pending and claim_platform_fx_pending (V112).'),
 ('overdue_sweep_max_batch',1000,'count',1,10000,
  'Maximum transfer batch size permitted by ipn_sweep_overdue (V112).'),
 ('scheme_report_max_days',366,'days',1,3660,
  'Maximum inclusive date range in days permitted by scheme_fee_statement and scheme_daily_statistics (V112).')
ON CONFLICT (key) DO NOTHING;

-- ============================================================================
-- 2. Bind table column DEFAULTs to governed public.ipn_setting(...)
-- ============================================================================
ALTER TABLE public.participants
  ALTER COLUMN per_transfer SET DEFAULT public.ipn_setting('participant_default_per_transfer'),
  ALTER COLUMN daily_limit SET DEFAULT public.ipn_setting('participant_default_daily_limit');

ALTER TABLE public.security_policy
  ALTER COLUMN hard_threshold SET DEFAULT public.ipn_setting('security_default_hard_threshold')::integer,
  ALTER COLUMN soft_threshold SET DEFAULT public.ipn_setting('security_default_soft_threshold')::integer,
  ALTER COLUMN window_seconds SET DEFAULT public.ipn_setting('security_default_window_seconds')::integer;

ALTER TABLE public.risk_policy_v1
  ALTER COLUMN large_amount SET DEFAULT public.ipn_setting('risk_default_large_amount'),
  ALTER COLUMN burst_count SET DEFAULT public.ipn_setting('risk_default_burst_count')::integer,
  ALTER COLUMN repeat_count SET DEFAULT public.ipn_setting('risk_default_repeat_count')::integer,
  ALTER COLUMN fanout_count SET DEFAULT public.ipn_setting('risk_default_fanout_count')::integer,
  ALTER COLUMN minimum_available SET DEFAULT public.ipn_setting('risk_default_minimum_available'),
  ALTER COLUMN reserved_percent SET DEFAULT public.ipn_setting('risk_default_reserved_percent')::integer;

ALTER TABLE public.customer_risk_policy
  ALTER COLUMN large_amount SET DEFAULT public.ipn_setting('customer_large_amount_default'),
  ALTER COLUMN new_payee_amount SET DEFAULT public.ipn_setting('customer_new_payee_amount_default'),
  ALTER COLUMN new_payee_hours SET DEFAULT public.ipn_setting('customer_new_payee_hours_default')::integer,
  ALTER COLUMN flood_count SET DEFAULT public.ipn_setting('customer_flood_count_default')::integer,
  ALTER COLUMN flood_window_seconds SET DEFAULT public.ipn_setting('customer_flood_window_seconds_default')::integer,
  ALTER COLUMN flood_amount SET DEFAULT public.ipn_setting('customer_flood_amount_default');

-- ============================================================================
-- 3. Eliminate all remaining hardcoded 'Africa/Accra' timezone literals
-- ============================================================================
CREATE OR REPLACE FUNCTION public.ipn_claim_reserve(cid uuid) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE i public.id_claim_intents%ROWTYPE; a public.id_claim_funding_authorizations%ROWTYPE; cap numeric; stamp timestamptz; slot smallint;
BEGIN
 IF NOT public.ipn_exclusive_service_role('ipn_app') THEN RAISE EXCEPTION 'exclusive clearing role required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 IF cid IS NULL THEN RAISE EXCEPTION 'claim required' USING ERRCODE='22023'; END IF;
 SELECT * INTO i FROM public.id_claim_intents WHERE claim_id=cid;
 IF NOT FOUND THEN RAISE EXCEPTION 'claim unavailable' USING ERRCODE='P3501'; END IF;
 PERFORM public.gov_assert_open(i.sponsor,i.sponsor);
 PERFORM pg_advisory_xact_lock(hashtextextended('claim-hold:'||cid::text,730073));
 IF EXISTS(SELECT 1 FROM public.id_claim_local_releases WHERE claim_id=cid) THEN RETURN 'LOCAL_COMPLETED'; END IF;
 IF EXISTS(SELECT 1 FROM public.id_claim_local_dispatch WHERE claim_id=cid) THEN RETURN 'LOCAL_PENDING'; END IF;
 IF EXISTS(SELECT 1 FROM public.id_claim_conversions WHERE claim_id=cid) THEN RETURN 'CONVERTED'; END IF;
 IF EXISTS(SELECT 1 FROM public.id_claim_expirations WHERE claim_id=cid) THEN RETURN 'EXPIRED'; END IF;
 IF EXISTS(SELECT 1 FROM public.id_claim_holds WHERE claim_id=cid) THEN RETURN 'RESERVED'; END IF;
 SELECT * INTO a FROM public.claim_effective_funding WHERE claim_id=cid;
 IF NOT FOUND OR a.sponsor IS DISTINCT FROM i.sponsor OR a.intent_digest IS DISTINCT FROM i.intent_digest
 THEN RAISE EXCEPTION 'independent funding authorization required' USING ERRCODE='P3501'; END IF;
 SELECT per_transfer INTO cap FROM public.participants WHERE id=i.sponsor AND status='ACTIVE' FOR SHARE;
 IF NOT FOUND OR EXISTS(SELECT 1 FROM public.participant_lifecycle WHERE participant=i.sponsor)
 THEN RAISE EXCEPTION 'participant unavailable' USING ERRCODE='P3404'; END IF;
 IF i.amount>cap THEN RAISE EXCEPTION 'per-transfer limit exceeded' USING ERRCODE='P3405'; END IF;
 stamp:=clock_timestamp();
 IF i.expires_at<=stamp OR a.signed_at>stamp OR a.verified_at>stamp OR a.verified_at<a.signed_at OR
    a.signed_at<stamp-public.ipn_setting('claim_signature_freshness_seconds')*interval '1 second'
 THEN RAISE EXCEPTION 'expired funding authorization' USING ERRCODE='P3503'; END IF;
 PERFORM 1 FROM public.participant_signing_keys k JOIN public.participant_certificates c ON c.participant=k.participant
 JOIN public.participant_key_attestations t ON t.participant=k.participant AND t.key_id=k.key_id
 WHERE k.participant=i.sponsor AND k.key_id=a.key_id AND c.fingerprint=a.cert_fingerprint
 AND k.revoked_at IS NULL AND c.revoked_at IS NULL
 AND a.signed_at>=greatest(k.valid_from,c.valid_from) AND stamp<least(k.valid_until,c.valid_until)
 FOR SHARE OF k,c,t;
 IF NOT FOUND THEN RAISE EXCEPTION 'funding credential unavailable' USING ERRCODE='P3503'; END IF;
 slot:=public.position_take(i.sponsor,cid,i.amount);
 stamp:=clock_timestamp();
 IF i.expires_at<=stamp OR a.signed_at<stamp-public.ipn_setting('claim_signature_freshness_seconds')*interval '1 second' OR NOT EXISTS(
  SELECT 1 FROM public.participant_signing_keys k JOIN public.participant_certificates c ON c.participant=k.participant
  WHERE k.participant=i.sponsor AND k.key_id=a.key_id AND c.fingerprint=a.cert_fingerprint AND stamp<least(k.valid_until,c.valid_until))
 THEN RAISE EXCEPTION 'expired funding authorization' USING ERRCODE='P3503'; END IF;
 INSERT INTO public.id_claim_holds(claim_id,sponsor,amount,stripe,reserved_at) VALUES(cid,i.sponsor,i.amount,slot,stamp);
 PERFORM public.charge_admission_quota(i.sponsor,(stamp AT TIME ZONE public.ipn_text_setting('settlement_timezone'))::date,slot,i.amount);
 IF clock_timestamp()>=i.expires_at OR clock_timestamp()>a.signed_at+public.ipn_setting('claim_signature_freshness_seconds')*interval '1 second' THEN
  RAISE EXCEPTION 'expired funding authorization' USING ERRCODE='P3503'; END IF;
 RETURN 'RESERVED';
END $$;

CREATE OR REPLACE FUNCTION public.participant_quota_respread() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE d date; k integer; used numeric; remaining numeric; share numeric;
BEGIN
 IF NEW.daily_limit IS NOT DISTINCT FROM OLD.daily_limit THEN RETURN NEW; END IF;
 FOR d IN SELECT DISTINCT business_day FROM public.participant_daily_usage
          WHERE participant=NEW.id AND business_day>=(clock_timestamp() AT TIME ZONE public.ipn_text_setting('settlement_timezone'))::date ORDER BY 1 LOOP
   PERFORM 1 FROM public.participant_daily_usage WHERE participant=NEW.id AND business_day=d ORDER BY stripe FOR UPDATE;
   SELECT count(*),sum(admitted) INTO k,used FROM public.participant_daily_usage WHERE participant=NEW.id AND business_day=d;
   remaining:=greatest(NEW.daily_limit-used,0); share:=trunc(remaining/k,4);
   UPDATE public.participant_daily_usage SET allowance=admitted+share+CASE WHEN stripe=0 THEN remaining-share*k ELSE 0 END
   WHERE participant=NEW.id AND business_day=d;
 END LOOP;
 RETURN NEW;
END $$;

CREATE OR REPLACE FUNCTION public.scheme_fee_statement(from_day date,to_day date)
RETURNS TABLE(participant text,day date,payments bigint,fees numeric)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE tz text := public.ipn_text_setting('settlement_timezone');
BEGIN
 IF NOT public.scheme_operator_authorized() THEN RAISE EXCEPTION 'operator authority required' USING ERRCODE='42501'; END IF;
 IF from_day IS NULL OR to_day IS NULL OR to_day<from_day OR to_day-from_day>public.ipn_setting('scheme_report_max_days')::integer
 THEN RAISE EXCEPTION 'invalid period' USING ERRCODE='22023'; END IF;
 RETURN QUERY SELECT f.participant,(f.accrued_at AT TIME ZONE tz)::date,count(*),sum(f.amount)
 FROM public.scheme_fee_accruals f
 WHERE f.accrued_at>=(from_day::timestamp AT TIME ZONE tz) AND f.accrued_at<((to_day+1)::timestamp AT TIME ZONE tz)
 GROUP BY 1,2 ORDER BY 2,1;
END $$;

CREATE OR REPLACE FUNCTION public.scheme_daily_statistics(from_day date,to_day date)
RETURNS TABLE(day date,submitted bigint,settled bigint,rejected bigint,in_flight bigint,settled_value numeric,
              median_settle_ms numeric,p95_settle_ms numeric,participants_active bigint)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE tz text := public.ipn_text_setting('settlement_timezone');
BEGIN
 IF NOT public.scheme_operator_authorized() THEN RAISE EXCEPTION 'operator authority required' USING ERRCODE='42501'; END IF;
 IF from_day IS NULL OR to_day IS NULL OR to_day<from_day OR to_day-from_day>public.ipn_setting('scheme_report_max_days')::integer
 THEN RAISE EXCEPTION 'invalid period' USING ERRCODE='22023'; END IF;
 RETURN QUERY
 SELECT (t.created_at AT TIME ZONE tz)::date,count(*),
  count(*) FILTER (WHERE t.state='SETTLED_FINAL'),count(*) FILTER (WHERE t.state='REJECTED'),
  count(*) FILTER (WHERE t.state IN ('AWAITING','PENDING_INQUIRY')),
  coalesce(sum(t.amount) FILTER (WHERE t.state='SETTLED_FINAL'),0),
  round((percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM t.decided_at-t.created_at)*1000)
         FILTER (WHERE t.state='SETTLED_FINAL'))::numeric,1),
  round((percentile_cont(0.95) WITHIN GROUP (ORDER BY extract(epoch FROM t.decided_at-t.created_at)*1000)
         FILTER (WHERE t.state='SETTLED_FINAL'))::numeric,1),
  count(DISTINCT t.sender)
 FROM public.transfers t
 WHERE t.created_at>=(from_day::timestamp AT TIME ZONE tz) AND t.created_at<((to_day+1)::timestamp AT TIME ZONE tz)
 GROUP BY 1 ORDER BY 1;
END $$;

-- ============================================================================
-- 4. Govern risk_evaluate, risk_liquidity_observe, risk_network_observe & security_evaluate
-- ============================================================================
CREATE OR REPLACE FUNCTION public.risk_evaluate(actor text) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE p public.risk_policy_v1%ROWTYPE; ev public.participant_event%ROWTYPE;
 cursor_seq bigint; recent_n integer; prior_n integer; repeat_n integer; fanout_n integer; sample_n integer;
 graph_n integer; reciprocal boolean; triangle boolean; avail numeric; held numeric; observed timestamptz;
 points integer:=0; why text[]:=ARRAY[]::text[]; cfg jsonb; feat jsonb;
 v_hist_win interval := public.ipn_setting('risk_history_window_seconds') * interval '1 second';
 v_recent_win interval := public.ipn_setting('risk_recent_window_seconds') * interval '1 second';
 v_graph_win interval := public.ipn_setting('risk_graph_window_seconds') * interval '1 second';
 v_hist_lim integer := public.ipn_setting('risk_history_sample_limit')::integer;
 v_graph_lim integer := public.ipn_setting('risk_graph_sample_limit')::integer;
 v_surge_base integer := public.ipn_setting('risk_surge_min_baseline')::integer;
 v_surge_rec integer := public.ipn_setting('risk_surge_min_recent')::integer;
 v_surge_pct integer := public.ipn_setting('risk_surge_ratio_percent')::integer;
BEGIN
 IF NOT public.risk_authorized(true) THEN RAISE EXCEPTION 'risk worker required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 IF actor IS NULL OR NOT EXISTS(SELECT 1 FROM public.participants WHERE id=actor)
 THEN RAISE EXCEPTION 'unknown participant' USING ERRCODE='22023'; END IF;
 PERFORM public.project_participant_events(actor, NULL);
 INSERT INTO public.risk_cursor_v1 VALUES(actor,0) ON CONFLICT DO NOTHING;
 SELECT last_sequence INTO STRICT cursor_seq FROM public.risk_cursor_v1 WHERE participant=actor FOR UPDATE;
 SELECT * INTO ev FROM public.participant_event e WHERE e.recipient=actor AND e.sender=actor
 AND e.kind='TRANSFER_RESERVED' AND e.sequence>cursor_seq
 ORDER BY e.sequence LIMIT 1;
 IF NOT FOUND THEN RETURN -1; END IF;
 SELECT * INTO p FROM public.risk_policy_v1 WHERE participant=actor;
 IF NOT FOUND THEN
  p.participant:=actor;
  p.large_amount:=public.ipn_setting('risk_default_large_amount');
  p.burst_count:=public.ipn_setting('risk_default_burst_count')::integer;
  p.repeat_count:=public.ipn_setting('risk_default_repeat_count')::integer;
  p.fanout_count:=public.ipn_setting('risk_default_fanout_count')::integer;
  p.minimum_available:=public.ipn_setting('risk_default_minimum_available');
  p.reserved_percent:=public.ipn_setting('risk_default_reserved_percent')::integer;
 END IF;
 cfg:=to_jsonb(p);
 WITH sample AS MATERIALIZED (
  SELECT e.receiver,e.emitted_at FROM public.participant_event e
  WHERE e.recipient=actor AND e.sender=actor AND e.kind='TRANSFER_RESERVED'
  AND e.sequence<=ev.sequence AND e.emitted_at >= ev.emitted_at-v_hist_win
  ORDER BY e.emitted_at DESC,e.sequence DESC LIMIT v_hist_lim
 )
 SELECT count(*)::integer,count(*) FILTER(WHERE emitted_at>ev.emitted_at-v_recent_win)::integer,
  count(*) FILTER(WHERE emitted_at<=ev.emitted_at-v_recent_win)::integer,
  count(*) FILTER(WHERE receiver=ev.receiver AND emitted_at>ev.emitted_at-v_recent_win)::integer,
  count(DISTINCT receiver) FILTER(WHERE emitted_at>ev.emitted_at-v_recent_win)::integer
 INTO sample_n,recent_n,prior_n,repeat_n,fanout_n FROM sample;
 WITH recent_journal AS MATERIALIZED (
  SELECT j.debit,j.credit,j.transfer FROM public.journal j ORDER BY j.seq DESC LIMIT v_graph_lim
 ), edges AS MATERIALIZED (
  SELECT DISTINCT j.debit,j.credit FROM recent_journal j JOIN public.transfers t ON t.id=j.transfer
  WHERE t.state='SETTLED_FINAL' AND t.decided_at >= ev.emitted_at-v_graph_win
    AND t.decided_at <= greatest(ev.emitted_at, clock_timestamp())
 )
 SELECT (SELECT count(*)::integer FROM recent_journal),
  EXISTS(SELECT 1 FROM edges e WHERE e.debit=ev.receiver AND e.credit=actor),
  EXISTS(SELECT 1 FROM edges x JOIN edges y ON x.credit=y.debit
  WHERE x.debit=ev.receiver AND y.credit=actor AND x.credit NOT IN(actor,ev.receiver))
 INTO graph_n,reciprocal,triangle;
 SELECT available,reserved INTO STRICT avail,held FROM public.positions WHERE participant=actor;
 observed:=clock_timestamp();
 IF ev.amount>=p.large_amount THEN points:=points+25;why:=array_append(why,'LARGE_AMOUNT'); END IF;
 IF recent_n>=p.burst_count THEN points:=points+20;why:=array_append(why,'VELOCITY_BURST'); END IF;
 IF sample_n<v_hist_lim AND prior_n>=v_surge_base AND recent_n>=v_surge_rec AND recent_n*100>=v_surge_pct*prior_n
 THEN points:=points+20;why:=array_append(why,'BASELINE_SURGE'); END IF;
 IF repeat_n>=p.repeat_count THEN points:=points+15;why:=array_append(why,'REPEATED_CORRIDOR'); END IF;
 IF fanout_n>=p.fanout_count THEN points:=points+15;why:=array_append(why,'COUNTERPARTY_FANOUT'); END IF;
 IF reciprocal THEN points:=points+10;why:=array_append(why,'RECIPROCAL_FLOW'); END IF;
 IF triangle THEN points:=points+25;why:=array_append(why,'THREE_MEMBER_CYCLE'); END IF;
 IF avail<p.minimum_available THEN points:=points+20;why:=array_append(why,'LOW_LIQUIDITY'); END IF;
 IF avail+held>0 AND held*100>=(avail+held)*p.reserved_percent
 THEN points:=points+20;why:=array_append(why,'RESERVATION_PRESSURE'); END IF;
 feat:=jsonb_build_object('profile','RULES_V1','eventTime',ev.emitted_at,'amount',ev.amount,'currency',public.ipn_text_setting('settlement_currency'),
 'counterparty',ev.receiver,'recentCount',recent_n,'baselineCount',prior_n,'repeatCount',repeat_n,'fanoutCount',fanout_n,
 'historyCapped',sample_n>=v_hist_lim,'graphCapped',graph_n>=v_graph_lim,'reciprocal',reciprocal,'cycle',triangle,
 'liquidityObservedAt',observed,'available',avail,'reserved',held);
 INSERT INTO public.risk_assessments_v1(participant,sequence,transfer,score,reasons,features,policy)
 VALUES(actor,ev.sequence,ev.transfer,least(points,100),why,feat,cfg);
 UPDATE public.risk_cursor_v1 SET last_sequence=ev.sequence WHERE participant=actor;
 RETURN least(points,100);
END $$;

CREATE OR REPLACE FUNCTION public.risk_liquidity_observe(actor text) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE stamp timestamptz; b bigint; a numeric; h numeric; prev public.risk_liquidity_samples%ROWTYPE;
 floor_amount numeric; reserve_pct integer; why text[]:=ARRAY[]::text[];
 v_drain_win interval := public.ipn_setting('risk_liquidity_drain_window_seconds') * interval '1 second';
 v_drain_min numeric := public.ipn_setting('risk_liquidity_drain_min_amount');
 v_drain_pct numeric := public.ipn_setting('risk_liquidity_drain_drop_percent');
BEGIN
 IF NOT public.risk_authorized(true) THEN RAISE EXCEPTION 'risk worker required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 PERFORM pg_advisory_xact_lock(140029,hashtext(actor));
 stamp:=clock_timestamp();b:=floor(extract(epoch FROM stamp)/60)::bigint;
 IF EXISTS(SELECT 1 FROM public.risk_liquidity_samples WHERE participant=actor AND minute_bucket>=b) THEN RETURN -1; END IF;
 SELECT available,reserved INTO STRICT a,h FROM public.positions WHERE participant=actor;
 SELECT coalesce(p.minimum_available, public.ipn_setting('risk_default_minimum_available')),
        coalesce(p.reserved_percent, public.ipn_setting('risk_default_reserved_percent')::integer)
 INTO floor_amount,reserve_pct
 FROM public.participants x LEFT JOIN public.risk_policy_v1 p ON p.participant=x.id WHERE x.id=actor;
 SELECT * INTO prev FROM public.risk_liquidity_samples WHERE participant=actor ORDER BY minute_bucket DESC LIMIT 1;
 IF a<floor_amount THEN why:=array_append(why,'LOW_LIQUIDITY'); END IF;
 IF a+h>0 AND h*100>=(a+h)*reserve_pct THEN why:=array_append(why,'RESERVATION_PRESSURE'); END IF;
 IF prev.observed_at BETWEEN stamp-v_drain_win AND stamp
 AND prev.available-a>=v_drain_min AND (prev.available-a)*100>=prev.available*v_drain_pct
 THEN why:=array_append(why,'AVAILABLE_BALANCE_DROP'); END IF;
 INSERT INTO public.risk_liquidity_samples VALUES(actor,b,stamp,a,h,prev.available,prev.observed_at,why);
 RETURN cardinality(why);
END $$;

CREATE OR REPLACE FUNCTION public.risk_network_observe() RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE stamp timestamptz; b bigint; n integer; m integer; sampled integer;
 v_win interval := public.ipn_setting('risk_network_window_seconds') * interval '1 second';
 v_lim integer := public.ipn_setting('risk_network_sample_limit')::integer;
 v_min_ev integer := public.ipn_setting('risk_network_min_events')::integer;
 v_min_part integer := public.ipn_setting('risk_network_min_participants')::integer;
BEGIN
 IF NOT public.risk_authorized(true) THEN RAISE EXCEPTION 'risk worker required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 PERFORM pg_advisory_xact_lock(140029,0);
 stamp:=clock_timestamp();b:=floor(extract(epoch FROM stamp)/60)::bigint;
 IF EXISTS(SELECT 1 FROM public.risk_network_samples WHERE minute_bucket>=b) THEN RETURN false; END IF;
 WITH sample AS MATERIALIZED (
  SELECT participant,request_id FROM public.security_events
  WHERE signal IN ('DIGEST_MISMATCH','SIGNATURE_INVALID') AND observed_at BETWEEN stamp-v_win AND stamp
  ORDER BY observed_at DESC,participant,sequence LIMIT v_lim
 )
 SELECT count(*)::integer,count(DISTINCT (participant,request_id))::integer,count(DISTINCT participant)::integer
 INTO sampled,n,m FROM sample;
 INSERT INTO public.risk_network_samples VALUES(b,stamp,n,m,sampled>=v_lim,n>=v_min_ev AND m>=v_min_part);
 RETURN n>=v_min_ev AND m>=v_min_part;
END $$;

CREATE OR REPLACE FUNCTION public.security_evaluate(actor text) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE p public.security_policy%ROWTYPE; cutoff bigint; highwater bigint; hard bigint; soft bigint; result text; paused_now boolean;
BEGIN
 IF NOT public.security_monitor_authorized() THEN RAISE EXCEPTION 'security monitor required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 IF actor IS NULL OR actor='*' OR NOT EXISTS(SELECT 1 FROM public.participants WHERE id=actor)
 THEN RAISE EXCEPTION 'invalid participant' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(140026,hashtext(actor));
 SELECT * INTO p FROM public.security_policy WHERE participant=actor;
 IF NOT FOUND THEN
  p.auto_pause:=false;
  p.hard_threshold:=public.ipn_setting('security_default_hard_threshold')::integer;
  p.soft_threshold:=public.ipn_setting('security_default_soft_threshold')::integer;
  p.window_seconds:=public.ipn_setting('security_default_window_seconds')::integer;
 END IF;
 SELECT coalesce(max(through_sequence),0) INTO cutoff FROM public.security_incidents WHERE participant=actor;
 SELECT max(sequence),count(DISTINCT request_id) FILTER(WHERE signal IN ('DIGEST_MISMATCH','SIGNATURE_INVALID')),
  count(DISTINCT request_id) FILTER(WHERE signal IN ('CREDENTIAL_INVALID','MESSAGE_REJECTED','IDENTITY_CONFLICT'))
 INTO highwater,hard,soft FROM public.security_events WHERE participant=actor AND sequence>cutoff
 AND observed_at>=clock_timestamp()-make_interval(secs=>p.window_seconds);
 IF highwater IS NULL OR (hard<p.hard_threshold AND soft<p.soft_threshold) THEN RETURN 'NONE'; END IF;
 result:='ALERT';
 IF p.auto_pause AND hard>=p.hard_threshold THEN
   PERFORM pg_advisory_xact_lock_shared(140014,1);
   PERFORM pg_advisory_xact_lock(140015,hashtext(actor));
   SELECT EXISTS(SELECT 1 FROM public.governance_controls WHERE scope=actor AND paused) INTO paused_now;
   IF paused_now THEN result:='ALREADY_PAUSED';
   ELSE
     INSERT INTO public.governance_controls AS g VALUES(actor,true,1)
       ON CONFLICT(scope) DO UPDATE SET paused=true,revision=g.revision+1;
     INSERT INTO public.governance_audit(action,actor,target,reason)
       VALUES('AUTO_SCOPED_PAUSE',session_user,actor,'Independent cryptographic verification failures');
     result:='SCOPED_PAUSE';
   END IF;
 END IF;
 INSERT INTO public.security_incidents(participant,through_sequence,hard_count,soft_count,action)
 VALUES(actor,highwater,hard,soft,result);
 RETURN result;
END $$;

-- ============================================================================
-- 5. Govern gateway freshness windows, CoP page limit, claim queues, webhooks & sweep cap
-- ============================================================================
CREATE OR REPLACE FUNCTION public.gateway_claim(actor text,req uuid,kid text,cert text,op text,digest bytea,
 signed_exact text,verified timestamptz,payload bytea,pq bytea,ec bytea) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
 v_max_age interval := public.ipn_setting('gateway_claim_max_age_seconds') * interval '1 second';
 v_skew interval := public.ipn_setting('gateway_claim_clock_skew_seconds') * interval '1 second';
 v_drift numeric := public.ipn_setting('gateway_claim_signature_drift_seconds');
BEGIN
 PERFORM public.gateway_lock_actor(actor);
 IF NOT EXISTS(SELECT 1 FROM public.locked_ingress_credentials(actor,kid,cert)) THEN RETURN false; END IF;
 IF verified NOT BETWEEN clock_timestamp()-v_max_age AND clock_timestamp()+v_skew
 OR abs(extract(epoch FROM (signed_exact::timestamptz-verified)))>v_drift THEN RETURN false; END IF;
 INSERT INTO public.authenticated_requests(participant,request_id,key_id,cert_fingerprint,operation,message_digest,signed_at,signed_at_exact,verified_at)
 VALUES(actor,req,kid,cert,op,digest,signed_exact::timestamptz,signed_exact,verified) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RETURN false; END IF;
 INSERT INTO public.ingress_inbox(participant,request_id,body,pq_signature,ec_signature)
 VALUES(actor,req,payload,pq,ec);
 RETURN true;
END $$;

CREATE OR REPLACE FUNCTION public.gateway_mandate(actor text,req uuid,payee text,tid uuid,amt numeric) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF actor IS NULL OR public.gateway_bound_actor() IS DISTINCT FROM actor THEN
   RAISE EXCEPTION 'only the participant gateway may record a debit mandate' USING ERRCODE='42501';
 END IF;
 IF NOT EXISTS (SELECT 1 FROM public.authenticated_requests a JOIN public.ingress_inbox i USING (participant,request_id)
                WHERE a.participant=actor AND a.request_id=req
                  AND a.verified_at>=clock_timestamp()-public.ipn_setting('gateway_claim_max_age_seconds')*interval '1 second') THEN
   RAISE EXCEPTION 'mandate requires a fresh admitted claim' USING ERRCODE='P3401';
 END IF;
 INSERT INTO public.debit_mandates(participant,request_id,receiver,transfer_id,amount) VALUES (actor,req,payee,tid,amt);
END;
$f$;

CREATE OR REPLACE FUNCTION public.native_cop_pending(actor text)
RETURNS TABLE(lookup_id uuid,requester text,account text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT q.lookup_id,q.requester,q.account FROM public.native_cop_queries q
 WHERE q.recipient=actor AND q.expires_at>clock_timestamp()
 AND public.native_participant_available(q.requester,q.recipient)
 AND NOT EXISTS(SELECT 1 FROM public.native_cop_answers a WHERE a.lookup_id=q.lookup_id)
 ORDER BY q.created_at,q.lookup_id LIMIT public.ipn_setting('native_cop_pending_limit')::integer
$$;

CREATE OR REPLACE FUNCTION public.claim_webhook_lease(lease_seconds integer)
RETURNS TABLE(event_id uuid,platform text,sponsor text,claim_id uuid,platform_reference uuid,amount numeric,kind text,
 occurred_at timestamptz,lease_token uuid,attempts bigint,checked_at timestamptz,lease_until timestamptz,key_id text,
 ml_dsa bytea,ecdsa bytea,key_until timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE scope public.claim_webhook_principals%ROWTYPE;chosen uuid;token uuid;stamp timestamptz;until_at timestamptz;
 v_min integer; v_max integer;
BEGIN
 scope:=public.claim_webhook_scope();
 PERFORM public.gov_read_committed();
 PERFORM pg_advisory_xact_lock_shared(140014,1);
 IF pg_is_in_recovery() OR NOT EXISTS(SELECT 1 FROM public.recovery_state WHERE singleton AND NOT recovering)
 THEN RAISE EXCEPTION 'recovery fence active' USING ERRCODE='P3001'; END IF;
 SELECT min_value::integer, max_value::integer INTO STRICT v_min, v_max
   FROM public.ipn_settings WHERE key='claim_webhook_lease_seconds';
 IF lease_seconds IS NULL OR lease_seconds NOT BETWEEN v_min AND v_max THEN RAISE EXCEPTION 'invalid lease duration' USING ERRCODE='22023'; END IF;
 stamp:=clock_timestamp();until_at:=least(stamp+lease_seconds*interval '1 second',scope.valid_until);
 IF until_at<=stamp THEN RETURN; END IF;
 SELECT e.event_id INTO chosen FROM public.claim_webhook_events e LEFT JOIN public.claim_webhook_delivery d ON d.event_id=e.event_id
 WHERE e.platform=scope.platform AND e.sponsor=scope.sponsor AND d.acknowledged_at IS NULL
 AND (d.event_id IS NULL OR (d.lease_until<=stamp AND d.next_at<=stamp))
 ORDER BY e.occurred_at,e.event_id LIMIT 1 FOR UPDATE OF e SKIP LOCKED;
 IF NOT FOUND THEN RETURN; END IF;
 token:=gen_random_uuid();
 INSERT INTO public.claim_webhook_delivery(event_id,attempts,lease_token,lease_until,next_at)
 VALUES(chosen,1,token,until_at,until_at)
 ON CONFLICT ON CONSTRAINT claim_webhook_delivery_pkey DO UPDATE SET attempts=public.claim_webhook_delivery.attempts+1,
 lease_token=token,lease_until=until_at,next_at=until_at
 WHERE public.claim_webhook_delivery.acknowledged_at IS NULL AND public.claim_webhook_delivery.lease_until<=stamp AND public.claim_webhook_delivery.next_at<=stamp;
 IF NOT FOUND THEN RETURN; END IF;
 RETURN QUERY SELECT e.event_id,e.platform,e.sponsor,e.claim_id,e.platform_reference,e.amount,e.kind,e.occurred_at,
 d.lease_token,d.attempts,stamp,d.lease_until,scope.key_id,scope.ml_dsa,scope.ecdsa,scope.valid_until
 FROM public.claim_webhook_events e JOIN public.claim_webhook_delivery d ON d.event_id=e.event_id WHERE e.event_id=chosen;
END $$;

CREATE OR REPLACE FUNCTION public.claim_webhook_finish(eid uuid,token uuid,success boolean,retry_seconds integer) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE scope public.claim_webhook_principals%ROWTYPE;stamp timestamptz;
BEGIN
 scope:=public.claim_webhook_scope();
 PERFORM public.gov_read_committed();
 PERFORM pg_advisory_xact_lock_shared(140014,1);
 IF pg_is_in_recovery() OR NOT EXISTS(SELECT 1 FROM public.recovery_state WHERE singleton AND NOT recovering)
 THEN RAISE EXCEPTION 'recovery fence active' USING ERRCODE='P3001'; END IF;
 IF success IS NULL OR retry_seconds IS NULL
    OR retry_seconds NOT BETWEEN 1 AND public.ipn_setting('claim_webhook_max_retry_seconds')::integer
 THEN RAISE EXCEPTION 'invalid delivery result' USING ERRCODE='22023'; END IF;
 stamp:=clock_timestamp();
 UPDATE public.claim_webhook_delivery d SET acknowledged_at=CASE WHEN success THEN stamp ELSE NULL END,
 next_at=CASE WHEN success THEN stamp ELSE stamp+retry_seconds*interval '1 second' END,
 lease_until=CASE WHEN success THEN d.lease_until ELSE stamp END
 FROM public.claim_webhook_events e WHERE e.event_id=eid AND e.platform=scope.platform AND e.sponsor=scope.sponsor
 AND d.event_id=e.event_id AND d.lease_token=token AND d.acknowledged_at IS NULL AND d.lease_until>stamp;
 RETURN FOUND;
END $$;

CREATE OR REPLACE FUNCTION public.claim_gateway_pending(lim integer) RETURNS TABLE(participant text,request_id uuid,operation text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE lease interval:=public.ipn_setting('claim_gateway_lease_seconds')*interval '1 second';
 v_max integer := public.ipn_setting('claim_queue_page_limit')::integer;
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 IF lim IS NULL OR lim NOT BETWEEN 1 AND v_max THEN RAISE EXCEPTION 'claim gateway page' USING ERRCODE='22023'; END IF;
 RETURN QUERY
 WITH candidates AS (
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
 SELECT c.participant,c.request_id,c.operation FROM claimed c ORDER BY c.accepted_at,c.participant,c.request_id;
END $$;

CREATE OR REPLACE FUNCTION public.claim_platform_fx_pending(partner_id text,lim integer)
RETURNS TABLE(quote_id uuid,claim_id uuid,platform text,platform_reference uuid,sponsor text,currency text,source_amount numeric)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE v_max integer := public.ipn_setting('claim_queue_page_limit')::integer;
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 IF lim IS NULL OR lim NOT BETWEEN 1 AND v_max THEN RAISE EXCEPTION 'invalid FX queue page' USING ERRCODE='22023'; END IF;
 RETURN QUERY SELECT r.quote_id,r.claim_id,r.platform,r.platform_reference,r.sponsor,r.currency,r.source_amount
 FROM public.claim_platform_fx_requests r
 JOIN public.claim_platform_principals p ON p.login=r.principal AND p.platform=r.platform AND p.sponsor=r.sponsor
 JOIN public.claim_fx_routes route ON route.partner=partner_id AND route.sponsor=r.sponsor AND route.currency=r.currency
 WHERE r.deadline>statement_timestamp() AND p.disabled_at IS NULL AND p.allow_foreign
 AND statement_timestamp()>=p.valid_from AND statement_timestamp()<p.valid_until
 AND route.enabled AND r.source_amount=trunc(r.source_amount,route.source_scale)
 AND NOT EXISTS(SELECT 1 FROM public.claim_fx_quotes q WHERE q.quote_id=r.quote_id)
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_intents i WHERE i.claim_id=r.claim_id OR (i.platform=r.platform AND i.platform_reference=r.platform_reference))
 ORDER BY r.requested_at,r.quote_id LIMIT lim;
END $$;

CREATE OR REPLACE FUNCTION public.ipn_sweep_overdue(p_sender text,p_limit int) RETURNS int
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE ids uuid[]; parties text[]; moved int; cutoff timestamptz:=statement_timestamp();
BEGIN
 IF p_limit IS NULL OR p_limit<1 OR p_limit>public.ipn_setting('overdue_sweep_max_batch')::integer THEN
   RAISE EXCEPTION 'expiry batch limit' USING ERRCODE='22023';
 END IF;
 IF p_sender IS NULL THEN
   SELECT array_agg(d.id) INTO ids FROM (
     SELECT t.id FROM public.transfers t WHERE t.state='AWAITING' AND t.deadline<=cutoff
     ORDER BY t.deadline,t.id LIMIT p_limit FOR UPDATE SKIP LOCKED) d;
 ELSE
   SELECT array_agg(d.id) INTO ids FROM (
     SELECT t.id FROM public.transfers t WHERE t.sender=p_sender AND t.state='AWAITING' AND t.deadline<=cutoff
     ORDER BY t.deadline,t.id LIMIT p_limit FOR UPDATE SKIP LOCKED) d;
 END IF;
 IF ids IS NULL THEN RETURN 0; END IF;
 SELECT array_agg(DISTINCT p.party ORDER BY p.party) INTO parties
   FROM public.transfers t CROSS JOIN LATERAL unnest(ARRAY[t.sender,t.receiver]) p(party) WHERE t.id=ANY(ids);
 PERFORM public.lock_participant_event_cursors(parties);
 UPDATE public.transfers SET state='PENDING_INQUIRY' WHERE id=ANY(ids);
 GET DIAGNOSTICS moved = ROW_COUNT;
 RETURN moved;
END $f$;
