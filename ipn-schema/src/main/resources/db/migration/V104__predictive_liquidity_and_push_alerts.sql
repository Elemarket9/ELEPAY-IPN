-- V104: Predictive liquidity management and real-time push alert delivery (PFMI Principle 7).
--
-- Extends V066 reactive LOW/RECOVERED alerts with:
--   1. Rolling net-outflow burn-rate & projected time-to-exhaustion (runway) forecasting using
--      exact numeric(20,4) arithmetic and configurable thresholds in ipn_settings.
--   2. Tiered severity (NORMAL, ADVISORY, WARNING, CRITICAL) with escalation bypass and
--      de-escalation cooldown, plus recommended top-up advisories (never mutating balances: V044).
--   3. Transactional push-alert outbox (liquidity_alert_outbox / liquidity_alert_delivery) with
--      leased delivery, ack/nack backoff, and real-time gateway wake-ups via native_notify_channel.

INSERT INTO public.ipn_settings(key,value,unit,min_value,max_value,description) VALUES
 ('liquidity_burn_window_seconds',900,'seconds',60,86400,
  'Rolling window in seconds over which net outflow burn rate is measured for predictive liquidity forecasting (V104).'),
 ('liquidity_advisory_runway_seconds',3600,'seconds',300,86400,
  'Projected runway in seconds below which an ADVISORY predictive liquidity alert is raised (V104).'),
 ('liquidity_warning_runway_seconds',1800,'seconds',120,43200,
  'Projected runway in seconds below which a WARNING predictive liquidity alert is raised (V104).'),
 ('liquidity_critical_runway_seconds',600,'seconds',60,14400,
  'Projected runway in seconds below which a CRITICAL predictive liquidity alert is raised (V104).'),
 ('liquidity_advisory_utilisation_percent',65,'percent',1,98,
  'Utilisation percentage of funded opening balance that triggers an ADVISORY liquidity alert (V104).'),
 ('liquidity_critical_utilisation_percent',90,'percent',2,99,
  'Utilisation percentage of funded opening balance that triggers a CRITICAL liquidity alert (V104).'),
 ('liquidity_alert_cooldown_seconds',60,'seconds',0,3600,
  'Minimum cooldown in seconds before de-escalating a predictive liquidity alert severity; escalations fire immediately (V104).'),
 ('liquidity_webhook_lease_seconds',30,'seconds',5,600,
  'Default lease duration in seconds for real-time liquidity alert webhook delivery workers (V104).')
ON CONFLICT (key) DO NOTHING;

CREATE TABLE public.liquidity_forecast_state(
 participant text PRIMARY KEY REFERENCES public.participants(id),
 severity text NOT NULL CHECK(severity IN ('NORMAL','ADVISORY','WARNING','CRITICAL')),
 sequence bigint NOT NULL CHECK(sequence>=0),
 changed_at timestamptz NOT NULL
);

CREATE TABLE public.liquidity_forecasts(
 participant text NOT NULL REFERENCES public.participants(id),
 sequence bigint NOT NULL CHECK(sequence>0),
 severity text NOT NULL CHECK(severity IN ('NORMAL','ADVISORY','WARNING','CRITICAL')),
 available numeric(20,4) NOT NULL,
 reserved numeric(20,4) NOT NULL CHECK(reserved>=0),
 opening numeric(20,4) NOT NULL,
 net_outflow_per_minute numeric(20,4) NOT NULL,
 projected_runway_seconds bigint CHECK(projected_runway_seconds IS NULL OR projected_runway_seconds>=0),
 recommended_topup numeric(20,4) NOT NULL CHECK(recommended_topup>=0),
 burn_window_seconds integer NOT NULL CHECK(burn_window_seconds>0),
 measured_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(participant,sequence)
);
CREATE TRIGGER liquidity_forecasts_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON public.liquidity_forecasts
 FOR EACH STATEMENT EXECUTE FUNCTION public.deny_journal_mutation();

CREATE TABLE public.liquidity_alert_outbox(
 alert_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 participant text NOT NULL REFERENCES public.participants(id),
 sequence bigint NOT NULL CHECK(sequence>0),
 severity text NOT NULL CHECK(severity IN ('NORMAL','ADVISORY','WARNING','CRITICAL','LOW','RECOVERED')),
 payload jsonb NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX liquidity_alert_outbox_participant ON public.liquidity_alert_outbox(participant,created_at,alert_id);
CREATE TRIGGER liquidity_alert_outbox_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON public.liquidity_alert_outbox
 FOR EACH STATEMENT EXECUTE FUNCTION public.deny_journal_mutation();

CREATE TABLE public.liquidity_alert_delivery(
 alert_id uuid PRIMARY KEY REFERENCES public.liquidity_alert_outbox(alert_id),
 attempts bigint NOT NULL CHECK(attempts>0),
 lease_token uuid NOT NULL,
 lease_until timestamptz NOT NULL,
 next_at timestamptz NOT NULL,
 acknowledged_at timestamptz,
 CHECK(acknowledged_at IS NULL OR acknowledged_at<=lease_until)
);
CREATE TRIGGER liquidity_alert_delivery_no_delete BEFORE DELETE OR TRUNCATE ON public.liquidity_alert_delivery
 FOR EACH STATEMENT EXECUTE FUNCTION public.deny_journal_mutation();

REVOKE ALL ON public.liquidity_forecast_state,public.liquidity_forecasts,public.liquidity_alert_outbox,public.liquidity_alert_delivery
 FROM PUBLIC,ipn_app,ipn_gateway;
GRANT SELECT ON public.liquidity_forecast_state,public.liquidity_forecasts,public.liquidity_alert_outbox,public.liquidity_alert_delivery
 TO ipn_recovery_reader;

-- Compute a participant's live predictive liquidity snapshot without mutating any state.
CREATE FUNCTION public.liquidity_forecast_compute(actor text)
RETURNS TABLE(
 severity text,
 available numeric(20,4),
 reserved numeric(20,4),
 opening numeric(20,4),
 floor_value numeric(20,4),
 net_outflow_per_minute numeric(20,4),
 projected_runway_seconds bigint,
 recommended_topup numeric(20,4),
 burn_window_seconds integer,
 measured_at timestamptz
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
 v_opening numeric(20,4);
 v_avail numeric(20,4);
 v_res numeric(20,4);
 v_abs_floor numeric(20,4);
 v_floor numeric(20,4);
 v_win integer;
 v_outflow numeric(20,4);
 v_inflow numeric(20,4);
 v_net_out numeric(20,4);
 v_burn_per_min numeric(20,4);
 v_runway bigint;
 v_util numeric;
 v_sev text;
 v_target numeric(20,4);
 v_topup numeric(20,4);
 v_now timestamptz := clock_timestamp();
BEGIN
 IF actor IS NULL OR NOT EXISTS(SELECT 1 FROM public.participants WHERE id=actor) THEN
   RAISE EXCEPTION 'unknown participant' USING ERRCODE='22023';
 END IF;
 SELECT a.opening INTO v_opening FROM public.position_accounts a WHERE a.participant=actor;
 IF NOT FOUND THEN RETURN; END IF;
 SELECT coalesce(sum(s.available),0), coalesce(sum(s.reserved),0)
   INTO v_avail, v_res
   FROM public.position_stripes s WHERE s.participant=actor;

 v_win := public.ipn_setting('liquidity_burn_window_seconds')::integer;
 v_abs_floor := coalesce((SELECT l.minimum_available FROM public.native_liquidity_threshold l WHERE l.participant=actor),0);
 v_floor := greatest(
   v_abs_floor,
   round(greatest(v_opening,0)*(100-public.ipn_setting('liquidity_alert_utilisation_percent'))/100,4)
 );

 SELECT coalesce(sum(t.amount),0) INTO v_outflow
   FROM public.transfers t
   WHERE t.sender=actor AND t.state<>'REJECTED'
     AND t.created_at >= v_now - (v_win * interval '1 second');

 SELECT coalesce(sum(t.amount),0) INTO v_inflow
   FROM public.transfers t
   WHERE t.receiver=actor AND t.state='SETTLED_FINAL'
     AND t.decided_at >= v_now - (v_win * interval '1 second');

 v_net_out := v_outflow - v_inflow;
 v_burn_per_min := round((v_net_out * 60) / v_win, 4);

 IF v_net_out > 0 THEN
   v_runway := least(floor((greatest(v_avail,0) * v_win) / v_net_out), 9223372036854775807::numeric)::bigint;
 ELSE
   v_runway := NULL;
 END IF;

 IF v_opening > 0 THEN
   v_util := ((v_opening - v_avail) * 100.0) / v_opening;
 ELSE
   v_util := CASE WHEN v_avail <= 0 THEN 100.0 ELSE 0.0 END;
 END IF;

 IF (v_abs_floor > 0 AND v_avail < v_abs_floor)
    OR v_util >= public.ipn_setting('liquidity_critical_utilisation_percent')
    OR (v_runway IS NOT NULL AND v_runway <= public.ipn_setting('liquidity_critical_runway_seconds')) THEN
   v_sev := 'CRITICAL';
 ELSIF v_avail < v_floor
    OR v_util >= public.ipn_setting('liquidity_alert_utilisation_percent')
    OR (v_runway IS NOT NULL AND v_runway <= public.ipn_setting('liquidity_warning_runway_seconds')) THEN
   v_sev := 'WARNING';
 ELSIF v_util >= public.ipn_setting('liquidity_advisory_utilisation_percent')
    OR (v_runway IS NOT NULL AND v_runway <= public.ipn_setting('liquidity_advisory_runway_seconds')) THEN
   v_sev := 'ADVISORY';
 ELSE
   v_sev := 'NORMAL';
 END IF;

 v_target := v_floor;
 IF v_burn_per_min > 0 THEN
   v_target := greatest(v_target, round((v_burn_per_min * public.ipn_setting('liquidity_advisory_runway_seconds')) / 60, 4));
 END IF;
 v_topup := CASE WHEN v_sev='NORMAL' THEN 0::numeric(20,4) ELSE greatest(0::numeric(20,4), round(v_target - v_avail, 4)) END;

 RETURN QUERY SELECT v_sev, v_avail, v_res, v_opening, v_floor, v_burn_per_min, v_runway, v_topup, v_win, v_now;
END $$;
REVOKE ALL ON FUNCTION public.liquidity_forecast_compute(text) FROM PUBLIC;

CREATE INDEX transfers_sender_created ON public.transfers(sender, created_at DESC) WHERE state <> 'REJECTED';
CREATE INDEX transfers_receiver_decided ON public.transfers(receiver, decided_at DESC) WHERE state = 'SETTLED_FINAL';

-- Evaluate predictive liquidity for one participant and enqueue push alerts on severity transition.
CREATE FUNCTION public.liquidity_forecast_evaluate(actor text) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
 snap record;
 st public.liquidity_forecast_state%ROWTYPE;
 old_rank integer;
 new_rank integer;
 next_seq bigint;
BEGIN
 IF actor IS NULL OR NOT EXISTS(SELECT 1 FROM public.participants WHERE id=actor) THEN
   RAISE EXCEPTION 'unknown participant' USING ERRCODE='22023';
 END IF;
 INSERT INTO public.liquidity_forecast_state VALUES(actor,'NORMAL',0,clock_timestamp())
   ON CONFLICT(participant) DO NOTHING;
 SELECT * INTO st FROM public.liquidity_forecast_state WHERE participant=actor FOR UPDATE;

 SELECT * INTO snap FROM public.liquidity_forecast_compute(actor);
 IF NOT FOUND THEN RETURN NULL; END IF;

 IF st.severity = snap.severity THEN RETURN NULL; END IF;

 old_rank := CASE st.severity WHEN 'NORMAL' THEN 0 WHEN 'ADVISORY' THEN 1 WHEN 'WARNING' THEN 2 WHEN 'CRITICAL' THEN 3 END;
 new_rank := CASE snap.severity WHEN 'NORMAL' THEN 0 WHEN 'ADVISORY' THEN 1 WHEN 'WARNING' THEN 2 WHEN 'CRITICAL' THEN 3 END;

 -- Escalations fire immediately; de-escalations respect liquidity_alert_cooldown_seconds.
 IF new_rank < old_rank
    AND snap.measured_at < st.changed_at + (public.ipn_setting('liquidity_alert_cooldown_seconds') * interval '1 second') THEN
   RETURN NULL;
 END IF;

 next_seq := st.sequence + 1;
 UPDATE public.liquidity_forecast_state
   SET severity=snap.severity, sequence=next_seq, changed_at=snap.measured_at
   WHERE participant=actor;

 INSERT INTO public.liquidity_forecasts(
   participant,sequence,severity,available,reserved,opening,net_outflow_per_minute,
   projected_runway_seconds,recommended_topup,burn_window_seconds,measured_at)
 VALUES(
   actor,next_seq,snap.severity,snap.available,snap.reserved,snap.opening,snap.net_outflow_per_minute,
   snap.projected_runway_seconds,snap.recommended_topup,snap.burn_window_seconds,snap.measured_at);

 INSERT INTO public.liquidity_alert_outbox(participant,sequence,severity,payload)
 VALUES(
   actor,next_seq,snap.severity,
   jsonb_build_object(
     'participant',actor,'sequence',next_seq,'severity',snap.severity,
     'available',snap.available::text,'reserved',snap.reserved::text,'opening',snap.opening::text,
     'floor',snap.floor_value::text,'netOutflowPerMinute',snap.net_outflow_per_minute::text,
     'projectedRunwaySeconds',snap.projected_runway_seconds,
     'recommendedTopup',snap.recommended_topup::text,
     'burnWindowSeconds',snap.burn_window_seconds,
     'currency',public.ipn_text_setting('settlement_currency'),
     'measuredAt',snap.measured_at
   ));

 RETURN snap.severity;
END $$;
REVOKE ALL ON FUNCTION public.liquidity_forecast_evaluate(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.liquidity_forecast_evaluate(text) TO ipn_app;

-- Wake waiting gateway listeners after commit when a liquidity alert or forecast transition occurs.
CREATE FUNCTION public.liquidity_wake(actor text) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF actor IS NULL OR NOT EXISTS(SELECT 1 FROM public.participants WHERE id=actor) THEN
   RAISE EXCEPTION 'unknown participant' USING ERRCODE='22023';
 END IF;
 PERFORM pg_notify(public.native_notify_channel('GATEWAY', actor), '');
END $$;
REVOKE ALL ON FUNCTION public.liquidity_wake(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.liquidity_wake(text) TO ipn_app;

-- Gateway read: live predictive liquidity forecast for the authenticated participant only.
CREATE FUNCTION public.gateway_liquidity_forecast(actor text)
RETURNS TABLE(
 severity text,
 available numeric(20,4),
 reserved numeric(20,4),
 opening numeric(20,4),
 floor_value numeric(20,4),
 net_outflow_per_minute numeric(20,4),
 projected_runway_seconds bigint,
 recommended_topup numeric(20,4),
 burn_window_seconds integer,
 measured_at timestamptz
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM public.gateway_assert_actor(actor);
 RETURN QUERY SELECT * FROM public.liquidity_forecast_compute(actor);
END $$;
REVOKE ALL ON FUNCTION public.gateway_liquidity_forecast(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.gateway_liquidity_forecast(text) TO ipn_gateway,ipn_app;

-- Transactional webhook outbox delivery primitives (lease / ack / nack).
CREATE FUNCTION public.liquidity_outbox_lease(actor text, lease_seconds integer)
RETURNS TABLE(alert_id uuid,participant text,sequence bigint,severity text,payload jsonb,created_at timestamptz,lease_token uuid,attempts bigint,lease_until timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
#variable_conflict use_column
DECLARE
 v_lease integer := coalesce(lease_seconds, public.ipn_setting('liquidity_webhook_lease_seconds')::integer);
 v_now timestamptz := clock_timestamp();
 v_until timestamptz;
 v_token uuid := gen_random_uuid();
BEGIN
 IF actor IS NULL OR NOT EXISTS(SELECT 1 FROM public.participants WHERE id=actor) THEN
   RAISE EXCEPTION 'unknown participant' USING ERRCODE='22023';
 END IF;
 IF v_lease < 1 OR v_lease > 600 THEN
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
REVOKE ALL ON FUNCTION public.liquidity_outbox_lease(text,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.liquidity_outbox_lease(text,integer) TO ipn_app;

CREATE FUNCTION public.liquidity_outbox_ack(actor text, p_alert_id uuid, p_lease_token uuid) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE v_now timestamptz := clock_timestamp(); v_updated integer;
BEGIN
 UPDATE public.liquidity_alert_delivery d
   SET acknowledged_at=v_now
   FROM public.liquidity_alert_outbox o
   WHERE d.alert_id=o.alert_id AND o.participant=actor
     AND d.alert_id=p_alert_id AND d.lease_token=p_lease_token
     AND d.acknowledged_at IS NULL AND v_now<=d.lease_until;
 GET DIAGNOSTICS v_updated = ROW_COUNT;
 RETURN v_updated = 1;
END $$;
REVOKE ALL ON FUNCTION public.liquidity_outbox_ack(text,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.liquidity_outbox_ack(text,uuid,uuid) TO ipn_app;

CREATE FUNCTION public.liquidity_outbox_nack(actor text, p_alert_id uuid, p_lease_token uuid, retry_seconds integer) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE v_now timestamptz := clock_timestamp(); v_updated integer;
BEGIN
 IF retry_seconds IS NULL OR retry_seconds < 0 OR retry_seconds > 86400 THEN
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
REVOKE ALL ON FUNCTION public.liquidity_outbox_nack(text,uuid,uuid,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.liquidity_outbox_nack(text,uuid,uuid,integer) TO ipn_app;

-- Expose ipn.liquidity.forecast in the wire contract allowlist and production inbox guard.
ALTER TABLE public.authenticated_requests DROP CONSTRAINT native_operation_allowlist;
ALTER TABLE public.authenticated_requests ADD CONSTRAINT native_operation_allowlist CHECK(operation IN
 ('pacs.008','pacs.002','pacs.028','pacs.004','camt.056','camt.029','pain.013','pain.014','ipn.status','ipn.events',
 'ipn.delivery','ipn.directory','ipn.directory.list','ipn.cop.request','ipn.cop.pending','ipn.cop.answer','ipn.cop.status','ipn.liquidity','ipn.finality',
 'ipn.customer.alerts','ipn.customer.review','ipn.customer.review.status','ipn.transfer','ipn.decision','ipn.settlement.proof',
 'ipn.liquidity.alerts','ipn.liquidity.forecast','ipn.claim.local.dispatch','ipn.claim.lookup','ipn.claim.redeem','ipn.claim.credit.submit','ipn.claim.result','ipn.claim.status'));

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
    'ipn.liquidity.forecast','ipn.claim.local.dispatch',
    'ipn.claim.lookup','ipn.claim.redeem','ipn.claim.credit.submit','ipn.claim.result','ipn.claim.status')
   THEN RAISE EXCEPTION 'operation outside production wire contract' USING ERRCODE='23514'; END IF;
 END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION public.production_inbox_guard() FROM PUBLIC;
