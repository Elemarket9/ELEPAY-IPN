-- V066: low-liquidity alerts delivered to each bank (PFMI Principle 7).
--
-- Before: a bank could read its own available balance and an owner-set minimum (V017, `ipn.liquidity`), but nothing
-- told it when it crossed that line; it had to keep asking. Now each bank's clearing worker checks its own balance on
-- a configurable interval and records an alert when the balance falls below its floor (LOW) and when it comes back
-- (RECOVERED). The bank reads its alerts with the signed `ipn.liquidity.alerts` operation, by cursor.
--
-- The floor is the higher of the owner-set absolute minimum and a share of the bank's funded opening balance:
-- with the default 75% utilisation alert, a bank funded with 1,000 GHS is warned below 250 GHS available.
-- Nothing here moves money or touches the reserve and settle path; the check reads balances outside it.

ALTER TABLE ipn_settings DROP CONSTRAINT ipn_settings_unit_check;
ALTER TABLE ipn_settings ADD CONSTRAINT ipn_settings_unit_check CHECK (unit IN ('seconds','count','GHS','percent'));
INSERT INTO ipn_settings(key,value,unit,min_value,max_value,description) VALUES
 ('liquidity_alert_utilisation_percent',75,'percent',1,99,
  'Warn a bank when this share of its funded opening balance is in use (reserved or paid out). With 75, a bank funded with 1,000 GHS is warned below 250 GHS available. The owner-set absolute minimum in native_liquidity_threshold applies too; the higher floor wins.');

CREATE TABLE liquidity_alert_state(
 participant text PRIMARY KEY REFERENCES participants(id),
 low boolean NOT NULL,
 sequence bigint NOT NULL CHECK(sequence>=0),
 changed_at timestamptz NOT NULL
);
CREATE TABLE liquidity_alerts(
 participant text NOT NULL REFERENCES participants(id),
 sequence bigint NOT NULL CHECK(sequence>0),
 kind text NOT NULL CHECK(kind IN ('LOW','RECOVERED')),
 available numeric(20,4) NOT NULL,
 floor numeric(20,4) NOT NULL CHECK(floor>=0),
 raised_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(participant,sequence)
);
CREATE TRIGGER liquidity_alerts_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON liquidity_alerts
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
REVOKE ALL ON liquidity_alert_state,liquidity_alerts FROM PUBLIC,ipn_app,ipn_gateway;
GRANT SELECT ON liquidity_alert_state,liquidity_alerts TO ipn_recovery_reader;   -- offline checkpoint covers every table

-- One participant per call, so each bank's own clearing worker checks only its own balance. Returns the alert kind
-- raised, or NULL when nothing changed. A row lock on the state serialises two workers for the same bank.
CREATE FUNCTION liquidity_alert_check(actor text) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE avail numeric; opening numeric; floor_value numeric; is_low boolean; st public.liquidity_alert_state%ROWTYPE;
BEGIN
 IF actor IS NULL OR NOT EXISTS(SELECT 1 FROM public.participants WHERE id=actor)
 THEN RAISE EXCEPTION 'unknown participant' USING ERRCODE='22023'; END IF;
 SELECT a.opening INTO opening FROM public.position_accounts a WHERE a.participant=actor;
 IF NOT FOUND THEN RETURN NULL; END IF;
 SELECT coalesce(sum(s.available),0) INTO avail FROM public.position_stripes s WHERE s.participant=actor;
 floor_value:=greatest(coalesce((SELECT l.minimum_available FROM public.native_liquidity_threshold l WHERE l.participant=actor),0),
   round(greatest(opening,0)*(100-public.ipn_setting('liquidity_alert_utilisation_percent'))/100,4));
 is_low:=avail<floor_value;
 INSERT INTO public.liquidity_alert_state VALUES(actor,false,0,clock_timestamp()) ON CONFLICT(participant) DO NOTHING;
 SELECT * INTO st FROM public.liquidity_alert_state WHERE participant=actor FOR UPDATE;
 IF st.low=is_low THEN RETURN NULL; END IF;
 UPDATE public.liquidity_alert_state SET low=is_low,sequence=st.sequence+1,changed_at=clock_timestamp() WHERE participant=actor;
 INSERT INTO public.liquidity_alerts(participant,sequence,kind,available,floor)
 VALUES(actor,st.sequence+1,CASE WHEN is_low THEN 'LOW' ELSE 'RECOVERED' END,avail,floor_value);
 RETURN CASE WHEN is_low THEN 'LOW' ELSE 'RECOVERED' END;
END $$;
REVOKE ALL ON FUNCTION liquidity_alert_check(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION liquidity_alert_check(text) TO ipn_app;

CREATE FUNCTION gateway_liquidity_alerts(actor text,after_seq bigint)
RETURNS TABLE(sequence bigint,kind text,available numeric,floor numeric,raised_at timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM public.gateway_assert_actor(actor);
 IF after_seq IS NULL OR after_seq<0 THEN RAISE EXCEPTION 'invalid cursor' USING ERRCODE='22023'; END IF;
 RETURN QUERY SELECT a.sequence,a.kind,a.available,a.floor,a.raised_at FROM public.liquidity_alerts a
 WHERE a.participant=actor AND a.sequence>after_seq ORDER BY a.sequence LIMIT 100;
END $$;
REVOKE ALL ON FUNCTION gateway_liquidity_alerts(text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION gateway_liquidity_alerts(text,bigint) TO ipn_gateway,ipn_app;

ALTER TABLE authenticated_requests DROP CONSTRAINT native_operation_allowlist;
ALTER TABLE authenticated_requests ADD CONSTRAINT native_operation_allowlist CHECK(operation IN
 ('pacs.008','pacs.002','pacs.028','pacs.004','camt.056','camt.029','pain.013','pain.014','ipn.status','ipn.events',
 'ipn.delivery','ipn.directory','ipn.directory.list','ipn.cop.request','ipn.cop.pending','ipn.cop.answer','ipn.cop.status','ipn.liquidity','ipn.finality',
 'ipn.customer.alerts','ipn.customer.review','ipn.customer.review.status','ipn.transfer','ipn.decision','ipn.settlement.proof',
 'ipn.liquidity.alerts'));

-- The production wire contract gains the read-only alert operation; everything else is as in V059.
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
    'ipn.customer.alerts','ipn.customer.review','ipn.customer.review.status','ipn.liquidity.alerts')
   THEN RAISE EXCEPTION 'operation outside production wire contract' USING ERRCODE='23514'; END IF;
 END IF;
 RETURN NEW;
END $$;
