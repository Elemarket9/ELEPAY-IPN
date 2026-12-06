-- Account-level monitoring from verified pacs.008; no raw card number or biometric storage.
CREATE TABLE customer_risk_policy(
 participant text PRIMARY KEY REFERENCES participants(id),
 large_amount numeric(20,4) NOT NULL DEFAULT 5000 CHECK(large_amount>0),
 new_payee_amount numeric(20,4) NOT NULL DEFAULT 1000 CHECK(new_payee_amount>0),
 new_payee_hours integer NOT NULL DEFAULT 24 CHECK(new_payee_hours BETWEEN 1 AND 720),
 flood_count integer NOT NULL DEFAULT 5 CHECK(flood_count BETWEEN 2 AND 1000),
 flood_window_seconds integer NOT NULL DEFAULT 60 CHECK(flood_window_seconds BETWEEN 10 AND 600),
 flood_amount numeric(20,4) NOT NULL DEFAULT 10000 CHECK(flood_amount>0)
);
CREATE TABLE customer_token_secret(singleton boolean PRIMARY KEY CHECK(singleton),secret bytea NOT NULL CHECK(octet_length(secret)=32));
INSERT INTO customer_token_secret VALUES(true,uuid_send(gen_random_uuid())||uuid_send(gen_random_uuid()));
CREATE TABLE customer_payment_observations(
 transfer uuid PRIMARY KEY REFERENCES transfers(id) DEFERRABLE INITIALLY DEFERRED,
 sender text NOT NULL REFERENCES participants(id),receiver text NOT NULL REFERENCES participants(id),
 payer_token bytea NOT NULL CHECK(octet_length(payer_token)=32),payee_token bytea NOT NULL CHECK(octet_length(payee_token)=32),
 amount numeric(20,4) NOT NULL CHECK(amount>0),observed_at timestamptz NOT NULL,
 channel text NOT NULL CHECK(channel IN ('DIGITAL','BRANCH')),payee_added_at timestamptz,
 verification_ref uuid,verified_at timestamptz,
 CHECK((channel='BRANCH' AND verification_ref IS NOT NULL AND verified_at IS NOT NULL) OR
 (channel='DIGITAL' AND verification_ref IS NULL AND verified_at IS NULL)),
 UNIQUE(sender,verification_ref)
);
CREATE INDEX customer_payee_time ON customer_payment_observations(payee_token,observed_at);
CREATE INDEX customer_relationship ON customer_payment_observations(payer_token,payee_token,observed_at);
CREATE TABLE customer_alert_cursors(recipient text PRIMARY KEY REFERENCES participants(id),last_sequence bigint NOT NULL CHECK(last_sequence>0));
CREATE TABLE customer_review_alerts(
 recipient text NOT NULL REFERENCES participants(id),sequence bigint NOT NULL,
 transfer uuid NOT NULL REFERENCES customer_payment_observations(transfer),
 reason text NOT NULL CHECK(reason IN ('LARGE_PAYMENT','NEW_PAYEE_LARGE_PAYMENT','PAYEE_FLOOD_COUNT','PAYEE_FLOOD_AMOUNT')),
 amount numeric(20,4) NOT NULL,created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(recipient,sequence),UNIQUE(recipient,transfer,reason)
);
CREATE TRIGGER customer_observation_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON customer_payment_observations FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE TRIGGER customer_alert_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON customer_review_alerts FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
REVOKE ALL ON customer_risk_policy,customer_token_secret,customer_payment_observations,customer_alert_cursors,customer_review_alerts FROM PUBLIC,ipn_app,ipn_gateway;
CREATE FUNCTION customer_alert(recipient_id text,tid uuid,kind text,value numeric) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE seq bigint;
BEGIN
 INSERT INTO public.customer_alert_cursors AS c VALUES(recipient_id,1)
 ON CONFLICT(recipient) DO UPDATE SET last_sequence=c.last_sequence+1 RETURNING last_sequence INTO seq;
 INSERT INTO public.customer_review_alerts(recipient,sequence,transfer,reason,amount) VALUES(recipient_id,seq,tid,kind,value);
END $$;
CREATE FUNCTION customer_observe(actor text,target text,tid uuid,value numeric,payer text,payee text,origin text,
 added timestamptz,verification uuid,verified timestamptz) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE secret_key bytea; source_token bytea; destination_token bytea; stamp timestamptz;
 p public.customer_risk_policy%ROWTYPE; n bigint; total numeric; new_payee boolean; first_seen timestamptz;
 party text;
BEGIN
 IF session_user<>'ipn_app' THEN RAISE EXCEPTION 'trusted core required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 IF actor IS NULL OR target IS NULL OR actor=target OR tid IS NULL OR value IS NULL OR value<=0
 OR payer IS NULL OR payee IS NULL OR payer!~'^(LOCAL|IBAN):[A-Za-z0-9][A-Za-z0-9./-]{0,34}$'
 OR payee!~'^(LOCAL|IBAN):[A-Za-z0-9][A-Za-z0-9./-]{0,34}$'
 OR origin IS NULL OR origin NOT IN ('DIGITAL','BRANCH') THEN RAISE EXCEPTION 'invalid customer payment' USING ERRCODE='22023'; END IF;
 stamp:=clock_timestamp();
 IF origin='BRANCH' AND (verification IS NULL OR verified IS NULL OR verified>stamp+interval '30 seconds'
 OR verified<stamp-interval '5 minutes') THEN RAISE EXCEPTION 'branch verification stale or missing' USING ERRCODE='P3101'; END IF;
 IF origin='DIGITAL' AND (verification IS NOT NULL OR verified IS NOT NULL) THEN RAISE EXCEPTION 'invalid channel' USING ERRCODE='P3101'; END IF;
 SELECT secret INTO STRICT secret_key FROM public.customer_token_secret WHERE singleton;
 source_token:=sha256(secret_key||sha256(convert_to(actor||':'||payer,'UTF8')));
 destination_token:=sha256(secret_key||sha256(convert_to(target||':'||payee,'UTF8')));
 -- One destination account lock across sending institutions. This serializes concurrent flood checks.
 PERFORM pg_advisory_xact_lock(hashtextextended(encode(destination_token,'hex'),310031));
 SELECT * INTO p FROM public.customer_risk_policy WHERE participant=actor;
 IF NOT FOUND THEN p.large_amount:=5000;p.new_payee_amount:=1000;p.new_payee_hours:=24; END IF;
 -- Destination institution controls thresholds for incoming flood detection.
 SELECT coalesce(q.flood_count,5),coalesce(q.flood_window_seconds,60),coalesce(q.flood_amount,10000)
 INTO p.flood_count,p.flood_window_seconds,p.flood_amount
 FROM public.participants v LEFT JOIN public.customer_risk_policy q ON q.participant=v.id WHERE v.id=target;
 IF NOT FOUND THEN RAISE EXCEPTION 'unknown target' USING ERRCODE='22023'; END IF;
 IF origin='BRANCH' AND EXISTS(SELECT 1 FROM public.customer_payment_observations WHERE sender=actor AND verification_ref=verification)
 THEN RAISE EXCEPTION 'verification replay' USING ERRCODE='P3101'; END IF;
 SELECT min(observed_at) INTO first_seen FROM public.customer_payment_observations WHERE payer_token=source_token AND payee_token=destination_token;
 new_payee:=added IS NULL OR added>=stamp-make_interval(hours=>p.new_payee_hours)
 OR first_seen IS NULL OR first_seen>=stamp-make_interval(hours=>p.new_payee_hours);
 SELECT count(*)+1,coalesce(sum(amount),0)+value INTO n,total FROM public.customer_payment_observations
 WHERE payee_token=destination_token AND observed_at>=stamp-make_interval(secs=>p.flood_window_seconds);
 BEGIN
 INSERT INTO public.customer_payment_observations VALUES(tid,actor,target,source_token,destination_token,value,stamp,origin,added,verification,verified);
 EXCEPTION WHEN unique_violation THEN RAISE EXCEPTION 'verification or transaction replay' USING ERRCODE='P3101';
 END;
 -- Sorted recipient order prevents alert cursor inversion with concurrent flows.
 FOR party IN SELECT x FROM unnest(ARRAY[actor,target]) AS v(x) ORDER BY x LOOP
   IF party=actor AND value>=p.large_amount THEN PERFORM public.customer_alert(party,tid,'LARGE_PAYMENT',value); END IF;
   IF party=actor AND new_payee AND value>=p.new_payee_amount THEN PERFORM public.customer_alert(party,tid,'NEW_PAYEE_LARGE_PAYMENT',value); END IF;
   IF n>=p.flood_count THEN PERFORM public.customer_alert(party,tid,'PAYEE_FLOOD_COUNT',value); END IF;
   IF total>=p.flood_amount THEN PERFORM public.customer_alert(party,tid,'PAYEE_FLOOD_AMOUNT',value); END IF;
 END LOOP;
END $$;
CREATE FUNCTION gateway_customer_alerts(actor text,after_seq bigint)
RETURNS TABLE(sequence bigint,transfer uuid,reason text,amount numeric)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM public.gateway_assert_actor(actor);
 IF after_seq IS NULL OR after_seq<0 THEN RAISE EXCEPTION 'invalid cursor' USING ERRCODE='22023'; END IF;
 RETURN QUERY SELECT a.sequence,a.transfer,a.reason,a.amount FROM public.customer_review_alerts a
 WHERE a.recipient=actor AND a.sequence>after_seq ORDER BY a.sequence LIMIT 100;
END $$;
REVOKE ALL ON FUNCTION customer_alert(text,uuid,text,numeric),customer_observe(text,text,uuid,numeric,text,text,text,timestamptz,uuid,timestamptz),gateway_customer_alerts(text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION customer_observe(text,text,uuid,numeric,text,text,text,timestamptz,uuid,timestamptz) TO ipn_app;
GRANT EXECUTE ON FUNCTION gateway_customer_alerts(text,bigint) TO ipn_gateway,ipn_app;
ALTER TABLE authenticated_requests DROP CONSTRAINT native_operation_allowlist;
ALTER TABLE authenticated_requests ADD CONSTRAINT native_operation_allowlist CHECK(operation IN
 ('pacs.008','pacs.002','pacs.028','pacs.004','camt.056','camt.029','pain.013','pain.014','ipn.status','ipn.events',
 'ipn.delivery','ipn.directory','ipn.cop.request','ipn.cop.pending','ipn.cop.answer','ipn.cop.status','ipn.liquidity','ipn.finality','ipn.customer.alerts'));
-- Recovery checkpoints include the new security tables.
GRANT SELECT ON customer_risk_policy,customer_token_secret,customer_payment_observations,customer_alert_cursors,customer_review_alerts TO ipn_recovery_reader;
