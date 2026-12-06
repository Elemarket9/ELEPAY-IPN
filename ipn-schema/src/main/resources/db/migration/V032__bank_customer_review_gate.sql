-- Optional bank-specific mandatory review for triggered alerts, not automatic release.
ALTER TABLE customer_risk_policy ADD COLUMN require_review boolean NOT NULL DEFAULT false;
CREATE TABLE customer_review_requirements(
 recipient text NOT NULL REFERENCES participants(id),transfer uuid NOT NULL REFERENCES customer_payment_observations(transfer),
 PRIMARY KEY(recipient,transfer)
);
CREATE TABLE customer_review_authorities(
 participant text NOT NULL,key_id text NOT NULL,
 PRIMARY KEY(participant,key_id),FOREIGN KEY(participant,key_id) REFERENCES participant_signing_keys(participant,key_id)
);
CREATE TABLE customer_review_decisions(
 recipient text NOT NULL,transfer uuid NOT NULL,decision text NOT NULL CHECK(decision IN ('APPROVE','DENY')),
 reference uuid NOT NULL,request_id uuid NOT NULL,decided_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(recipient,transfer),UNIQUE(recipient,reference),
 FOREIGN KEY(recipient,transfer) REFERENCES customer_review_requirements(recipient,transfer),
 FOREIGN KEY(recipient,request_id) REFERENCES ingress_inbox(participant,request_id)
);
CREATE TABLE customer_review_receipts(
 participant text NOT NULL,request_id uuid NOT NULL,outcome text NOT NULL CHECK(outcome IN ('ACCEPTED','DENIED')),
 PRIMARY KEY(participant,request_id),FOREIGN KEY(participant,request_id) REFERENCES ingress_inbox(participant,request_id)
);
CREATE TRIGGER review_requirements_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON customer_review_requirements FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE TRIGGER review_authorities_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON customer_review_authorities FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE TRIGGER review_decisions_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON customer_review_decisions FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE TRIGGER review_receipts_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON customer_review_receipts FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
REVOKE ALL ON customer_review_requirements,customer_review_authorities,customer_review_decisions,customer_review_receipts FROM PUBLIC,ipn_app,ipn_gateway;
GRANT SELECT,INSERT ON customer_review_receipts TO ipn_app;
GRANT SELECT ON customer_review_requirements,customer_review_authorities,customer_review_decisions,customer_review_receipts TO ipn_recovery_reader;
CREATE OR REPLACE FUNCTION customer_observe(actor text,target text,tid uuid,value numeric,payer text,payee text,origin text,
 added timestamptz,verification uuid,verified timestamptz) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE secret_key bytea; source_token bytea; destination_token bytea; stamp timestamptz;
 p public.customer_risk_policy%ROWTYPE; n bigint; total numeric; new_payee boolean; first_seen timestamptz;
 party text;
BEGIN
 IF session_user<>'ipn_app' THEN RAISE EXCEPTION 'trusted core required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 IF actor IS NULL OR target IS NULL OR actor=target OR tid IS NULL OR value IS NULL OR value<=0
 OR payer IS NULL OR payee IS NULL OR payer!~'^(LOCAL|IBAN):[A-Za-z0-9][A-Za-z0-9._/-]{0,34}$'
 OR payee!~'^(LOCAL|IBAN):[A-Za-z0-9][A-Za-z0-9._/-]{0,34}$'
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

CREATE OR REPLACE FUNCTION customer_alert(recipient_id text,tid uuid,kind text,value numeric) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE seq bigint;
BEGIN
 INSERT INTO public.customer_alert_cursors AS c VALUES(recipient_id,1)
 ON CONFLICT(recipient) DO UPDATE SET last_sequence=c.last_sequence+1 RETURNING last_sequence INTO seq;
 INSERT INTO public.customer_review_alerts(recipient,sequence,transfer,reason,amount) VALUES(recipient_id,seq,tid,kind,value);
 IF EXISTS(SELECT 1 FROM public.customer_risk_policy WHERE participant=recipient_id AND require_review) THEN
 INSERT INTO public.customer_review_requirements VALUES(recipient_id,tid) ON CONFLICT DO NOTHING; END IF;
END $$;
-- Only a newly provisioned, dedicated review key may be assigned review authority.
CREATE FUNCTION customer_review_key_new() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM 1 FROM public.participant_signing_keys WHERE participant=NEW.participant AND key_id=NEW.key_id FOR UPDATE;
 IF EXISTS(SELECT 1 FROM public.authenticated_requests WHERE participant=NEW.participant AND key_id=NEW.key_id)
 THEN RAISE EXCEPTION 'review key must not have prior use' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER review_key_new BEFORE INSERT ON customer_review_authorities FOR EACH ROW EXECUTE FUNCTION customer_review_key_new();
CREATE FUNCTION customer_review_key_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF (NEW.operation='ipn.customer.review')<>EXISTS(SELECT 1 FROM public.customer_review_authorities
 WHERE participant=NEW.participant AND key_id=NEW.key_id)
 THEN RAISE EXCEPTION 'review key operation mismatch' USING ERRCODE='42501'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER customer_review_key_scope BEFORE INSERT ON authenticated_requests FOR EACH ROW EXECUTE FUNCTION customer_review_key_guard();
REVOKE ALL ON FUNCTION customer_review_key_new(),customer_review_key_guard() FROM PUBLIC;
CREATE FUNCTION claim_customer_review(actor text) RETURNS uuid
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 WITH candidate AS (
 SELECT a.request_id FROM public.authenticated_requests a
 JOIN public.ingress_inbox i USING(participant,request_id)
 JOIN public.participants p ON p.id=a.participant AND p.status='ACTIVE'
 LEFT JOIN public.customer_review_receipts r USING(participant,request_id)
 LEFT JOIN public.native_dispatch_leases l USING(participant,request_id)
 WHERE a.participant=actor AND a.operation='ipn.customer.review'
 AND r.request_id IS NULL AND (l.request_id IS NULL OR l.next_attempt<=clock_timestamp())
 ORDER BY a.accepted_at,a.request_id LIMIT 1
 )
 INSERT INTO public.native_dispatch_leases AS l(participant,request_id,next_attempt,attempts)
 SELECT actor,c.request_id,clock_timestamp()+interval '15 seconds',1 FROM candidate c
 ON CONFLICT(participant,request_id) DO UPDATE SET next_attempt=clock_timestamp()+interval '15 seconds',attempts=l.attempts+1
 WHERE l.next_attempt<=clock_timestamp() RETURNING request_id
$$;
CREATE FUNCTION apply_customer_review(actor text,req uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE parts text[]; tid uuid; ref uuid; existing public.customer_review_decisions%ROWTYPE;
BEGIN
 IF session_user<>'ipn_app' THEN RAISE EXCEPTION 'trusted core required' USING ERRCODE='42501'; END IF;
 SELECT string_to_array(convert_from(i.body,'UTF8'),'|') INTO STRICT parts
 FROM public.authenticated_requests a JOIN public.ingress_inbox i USING(participant,request_id)
 JOIN public.customer_review_authorities k ON k.participant=a.participant AND k.key_id=a.key_id
 WHERE a.participant=actor AND a.request_id=req AND a.operation='ipn.customer.review'
 AND a.accepted_at>=clock_timestamp()-interval '5 minutes';
 IF cardinality(parts)<>3 OR parts[2] NOT IN ('APPROVE','DENY') THEN RAISE EXCEPTION 'invalid review' USING ERRCODE='P3103'; END IF;
 tid:=parts[1]::uuid;ref:=parts[3]::uuid;
 IF NOT EXISTS(SELECT 1 FROM public.customer_review_requirements WHERE recipient=actor AND transfer=tid)
 THEN RAISE EXCEPTION 'review not found' USING ERRCODE='P3103'; END IF;
 PERFORM 1 FROM public.transfers WHERE id=tid FOR UPDATE;
 SELECT * INTO existing FROM public.customer_review_decisions WHERE recipient=actor AND transfer=tid;
 IF FOUND THEN
 IF existing.decision=parts[2] AND existing.reference=ref THEN RETURN; END IF;
 RAISE EXCEPTION 'review immutable' USING ERRCODE='P3103'; END IF;
 IF NOT EXISTS(SELECT 1 FROM public.transfers WHERE id=tid AND state IN ('AWAITING','PENDING_INQUIRY'))
 THEN RAISE EXCEPTION 'review no longer pending' USING ERRCODE='P3103'; END IF;
 BEGIN
 INSERT INTO public.customer_review_decisions(recipient,transfer,decision,reference,request_id) VALUES(actor,tid,parts[2],ref,req);
 EXCEPTION WHEN unique_violation THEN RAISE EXCEPTION 'review reference reused' USING ERRCODE='P3103'; END;
EXCEPTION WHEN no_data_found THEN RAISE EXCEPTION 'review authority or freshness invalid' USING ERRCODE='P3103';
END $$;
CREATE FUNCTION customer_review_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF EXISTS(SELECT 1 FROM public.customer_review_requirements q LEFT JOIN public.customer_review_decisions d USING(recipient,transfer)
 WHERE q.transfer=NEW.transfer AND d.decision IS DISTINCT FROM 'APPROVE')
 THEN RAISE EXCEPTION 'bank review required' USING ERRCODE='P3102'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER ab_customer_review_guard BEFORE INSERT ON journal FOR EACH ROW EXECUTE FUNCTION customer_review_guard();
REVOKE ALL ON FUNCTION customer_review_guard() FROM PUBLIC;
CREATE FUNCTION gateway_customer_review_status(actor text,req uuid) RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE state text;
BEGIN
 PERFORM public.gateway_assert_actor(actor);
 SELECT coalesce(r.outcome,'QUEUED') INTO state
 FROM public.authenticated_requests a JOIN public.ingress_inbox i USING(participant,request_id)
 LEFT JOIN public.customer_review_receipts r USING(participant,request_id)
 WHERE a.participant=actor AND a.request_id=req AND a.operation='ipn.customer.review';
 RETURN state;
END $$;
REVOKE ALL ON FUNCTION claim_customer_review(text),apply_customer_review(text,uuid),gateway_customer_review_status(text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_customer_review(text),apply_customer_review(text,uuid) TO ipn_app;
GRANT EXECUTE ON FUNCTION gateway_customer_review_status(text,uuid) TO ipn_gateway,ipn_app;
ALTER TABLE authenticated_requests DROP CONSTRAINT native_operation_allowlist;
ALTER TABLE authenticated_requests ADD CONSTRAINT native_operation_allowlist CHECK(operation IN
 ('pacs.008','pacs.002','pacs.028','pacs.004','camt.056','camt.029','pain.013','pain.014','ipn.status','ipn.events',
 'ipn.delivery','ipn.directory','ipn.cop.request','ipn.cop.pending','ipn.cop.answer','ipn.cop.status','ipn.liquidity','ipn.finality','ipn.customer.alerts','ipn.customer.review','ipn.customer.review.status'));

-- Review status in the existing alert feed is scoped to the authenticated bank.
DROP FUNCTION gateway_customer_alerts(text,bigint);
CREATE FUNCTION gateway_customer_alerts(actor text,after_seq bigint)
RETURNS TABLE(sequence bigint,transfer uuid,reason text,amount numeric,review_state text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM public.gateway_assert_actor(actor);
 IF after_seq IS NULL OR after_seq<0 THEN RAISE EXCEPTION 'invalid cursor' USING ERRCODE='22023'; END IF;
 RETURN QUERY SELECT a.sequence,a.transfer,a.reason,a.amount,
 CASE WHEN q.transfer IS NULL THEN 'ADVISORY' ELSE coalesce(d.decision,'PENDING') END
 FROM public.customer_review_alerts a
 LEFT JOIN public.customer_review_requirements q USING(recipient,transfer)
 LEFT JOIN public.customer_review_decisions d USING(recipient,transfer)
 WHERE a.recipient=actor AND a.sequence>after_seq ORDER BY a.sequence LIMIT 100;
END $$;
REVOKE ALL ON FUNCTION gateway_customer_alerts(text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION gateway_customer_alerts(text,bigint) TO ipn_gateway,ipn_app;
