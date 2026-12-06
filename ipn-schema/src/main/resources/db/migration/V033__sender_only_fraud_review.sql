-- Mandatory sender-only authorization for all customer fraud alerts.
-- Development schema upgrade: do not silently reinterpret outstanding legacy approvals.
DO $$ BEGIN
 IF EXISTS(SELECT 1 FROM customer_review_decisions d JOIN transfers t ON t.id=d.transfer
 WHERE t.state IN ('AWAITING','PENDING_INQUIRY'))
 THEN RAISE EXCEPTION 'resolve outstanding legacy review decisions before migration'; END IF;
END $$;
ALTER TABLE customer_risk_policy ALTER COLUMN require_review SET DEFAULT true;
UPDATE customer_risk_policy SET require_review=true WHERE NOT require_review;
ALTER TABLE customer_risk_policy ADD CONSTRAINT mandatory_customer_review CHECK(require_review);
ALTER TABLE customer_review_decisions ADD COLUMN verification_method text,
 ADD COLUMN verified_at timestamptz, ADD COLUMN payment_digest text;
-- Old terminal records remain immutable; only new approvals with evidence can authorize settlement.
ALTER TABLE customer_review_decisions ADD CONSTRAINT customer_review_evidence CHECK(
 (decision='DENY' AND verification_method IS NULL AND verified_at IS NULL AND payment_digest IS NULL)
 OR (decision='APPROVE' AND verification_method IN ('REGISTERED_CONTACT_CALLBACK','IN_PERSON_NIA_BIOMETRIC','TRUSTED_DEVICE_CONFIRMATION')
 AND verification_method IS NOT NULL AND verified_at IS NOT NULL AND payment_digest IS NOT NULL AND payment_digest~'^[0-9a-f]{64}$')
 ) NOT VALID;

INSERT INTO customer_review_requirements(recipient,transfer)
 SELECT DISTINCT o.sender,a.transfer FROM customer_review_alerts a JOIN customer_payment_observations o ON o.transfer=a.transfer
 JOIN transfers t ON t.id=a.transfer WHERE t.state IN ('AWAITING','PENDING_INQUIRY') ON CONFLICT DO NOTHING;
CREATE OR REPLACE FUNCTION customer_alert(recipient_id text,tid uuid,kind text,value numeric) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE seq bigint; sending_bank text;
BEGIN
 SELECT sender INTO STRICT sending_bank FROM public.customer_payment_observations WHERE transfer=tid;
 INSERT INTO public.customer_alert_cursors AS c VALUES(recipient_id,1)
 ON CONFLICT(recipient) DO UPDATE SET last_sequence=c.last_sequence+1 RETURNING last_sequence INTO seq;
 INSERT INTO public.customer_review_alerts(recipient,sequence,transfer,reason,amount) VALUES(recipient_id,seq,tid,kind,value);
 INSERT INTO public.customer_review_requirements VALUES(sending_bank,tid) ON CONFLICT DO NOTHING;
END $$;
CREATE FUNCTION customer_sender_requirement() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM public.customer_payment_observations o WHERE o.transfer=NEW.transfer AND o.sender=NEW.recipient)
 THEN RAISE EXCEPTION 'only sending bank may authorize review' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER customer_sender_requirement BEFORE INSERT ON customer_review_requirements FOR EACH ROW EXECUTE FUNCTION customer_sender_requirement();
REVOKE ALL ON FUNCTION customer_sender_requirement() FROM PUBLIC;
CREATE OR REPLACE FUNCTION apply_customer_review(actor text,req uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE parts text[]; tid uuid; ref uuid; confirmed timestamptz; method text; digest text; payment public.transfers%ROWTYPE; existing public.customer_review_decisions%ROWTYPE;
BEGIN
 IF session_user<>'ipn_app' THEN RAISE EXCEPTION 'trusted core required' USING ERRCODE='42501'; END IF;
 SELECT string_to_array(convert_from(i.body,'UTF8'),'|') INTO STRICT parts
 FROM public.authenticated_requests a JOIN public.ingress_inbox i USING(participant,request_id)
 JOIN public.customer_review_authorities k ON k.participant=a.participant AND k.key_id=a.key_id
 WHERE a.participant=actor AND a.request_id=req AND a.operation='ipn.customer.review'
 AND a.accepted_at>=clock_timestamp()-interval '5 minutes';
 IF parts[2] IS NULL OR parts[2] NOT IN ('APPROVE','DENY') OR (parts[2]='APPROVE' AND cardinality(parts)<>6) OR (parts[2]='DENY' AND cardinality(parts)<>3) THEN RAISE EXCEPTION 'invalid review' USING ERRCODE='P3103'; END IF;
 tid:=parts[1]::uuid;ref:=parts[3]::uuid;
 IF NOT EXISTS(SELECT 1 FROM public.customer_review_requirements WHERE recipient=actor AND transfer=tid)
 THEN RAISE EXCEPTION 'review not found' USING ERRCODE='P3103'; END IF;
 SELECT * INTO STRICT payment FROM public.transfers WHERE id=tid AND sender=actor FOR UPDATE;
 IF parts[2]='APPROVE' THEN
   method:=parts[4];confirmed:=parts[5]::timestamptz;digest:=parts[6];
   IF method NOT IN ('REGISTERED_CONTACT_CALLBACK','IN_PERSON_NIA_BIOMETRIC','TRUSTED_DEVICE_CONFIRMATION')
   OR confirmed IS NULL OR confirmed>clock_timestamp() OR confirmed<clock_timestamp()-interval '5 minutes'
   OR confirmed<(SELECT max(created_at) FROM public.customer_review_alerts WHERE recipient=actor AND transfer=tid)
   OR digest IS DISTINCT FROM payment.payload_hash
   THEN RAISE EXCEPTION 'independent customer confirmation required' USING ERRCODE='P3103'; END IF;
 END IF;
 SELECT * INTO existing FROM public.customer_review_decisions WHERE recipient=actor AND transfer=tid;
 IF FOUND THEN
 IF existing.decision=parts[2] AND existing.reference=ref AND existing.verification_method IS NOT DISTINCT FROM method AND existing.verified_at IS NOT DISTINCT FROM confirmed AND existing.payment_digest IS NOT DISTINCT FROM digest THEN RETURN; END IF;
 RAISE EXCEPTION 'review immutable' USING ERRCODE='P3103'; END IF;
 IF NOT EXISTS(SELECT 1 FROM public.transfers WHERE id=tid AND state IN ('AWAITING','PENDING_INQUIRY'))
 THEN RAISE EXCEPTION 'review no longer pending' USING ERRCODE='P3103'; END IF;
 BEGIN
 INSERT INTO public.customer_review_decisions(recipient,transfer,decision,reference,request_id,verification_method,verified_at,payment_digest) VALUES(actor,tid,parts[2],ref,req,method,confirmed,digest);
 EXCEPTION WHEN unique_violation THEN RAISE EXCEPTION 'review reference reused' USING ERRCODE='P3103'; END;
EXCEPTION WHEN no_data_found OR invalid_text_representation OR invalid_datetime_format OR datetime_field_overflow THEN RAISE EXCEPTION 'review authority or freshness invalid' USING ERRCODE='P3103';
END $$;

CREATE OR REPLACE FUNCTION customer_review_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF EXISTS(SELECT 1 FROM public.customer_review_alerts a WHERE a.transfer=NEW.transfer)
 AND NOT EXISTS(SELECT 1 FROM public.customer_review_requirements q JOIN public.customer_review_decisions d USING(recipient,transfer)
 JOIN public.transfers t ON t.id=q.transfer
 WHERE q.transfer=NEW.transfer AND q.recipient=t.sender AND d.decision='APPROVE'
 AND d.verification_method IS NOT NULL AND d.verified_at IS NOT NULL AND d.payment_digest=t.payload_hash)
 THEN RAISE EXCEPTION 'sending bank customer confirmation required' USING ERRCODE='P3102'; END IF;
 RETURN NEW;
END $$;
DROP FUNCTION gateway_customer_alerts(text,bigint);
CREATE FUNCTION gateway_customer_alerts(actor text,after_seq bigint)
RETURNS TABLE(sequence bigint,transfer uuid,reason text,amount numeric,review_state text,payment_digest text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM public.gateway_assert_actor(actor);
 IF after_seq IS NULL OR after_seq<0 THEN RAISE EXCEPTION 'invalid cursor' USING ERRCODE='22023'; END IF;
 RETURN QUERY SELECT a.sequence,a.transfer,a.reason,a.amount,
 CASE WHEN actor<>t.sender THEN 'ADVISORY' ELSE coalesce(d.decision,'PENDING') END,
 CASE WHEN actor=t.sender THEN t.payload_hash ELSE NULL END
 FROM public.customer_review_alerts a JOIN public.transfers t ON t.id=a.transfer
 LEFT JOIN public.customer_review_decisions d ON d.recipient=t.sender AND d.transfer=a.transfer
 WHERE a.recipient=actor AND a.sequence>after_seq ORDER BY a.sequence LIMIT 100;
END $$;
REVOKE ALL ON FUNCTION gateway_customer_alerts(text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION gateway_customer_alerts(text,bigint) TO ipn_gateway,ipn_app;
