-- Historical observations remain immutable; all new observations bind the exact signed debit request.
ALTER TABLE customer_payment_observations ADD COLUMN source_request uuid;
ALTER TABLE customer_payment_observations ADD CONSTRAINT customer_observation_source
 FOREIGN KEY(sender,source_request) REFERENCES financial_authorizations(participant,request_id);

INSERT INTO ipn_settings(key,value,unit,min_value,max_value,description) VALUES
 ('customer_review_max_age_seconds',300,'seconds',10,900,'Maximum age of an admitted review and its customer confirmation at application.');

CREATE OR REPLACE FUNCTION branch_identity_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE t jsonb;
BEGIN
 IF NEW.channel<>'BRANCH' THEN
   IF NEW.identity_subject IS NOT NULL THEN RAISE EXCEPTION 'identity on a digital payment' USING ERRCODE='P3101'; END IF;
   RETURN NEW;
 END IF;
 SELECT f.terms INTO t FROM public.financial_authorizations f
 WHERE f.participant=NEW.sender AND f.request_id=NEW.source_request AND f.kind='DEBIT'
 AND f.terms->>'operation'='pacs.008' AND f.terms->>'transfer'=NEW.transfer::text
 AND f.terms->>'receiver'=NEW.receiver AND (f.terms->>'amount')::numeric=NEW.amount
 AND f.terms->>'channel'='BRANCH';
 IF t IS NOT NULL AND t->>'identity'='VERIFIED' THEN
   IF (t->>'verification')::uuid IS DISTINCT FROM NEW.verification_ref
      OR (t->>'verified')::timestamptz IS DISTINCT FROM NEW.verified_at
      OR t->>'identityProvider' IS NULL OR t->>'identitySubject' IS NULL THEN
     RAISE EXCEPTION 'branch identity verification does not match this payment' USING ERRCODE='P3101'; END IF;
   NEW.identity_provider:=t->>'identityProvider';NEW.identity_subject:=t->>'identitySubject';
 ELSIF public.ipn_setting('branch_identity_attestation_required')=1 THEN
   RAISE EXCEPTION 'branch identity not verified by an attested identity provider (%)',
     coalesce(t->>'identityError',t->>'identity','no authorization') USING ERRCODE='P3101';
 ELSE NEW.identity_provider:=NULL;NEW.identity_subject:=NULL;
 END IF;
 RETURN NEW;
END $$;

CREATE OR REPLACE FUNCTION customer_observe(actor text,target text,tid uuid,value numeric,payer text,payee text,origin text,
 added timestamptz,verification uuid,verified timestamptz,source uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE secret_key bytea; source_token bytea; destination_token bytea; stamp timestamptz;
 p public.customer_risk_policy%ROWTYPE; n bigint; total numeric; new_payee boolean; first_seen timestamptz;
 party text; who text; seen_by text;
BEGIN
 IF NOT public.ipn_exclusive_service_role('ipn_app') THEN RAISE EXCEPTION 'trusted core required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 IF actor IS NULL OR target IS NULL OR actor=target OR tid IS NULL OR value IS NULL OR value<=0 OR source IS NULL
 OR payer IS NULL OR payee IS NULL OR payer!~'^(LOCAL|IBAN):[A-Za-z0-9][A-Za-z0-9._/-]{0,34}$'
 OR payee!~'^(LOCAL|IBAN):[A-Za-z0-9][A-Za-z0-9._/-]{0,34}$'
 OR origin IS NULL OR origin NOT IN ('DIGITAL','BRANCH') THEN RAISE EXCEPTION 'invalid customer payment' USING ERRCODE='22023'; END IF;
 stamp:=clock_timestamp();
 IF origin='BRANCH' AND (verification IS NULL OR verified IS NULL OR verified>stamp+public.ipn_setting('branch_verification_clock_skew_seconds')*interval '1 second'
 OR verified<stamp-public.ipn_setting('branch_verification_max_age_seconds')*interval '1 second') THEN RAISE EXCEPTION 'branch verification stale or missing' USING ERRCODE='P3101'; END IF;
 IF origin='DIGITAL' AND (verification IS NOT NULL OR verified IS NOT NULL) THEN RAISE EXCEPTION 'invalid channel' USING ERRCODE='P3101'; END IF;
 SELECT secret INTO STRICT secret_key FROM public.customer_token_secret WHERE singleton;
 source_token:=sha256(secret_key||sha256(convert_to(actor||':'||payer,'UTF8')));
 destination_token:=sha256(secret_key||sha256(convert_to(target||':'||payee,'UTF8')));
 -- Separate lock namespace; all branch observations of a payer serialize before the destination lock.
 IF origin='BRANCH' THEN
   PERFORM pg_advisory_xact_lock(hashtextextended(encode(source_token,'hex'),310032));
 END IF;
 -- One destination account lock across sending institutions. This serializes concurrent flood checks.
 PERFORM pg_advisory_xact_lock(hashtextextended(encode(destination_token,'hex'),310031));
 stamp:=clock_timestamp();
 SELECT * INTO p FROM public.customer_risk_policy WHERE participant=actor;
 IF NOT FOUND THEN p.large_amount:=public.ipn_setting('customer_large_amount_default');p.new_payee_amount:=public.ipn_setting('customer_new_payee_amount_default');
   p.new_payee_hours:=public.ipn_setting('customer_new_payee_hours_default'); END IF;
 -- Destination institution controls thresholds for incoming flood detection.
 SELECT coalesce(q.flood_count,public.ipn_setting('customer_flood_count_default')::integer),
  coalesce(q.flood_window_seconds,public.ipn_setting('customer_flood_window_seconds_default')::integer),
  coalesce(q.flood_amount,public.ipn_setting('customer_flood_amount_default'))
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
 INSERT INTO public.customer_payment_observations(transfer,sender,receiver,payer_token,payee_token,amount,observed_at,
   channel,payee_added_at,verification_ref,verified_at,source_request)
 VALUES(tid,actor,target,source_token,destination_token,value,stamp,origin,added,verification,verified,source);
 EXCEPTION WHEN unique_violation THEN RAISE EXCEPTION 'verification or transaction replay' USING ERRCODE='P3101';
 END;
 -- Sorted recipient order prevents alert cursor inversion with concurrent flows.
 FOR party IN SELECT x FROM unnest(ARRAY[actor,target]) AS v(x) ORDER BY x LOOP
   IF party=actor AND value>=p.large_amount THEN PERFORM public.customer_alert(party,tid,'LARGE_PAYMENT',value); END IF;
   IF party=actor AND new_payee AND value>=p.new_payee_amount THEN PERFORM public.customer_alert(party,tid,'NEW_PAYEE_LARGE_PAYMENT',value); END IF;
   IF n>=p.flood_count THEN PERFORM public.customer_alert(party,tid,'PAYEE_FLOOD_COUNT',value); END IF;
   IF total>=p.flood_amount THEN PERFORM public.customer_alert(party,tid,'PAYEE_FLOOD_AMOUNT',value); END IF;
 END LOOP;
 -- A conflicting pending identity must also be reviewed; waiting for the first settlement creates a race.
 SELECT o.identity_provider,o.identity_subject INTO who,seen_by FROM public.customer_payment_observations o WHERE o.transfer=tid;
 IF seen_by IS NOT NULL AND (
    EXISTS(SELECT 1 FROM public.customer_payment_observations o JOIN public.transfers t ON t.id=o.transfer
               WHERE o.sender=actor AND o.payer_token=source_token AND o.identity_subject IS NOT NULL AND o.transfer<>tid
               AND t.state IN ('AWAITING','PENDING_INQUIRY')
               AND (o.identity_provider,o.identity_subject) IS DISTINCT FROM (who,seen_by))
    OR (EXISTS(SELECT 1 FROM public.customer_payment_observations o JOIN public.journal j ON j.transfer=o.transfer
               WHERE o.sender=actor AND o.payer_token=source_token AND o.identity_subject IS NOT NULL AND o.transfer<>tid)
    AND NOT EXISTS(SELECT 1 FROM public.customer_payment_observations o JOIN public.journal j ON j.transfer=o.transfer
               WHERE o.sender=actor AND o.payer_token=source_token AND o.identity_provider=who AND o.identity_subject=seen_by AND o.transfer<>tid)))
 THEN PERFORM public.customer_alert(actor,tid,'BRANCH_IDENTITY_HOLDER_CHANGE',value); END IF;
END $$;
REVOKE ALL ON FUNCTION customer_observe(text,text,uuid,numeric,text,text,text,timestamptz,uuid,timestamptz,uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION customer_observe(text,text,uuid,numeric,text,text,text,timestamptz,uuid,timestamptz) FROM PUBLIC,ipn_app;

CREATE OR REPLACE FUNCTION personal_data_erase_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF coalesce(current_setting('ipn.personal_data_erase',true),'')<>'on' THEN
   RAISE EXCEPTION 'append-only table' USING ERRCODE='55000';
 END IF;
 IF TG_TABLE_NAME='native_cop_queries' THEN
   IF OLD.erased_at IS NOT NULL OR NEW.erased_at IS NULL OR NEW.account IS NOT NULL
      OR (NEW.lookup_id,NEW.requester,NEW.recipient,NEW.request_id,NEW.created_at,NEW.expires_at)
         IS DISTINCT FROM (OLD.lookup_id,OLD.requester,OLD.recipient,OLD.request_id,OLD.created_at,OLD.expires_at)
   THEN RAISE EXCEPTION 'erase may only clear the account number' USING ERRCODE='55000'; END IF;
 ELSIF TG_TABLE_NAME='native_cop_answers' THEN
   IF OLD.erased_at IS NOT NULL OR NEW.erased_at IS NULL OR NEW.name IS NOT NULL
      OR (NEW.lookup_id,NEW.responder,NEW.request_id,NEW.outcome,NEW.answered_at)
         IS DISTINCT FROM (OLD.lookup_id,OLD.responder,OLD.request_id,OLD.outcome,OLD.answered_at)
   THEN RAISE EXCEPTION 'erase may only clear the account name' USING ERRCODE='55000'; END IF;
 ELSIF TG_TABLE_NAME='customer_payment_observations' THEN
   IF OLD.identity_subject IS NULL OR NEW.identity_subject IS NOT NULL OR NEW.identity_provider IS NOT NULL
      OR (NEW.transfer,NEW.sender,NEW.receiver,NEW.payer_token,NEW.payee_token,NEW.amount,NEW.observed_at,NEW.channel,NEW.payee_added_at,NEW.verification_ref,NEW.verified_at,NEW.source_request)
         IS DISTINCT FROM (OLD.transfer,OLD.sender,OLD.receiver,OLD.payer_token,OLD.payee_token,OLD.amount,OLD.observed_at,OLD.channel,OLD.payee_added_at,OLD.verification_ref,OLD.verified_at,OLD.source_request)
   THEN RAISE EXCEPTION 'erase may only clear the branch identity pseudonym' USING ERRCODE='55000'; END IF;
 ELSIF TG_TABLE_NAME='ingress_inbox' THEN
   IF NEW.body IS DISTINCT FROM convert_to('ERASED','UTF8')
      OR (NEW.participant,NEW.request_id,NEW.pq_signature,NEW.ec_signature)
         IS DISTINCT FROM (OLD.participant,OLD.request_id,OLD.pq_signature,OLD.ec_signature)
      OR NOT EXISTS(SELECT 1 FROM public.authenticated_requests a WHERE a.participant=OLD.participant
                    AND a.request_id=OLD.request_id AND a.operation IN ('ipn.cop.request','ipn.cop.answer'))
   THEN RAISE EXCEPTION 'erase may only clear a name enquiry body' USING ERRCODE='55000'; END IF;
 END IF;
 RETURN NEW;
END $$;

CREATE OR REPLACE FUNCTION ipn_reserve(p_sender text,p_receiver text,p_id uuid,p_amount numeric,p_payload_hash text,p_source uuid)
RETURNS TABLE(id uuid,sender text,receiver text,amount numeric,state text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
#variable_conflict use_column
DECLARE active int; cap numeric; v jsonb; original public.transfers%ROWTYPE; used numeric; taken smallint;
BEGIN
 PERFORM public.gov_read_committed();
 IF p_id IS NULL OR p_sender IS NULL OR p_receiver IS NULL 
    OR p_amount IS NULL OR p_amount<=0 OR p_amount<>trunc(p_amount,4)
    OR p_payload_hash IS NULL OR p_payload_hash !~ '^[0-9a-f]{64}$'
 THEN RAISE EXCEPTION 'invalid reservation arguments' USING ERRCODE='22023'; END IF;
 -- Same transfer lock as Java. Direct SQL callers cannot race past the identity check.
 PERFORM pg_advisory_xact_lock(hashtextextended('uetr:'||p_id::text,0));
 PERFORM public.gov_assert_open(p_sender,p_receiver);
 SELECT terms INTO v FROM public.financial_authorizations WHERE participant=p_sender AND request_id=p_source AND kind='DEBIT';
 IF v IS NULL THEN RAISE EXCEPTION 'independent debit authorization required' USING ERRCODE='P3501'; END IF;
 IF v->>'receiver' IS DISTINCT FROM p_receiver OR (v->>'amount')::numeric IS DISTINCT FROM p_amount
 OR (v->>'transfer' IS NOT NULL AND (v->>'transfer')::uuid IS DISTINCT FROM p_id)
 OR (v->>'digest' IS NOT NULL AND v->>'digest' IS DISTINCT FROM p_payload_hash)
 THEN RAISE EXCEPTION 'authorization terms mismatch' USING ERRCODE='P3402'; END IF;
 PERFORM public.financial_assert_credential(p_sender,p_source);
 -- Existing ids are immutable; never create another risk observation on retry.
 IF EXISTS(SELECT 1 FROM public.transfers WHERE id=p_id) THEN
   IF NOT EXISTS(SELECT 1 FROM public.transfers WHERE id=p_id AND sender=p_sender AND receiver=p_receiver AND amount=p_amount AND payload_hash=p_payload_hash AND source_request=p_source)
   THEN RAISE EXCEPTION 'transfer identity conflict' USING ERRCODE='P3402'; END IF;
   RETURN;
 END IF;
 -- Protect logical payment identifiers even when the normal Java ISO path is bypassed.
 IF v->>'operation'='pacs.008' THEN
   PERFORM pg_advisory_xact_lock(hashtextextended('authority-message:'||p_sender||':'||(v->>'message'),350035));
   PERFORM pg_advisory_xact_lock(hashtextextended('authority-transaction:'||p_sender||':'||(v->>'transaction'),350035));
   IF EXISTS(SELECT 1 FROM public.transfers t JOIN public.financial_authorizations f ON f.participant=t.sender AND f.request_id=t.source_request
     WHERE t.sender=p_sender AND f.terms->>'operation'='pacs.008'
     AND (f.terms->>'message'=v->>'message' OR f.terms->>'transaction'=v->>'transaction'))
   THEN RAISE EXCEPTION 'duplicate signed payment identity' USING ERRCODE='P3402'; END IF;
   PERFORM public.customer_observe(p_sender,p_receiver,p_id,p_amount,v->>'payer',v->>'payee',v->>'channel',
      (v->>'added')::timestamptz,(v->>'verification')::uuid,(v->>'verified')::timestamptz,p_source);
 ELSIF v->>'operation'='pacs.004' THEN
   PERFORM pg_advisory_xact_lock(hashtextextended('authority-return:'||p_sender||':'||(v->>'returnId'),350035));
   IF EXISTS(SELECT 1 FROM public.transfers t JOIN public.financial_authorizations f ON f.participant=t.sender AND f.request_id=t.source_request
     WHERE t.sender=p_sender AND f.terms->>'operation'='pacs.004' AND f.terms->>'returnId'=v->>'returnId')
   THEN RAISE EXCEPTION 'duplicate return identifier' USING ERRCODE='P3402'; END IF;
   SELECT * INTO original FROM public.transfers WHERE id=(v->>'original')::uuid FOR UPDATE;
   IF NOT FOUND OR original.state<>'SETTLED_FINAL' OR original.sender<>p_receiver OR original.receiver<>p_sender
   OR original.amount IS DISTINCT FROM (v->>'originalAmount')::numeric
   OR NOT EXISTS(SELECT 1 FROM public.financial_authorizations f WHERE f.participant=original.sender AND f.request_id=original.source_request
      AND f.terms->>'message'=v->>'originalMessage' AND f.terms->>'end'=v->>'originalEnd' AND f.terms->>'transaction'=v->>'originalTransaction')
   THEN RAISE EXCEPTION 'return authorization reference mismatch' USING ERRCODE='P3402'; END IF;
   SELECT coalesce(sum(t.amount),0) INTO used FROM public.transfers t JOIN public.financial_authorizations f
     ON f.participant=t.sender AND f.request_id=t.source_request
     WHERE f.terms->>'operation'='pacs.004' AND f.terms->>'original'=v->>'original' AND t.state<>'REJECTED';
   IF used+p_amount>original.amount THEN RAISE EXCEPTION 'return cap exceeded' USING ERRCODE='P3402'; END IF;
 END IF;
 IF p_source IS NULL THEN RAISE EXCEPTION 'debit is not authorized by the sending participant' USING ERRCODE='P3402'; END IF;
 SELECT count(*) FILTER (WHERE l.status='ACTIVE'),max(l.per_transfer) FILTER (WHERE l.id=p_sender)
   INTO active,cap FROM public.lock_ipn_participants(p_sender,p_receiver) l;
 IF active<>2 OR p_sender=p_receiver THEN RAISE EXCEPTION 'participant unavailable' USING ERRCODE='P3404'; END IF;
 IF p_amount>cap THEN RAISE EXCEPTION 'per-transfer limit exceeded' USING ERRCODE='P3405'; END IF;
 -- One sender stripe only; the receiver's money rows are not touched until settlement.
 taken:=public.position_take(p_sender,p_id,p_amount);
 INSERT INTO public.transfers(id,sender,receiver,amount,payload_hash,source_request,stripe)
 VALUES (p_id,p_sender,p_receiver,p_amount,p_payload_hash,p_source,taken) ON CONFLICT (id) DO NOTHING;
 IF NOT FOUND THEN   -- a concurrent identical reservation won: give the funds back on the stripe this call still holds
   UPDATE public.position_stripes SET available=available+p_amount,reserved=reserved-p_amount WHERE participant=p_sender AND stripe=taken;
   IF NOT EXISTS(SELECT 1 FROM public.transfers t WHERE t.id=p_id AND t.sender=p_sender
      AND t.receiver=p_receiver AND t.amount=p_amount AND t.payload_hash=p_payload_hash AND t.source_request=p_source)
   THEN RAISE EXCEPTION 'transfer identity conflict' USING ERRCODE='P3402'; END IF;
   RETURN;
 END IF;
 RETURN QUERY SELECT t.id,t.sender,t.receiver,t.amount,t.state FROM public.transfers t WHERE t.id=p_id;
END;
$f$;

CREATE OR REPLACE FUNCTION apply_customer_review(actor text,req uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE parts text[]; tid uuid; ref uuid; confirmed timestamptz; method text; digest text; payment public.transfers%ROWTYPE; existing public.customer_review_decisions%ROWTYPE;
BEGIN
 IF NOT public.ipn_exclusive_service_role('ipn_app') THEN RAISE EXCEPTION 'trusted core required' USING ERRCODE='42501'; END IF;
 IF NOT EXISTS(SELECT 1 FROM public.financial_authorizations WHERE participant=actor AND request_id=req)
 THEN RAISE EXCEPTION 'independent review pending' USING ERRCODE='P3501'; END IF;
 IF NOT EXISTS(SELECT 1 FROM public.financial_authorizations WHERE participant=actor AND request_id=req AND kind='REVIEW')
 THEN RAISE EXCEPTION 'independent review verification required' USING ERRCODE='P3103'; END IF;
 PERFORM public.financial_assert_credential(actor,req);
 SELECT string_to_array(convert_from(i.body,'UTF8'),'|') INTO STRICT parts
 FROM public.authenticated_requests a JOIN public.ingress_inbox i USING(participant,request_id)
 JOIN public.customer_review_authorities k ON k.participant=a.participant AND k.key_id=a.key_id
 WHERE a.participant=actor AND a.request_id=req AND a.operation='ipn.customer.review'
 AND a.accepted_at>=clock_timestamp()-public.ipn_setting('customer_review_max_age_seconds')*interval '1 second';
 IF parts[2] IS NULL OR parts[2] NOT IN ('APPROVE','DENY') OR (parts[2]='APPROVE' AND cardinality(parts)<>6) OR (parts[2]='DENY' AND cardinality(parts)<>3) THEN RAISE EXCEPTION 'invalid review' USING ERRCODE='P3103'; END IF;
 tid:=parts[1]::uuid;ref:=parts[3]::uuid;
 IF NOT EXISTS(SELECT 1 FROM public.customer_review_requirements WHERE recipient=actor AND transfer=tid)
 THEN RAISE EXCEPTION 'review not found' USING ERRCODE='P3103'; END IF;
 SELECT * INTO STRICT payment FROM public.transfers WHERE id=tid AND sender=actor FOR UPDATE;
 IF parts[2]='APPROVE' THEN
   method:=parts[4];confirmed:=parts[5]::timestamptz;digest:=parts[6];
   IF method IS NULL OR method NOT IN ('REGISTERED_CONTACT_CALLBACK','IN_PERSON_NIA_BIOMETRIC','TRUSTED_DEVICE_CONFIRMATION')
   OR confirmed IS NULL OR confirmed>clock_timestamp() OR confirmed<clock_timestamp()-public.ipn_setting('customer_review_max_age_seconds')*interval '1 second'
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

-- Keep the observation linked to the actual reserved transfer, including the exact source request.
-- Historical NULL source links remain auditable without pretending that the new evidence existed earlier.
CREATE FUNCTION customer_observation_evidence_consistent() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT NOT EXISTS(
  SELECT 1 FROM public.customer_payment_observations o JOIN public.transfers t ON t.id=o.transfer
  WHERE o.sender<>t.sender OR o.receiver<>t.receiver OR o.amount<>t.amount
   OR (o.source_request IS NOT NULL AND o.source_request IS DISTINCT FROM t.source_request)
   OR (public.ipn_network_id() IS NOT NULL AND o.source_request IS NULL)
 ) AND NOT EXISTS(
  SELECT 1 FROM public.customer_review_alerts a JOIN public.transfers t ON t.id=a.transfer
  WHERE t.state='SETTLED_FINAL' AND NOT EXISTS(
   SELECT 1 FROM public.customer_review_requirements q JOIN public.customer_review_decisions d USING(recipient,transfer)
   WHERE q.transfer=t.id AND q.recipient=t.sender AND d.decision='APPROVE'
    AND d.verification_method IS NOT NULL AND d.verified_at IS NOT NULL AND d.payment_digest=t.payload_hash
  )
 )
$$;
REVOKE ALL ON FUNCTION customer_observation_evidence_consistent() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION customer_observation_evidence_consistent() TO ipn_app,ipn_recovery_reader;
