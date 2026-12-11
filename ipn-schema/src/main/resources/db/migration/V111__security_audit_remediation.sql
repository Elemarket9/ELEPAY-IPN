-- V111: Post-V110 independent source-audit security remediation.
-- 1. Scope customer controls, fraud marks, and CoP tokens by account-servicing institution (DbtrAgt/CdtrAgt)
--    so identical account numbers at sibling indirect institutions cannot collide.
-- 2. Bind branch_identity_guard to debtor_agent/creditor_agent alongside IndependentAuthority v2 4-agent challenge.
-- 3. Require independently verified settled pacs.008 beneficiary evidence for transaction-linked fraud marks and FRAD corroboration.
-- 4. Extend ipn_witness verification to historical sponsorship versions, eligibility, and durable routing integrity.
-- 5. Enforce monotonic per-recipient emitted_at on event projection and eliminate risk_evaluate out-of-order velocity undercounting.
-- 6. Remove single-transaction multi-recipient project_all_participant_events() to eliminate cross-participant lock accumulation.

-- ============================================================================
-- 1 & 2. Account-servicing institution scoping for customer controls & CoP
-- ============================================================================
ALTER TABLE public.customer_payment_observations
  ADD COLUMN debtor_agent text,
  ADD COLUMN creditor_agent text;

ALTER TABLE public.native_cop_queries
  ADD COLUMN target_institution text;

CREATE OR REPLACE FUNCTION public.personal_data_erase_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF coalesce(current_setting('ipn.personal_data_erase',true),'')<>'on' THEN
   RAISE EXCEPTION 'append-only table' USING ERRCODE='55000';
 END IF;
 IF TG_TABLE_NAME='native_cop_queries' THEN
   IF OLD.erased_at IS NOT NULL OR NEW.erased_at IS NULL OR NEW.account IS NOT NULL
      OR (NEW.lookup_id,NEW.requester,NEW.recipient,NEW.target_institution,NEW.request_id,NEW.created_at,NEW.expires_at)
         IS DISTINCT FROM (OLD.lookup_id,OLD.requester,OLD.recipient,OLD.target_institution,OLD.request_id,OLD.created_at,OLD.expires_at)
   THEN RAISE EXCEPTION 'erase may only clear the account number' USING ERRCODE='55000'; END IF;
 ELSIF TG_TABLE_NAME='native_cop_answers' THEN
   IF OLD.erased_at IS NOT NULL OR NEW.erased_at IS NULL OR NEW.name IS NOT NULL
      OR (NEW.lookup_id,NEW.responder,NEW.request_id,NEW.outcome,NEW.answered_at)
         IS DISTINCT FROM (OLD.lookup_id,OLD.responder,OLD.request_id,OLD.outcome,OLD.answered_at)
   THEN RAISE EXCEPTION 'erase may only clear the account name' USING ERRCODE='55000'; END IF;
 ELSIF TG_TABLE_NAME='customer_payment_observations' THEN
   IF OLD.identity_subject IS NULL OR NEW.identity_subject IS NOT NULL OR NEW.identity_provider IS NOT NULL
      OR (NEW.transfer,NEW.sender,NEW.receiver,NEW.debtor_agent,NEW.creditor_agent,NEW.payer_token,NEW.payee_token,NEW.amount,NEW.observed_at,NEW.channel,NEW.payee_added_at,NEW.verification_ref,NEW.verified_at,NEW.source_request)
         IS DISTINCT FROM (OLD.transfer,OLD.sender,OLD.receiver,OLD.debtor_agent,OLD.creditor_agent,OLD.payer_token,OLD.payee_token,OLD.amount,OLD.observed_at,OLD.channel,OLD.payee_added_at,OLD.verification_ref,OLD.verified_at,OLD.source_request)
   THEN RAISE EXCEPTION 'erase may only clear the branch identity pseudonym' USING ERRCODE='55000'; END IF;
 ELSIF TG_TABLE_NAME='ingress_inbox' THEN
   IF NEW.body IS DISTINCT FROM convert_to('ERASED','UTF8')
      OR (NEW.participant,NEW.request_id,NEW.pq_signature,NEW.ec_signature)
         IS DISTINCT FROM (OLD.participant,OLD.request_id,OLD.pq_signature,OLD.ec_signature)
      OR NOT EXISTS(SELECT 1 FROM public.authenticated_requests a WHERE a.participant=OLD.participant
                    AND a.request_id=OLD.request_id AND a.operation IN ('ipn.cop.request','ipn.cop.answer','ipn.claim.lookup','ipn.claim.redeem'))
      OR EXISTS(SELECT 1 FROM public.claim_gateway_queue q WHERE q.participant=OLD.participant AND q.request_id=OLD.request_id)
   THEN RAISE EXCEPTION 'erase may only clear a name enquiry or processed claim submission body' USING ERRCODE='55000'; END IF;
 END IF;
 RETURN NEW;
END $$;

CREATE OR REPLACE FUNCTION public.branch_identity_guard() RETURNS trigger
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
 AND coalesce(f.terms->>'debtorAgent',NEW.sender)=coalesce(NEW.debtor_agent,NEW.sender)
 AND coalesce(f.terms->>'creditorAgent',NEW.receiver)=coalesce(NEW.creditor_agent,NEW.receiver)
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

CREATE FUNCTION public.customer_observe(
 actor text,target text,tid uuid,value numeric,payer text,payee text,origin text,
 added timestamptz,verification uuid,verified timestamptz,source uuid,
 p_debtor_agent text,p_creditor_agent text
) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE secret_key bytea; source_token bytea; destination_token bytea; stamp timestamptz;
 p public.customer_risk_policy%ROWTYPE; n bigint; total numeric; new_payee boolean; first_seen timestamptz;
 party text; who text; seen_by text;
 v_debtor text := coalesce(p_debtor_agent, actor);
 v_creditor text := coalesce(p_creditor_agent, target);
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
 source_token:=sha256(secret_key||sha256(convert_to(v_debtor||':'||payer,'UTF8')));
 destination_token:=sha256(secret_key||sha256(convert_to(v_creditor||':'||payee,'UTF8')));
 IF origin='BRANCH' THEN
   PERFORM pg_advisory_xact_lock(hashtextextended(encode(source_token,'hex'),310032));
 END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(encode(destination_token,'hex'),310031));
 stamp:=clock_timestamp();
 SELECT * INTO p FROM public.customer_risk_policy WHERE participant=actor;
 IF NOT FOUND THEN p.large_amount:=public.ipn_setting('customer_large_amount_default');p.new_payee_amount:=public.ipn_setting('customer_new_payee_amount_default');
   p.new_payee_hours:=public.ipn_setting('customer_new_payee_hours_default'); END IF;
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
 INSERT INTO public.customer_payment_observations(transfer,sender,receiver,debtor_agent,creditor_agent,payer_token,payee_token,amount,observed_at,
   channel,payee_added_at,verification_ref,verified_at,source_request)
 VALUES(tid,actor,target,v_debtor,v_creditor,source_token,destination_token,value,stamp,origin,added,verification,verified,source);
 EXCEPTION WHEN unique_violation THEN RAISE EXCEPTION 'verification or transaction replay' USING ERRCODE='P3101';
 END;
 FOR party IN SELECT x FROM unnest(ARRAY[actor,target]) AS v(x) ORDER BY x LOOP
   IF party=actor AND value>=p.large_amount THEN PERFORM public.customer_alert(party,tid,'LARGE_PAYMENT',value); END IF;
   IF party=actor AND new_payee AND value>=p.new_payee_amount THEN PERFORM public.customer_alert(party,tid,'NEW_PAYEE_LARGE_PAYMENT',value); END IF;
   IF n>=p.flood_count THEN PERFORM public.customer_alert(party,tid,'PAYEE_FLOOD_COUNT',value); END IF;
   IF total>=p.flood_amount THEN PERFORM public.customer_alert(party,tid,'PAYEE_FLOOD_AMOUNT',value); END IF;
 END LOOP;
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
REVOKE ALL ON FUNCTION public.customer_observe(text,text,uuid,numeric,text,text,text,timestamptz,uuid,timestamptz,uuid,text,text) FROM PUBLIC,ipn_app,ipn_gateway;

CREATE OR REPLACE FUNCTION public.apply_verified_cop(actor text,req uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE op text; payload bytea; admitted timestamptz; v text[]; q public.native_cop_queries%ROWTYPE; nm text;
 ttl interval:=public.ipn_setting('name_enquiry_ttl_seconds')*interval '1 second';
 v_target_inst text;
BEGIN
 SELECT a.operation,i.body,a.accepted_at INTO STRICT op,payload,admitted
 FROM public.authenticated_requests a JOIN public.ingress_inbox i USING(participant,request_id)
 WHERE a.participant=actor AND a.request_id=req;
 IF admitted<=clock_timestamp()-ttl OR op NOT IN ('ipn.cop.request','ipn.cop.answer')
 THEN RAISE EXCEPTION 'expired or invalid lookup' USING ERRCODE='P1702'; END IF;
 v:=string_to_array(convert_from(payload,'UTF8'),'|');
 IF op='ipn.cop.request' THEN
   IF cardinality(v) NOT IN (2,3) OR v[1]!~'^[A-Z0-9][A-Z0-9-]{0,31}$'
      OR v[2]!~'^[A-Za-z0-9][A-Za-z0-9./-]{0,33}$' OR v[1]=actor
      OR NOT public.native_participant_available(actor,v[1])
   THEN RAISE EXCEPTION 'invalid or unavailable lookup' USING ERRCODE='P1702'; END IF;
   IF cardinality(v)=3 THEN
     v_target_inst := v[3];
     IF v_target_inst!~'^[A-Z0-9][A-Z0-9-]{0,31}$'
        OR (v_target_inst<>v[1] AND NOT EXISTS(
          SELECT 1 FROM public.indirect_participants ip
          WHERE ip.indirect_id=v_target_inst AND ip.sponsor=v[1] AND ip.status='ACTIVE'))
     THEN RAISE EXCEPTION 'invalid or unavailable lookup' USING ERRCODE='P1702'; END IF;
   ELSE
     v_target_inst := v[1];
   END IF;
   IF public.name_enquiry_suspended(actor) THEN
     RAISE EXCEPTION 'name enquiry suspended' USING ERRCODE='P1702'; END IF;
   INSERT INTO public.native_cop_queries(requester,recipient,target_institution,request_id,account,expires_at)
   VALUES(actor,v[1],v_target_inst,req,v[2],clock_timestamp()+ttl);
 ELSE
   IF cardinality(v)<>3 OR v[1]!~'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
      OR v[2] NOT IN ('FOUND','NOT_FOUND')
   THEN RAISE EXCEPTION 'invalid lookup answer' USING ERRCODE='P1702'; END IF;
   SELECT * INTO q FROM public.native_cop_queries WHERE lookup_id=v[1]::uuid AND recipient=actor FOR UPDATE;
   IF NOT FOUND OR q.expires_at<=clock_timestamp() OR NOT public.native_participant_available(q.requester,q.recipient)
   THEN RAISE EXCEPTION 'invalid or unavailable lookup' USING ERRCODE='P1702'; END IF;
   IF v[2]='FOUND' THEN
      nm:=convert_from(decode(v[3],'base64'),'UTF8');
      IF nm IS NULL OR char_length(nm) NOT BETWEEN 1 AND 140 OR nm~'[[:cntrl:]]' OR btrim(nm)=''
      THEN RAISE EXCEPTION 'invalid lookup answer' USING ERRCODE='P1702'; END IF;
   ELSIF v[3]<>'-' THEN RAISE EXCEPTION 'invalid lookup answer' USING ERRCODE='P1702'; END IF;
   INSERT INTO public.native_cop_answers(lookup_id,responder,request_id,outcome,name)
   VALUES(q.lookup_id,actor,req,v[2],nm) ON CONFLICT(lookup_id) DO NOTHING;
   IF NOT FOUND THEN
     IF NOT EXISTS(SELECT 1 FROM public.native_cop_answers a WHERE a.lookup_id=q.lookup_id
         AND a.outcome=v[2] AND a.name IS NOT DISTINCT FROM nm)
     THEN RAISE EXCEPTION 'conflicting lookup answer' USING ERRCODE='P1702'; END IF;
   ELSE
     IF v[2]='NOT_FOUND' THEN PERFORM public.name_enquiry_harvest_check(q.requester,q.request_id); END IF;
   END IF;
 END IF;
END $$;

CREATE OR REPLACE FUNCTION public.name_confirmation_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE k bytea; a public.native_cop_answers%ROWTYPE;
BEGIN
 IF public.ipn_setting('name_confirmation_required')=0 THEN RETURN NEW; END IF;
 SELECT secret INTO STRICT k FROM public.customer_token_secret WHERE singleton;
 SELECT x.* INTO a FROM public.native_cop_queries q JOIN public.native_cop_answers x USING(lookup_id)
 WHERE q.requester=NEW.sender AND q.recipient=NEW.receiver
   AND q.created_at>=NEW.observed_at-public.ipn_setting('name_confirmation_window_seconds')*interval '1 second'
   AND x.answered_at>=NEW.observed_at-public.ipn_setting('name_confirmation_window_seconds')*interval '1 second'
   AND NEW.payee_token IN (
     sha256(k||sha256(convert_to(coalesce(q.target_institution,q.recipient)||':LOCAL:'||q.account,'UTF8'))),
     sha256(k||sha256(convert_to(coalesce(q.target_institution,q.recipient)||':IBAN:'||upper(q.account),'UTF8'))))
 ORDER BY x.answered_at DESC,x.lookup_id DESC LIMIT 1;
 IF NOT FOUND OR a.outcome<>'FOUND' THEN
   RAISE EXCEPTION 'receiving account name not confirmed' USING ERRCODE='P4001';
 END IF;
 RETURN NEW;
END $$;

-- ============================================================================
-- 3. Fraud intelligence: institution-scoped tokens & verified beneficiary evidence
-- ============================================================================
ALTER TABLE public.fraud_marks
  ADD COLUMN target_institution text;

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
 RETURN NEW;
END $$;

DROP FUNCTION public.gateway_fraud_mark_submit(text,text,text,text,text,uuid);
CREATE FUNCTION public.gateway_fraud_mark_submit(
 actor text,
 p_target text,
 p_account text,
 p_typology text,
 p_evidence_sha256 text,
 p_uetr uuid DEFAULT NULL,
 p_target_institution text DEFAULT NULL
) RETURNS TABLE(mark_id uuid, expires_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
#variable_conflict use_column
DECLARE
 v_now timestamptz := clock_timestamp();
 v_target_inst text := coalesce(p_target_institution, p_target);
 v_token bytea;
 v_local_token bytea;
 v_iban_token bytea;
 v_recent bigint;
 v_id uuid;
 v_exp timestamptz;
 v_route public.transfer_sponsored_routing%ROWTYPE;
 v_tx public.transfers%ROWTYPE;
BEGIN
 PERFORM public.gateway_lock_actor(actor);
 PERFORM public.gov_read_committed();
 IF actor = p_target THEN
   RAISE EXCEPTION 'cannot self-report fraud mark' USING ERRCODE='22023';
 END IF;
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
 IF p_typology NOT IN ('MULE','APP_SCAM','ATO','IDENTITY_THEFT','SYNTHETIC') THEN
   RAISE EXCEPTION 'invalid fraud typology' USING ERRCODE='22023';
 END IF;
 IF p_evidence_sha256 IS NULL OR p_evidence_sha256 !~ '^[0-9a-f]{64}$' THEN
   RAISE EXCEPTION 'invalid evidence digest' USING ERRCODE='22023';
 END IF;
 v_token := public.fraud_account_token(v_target_inst, p_account);
 v_local_token := CASE WHEN length(p_account) <= 58 THEN public.fraud_account_token(v_target_inst, 'LOCAL:' || p_account) ELSE v_token END;
 v_iban_token := CASE WHEN length(p_account) <= 59 THEN public.fraud_account_token(v_target_inst, 'IBAN:' || upper(p_account)) ELSE v_token END;

 IF p_uetr IS NOT NULL THEN
   SELECT * INTO v_tx FROM public.transfers t
   WHERE t.id=p_uetr AND t.sender=actor AND t.receiver=p_target AND t.state='SETTLED_FINAL';
   IF NOT FOUND THEN
     RAISE EXCEPTION 'related transfer must be a settled transfer from reporter to target' USING ERRCODE='42501';
   END IF;
   SELECT * INTO v_route FROM public.transfer_sponsored_routing r WHERE r.transfer=p_uetr;
   IF FOUND THEN
     IF v_target_inst <> v_route.creditor_agent THEN
       RAISE EXCEPTION 'target institution does not match settled transfer creditor agent' USING ERRCODE='42501';
     END IF;
   ELSIF v_target_inst <> p_target THEN
     RAISE EXCEPTION 'target institution does not match direct settled transfer' USING ERRCODE='42501';
   END IF;
   -- Fail-closed: require BOTH customer_payment_observations payee_token AND IndependentAuthority pacs.008 payee match.
   IF NOT EXISTS(
     SELECT 1 FROM public.customer_payment_observations o
     WHERE o.transfer=p_uetr AND o.sender=actor AND o.receiver=p_target
       AND o.payee_token IN (v_token, v_local_token, v_iban_token)
   ) OR NOT EXISTS(
     SELECT 1 FROM public.financial_authorizations f
     WHERE f.participant=v_tx.sender AND f.request_id=v_tx.source_request AND f.kind='DEBIT'
       AND f.terms->>'operation'='pacs.008' AND f.terms->>'receiver'=p_target
       AND f.terms->>'payee' IS NOT NULL
       AND public.fraud_account_token(v_target_inst, f.terms->>'payee') IN (v_token, v_local_token, v_iban_token)
   ) THEN
     RAISE EXCEPTION 'related transfer lacks independently verified beneficiary evidence for this account' USING ERRCODE='42501';
   END IF;
 END IF;

 PERFORM pg_advisory_xact_lock(hashtextextended('fraud-submit:' || actor, 106001));
 SELECT count(*) INTO v_recent
 FROM public.fraud_marks m
 WHERE m.reporting_participant=actor AND m.submitted_at >= v_now - interval '1 hour';
 IF v_recent >= public.ipn_setting('fraud_mark_submit_per_hour_limit') THEN
   RAISE EXCEPTION 'fraud mark submission rate limit exceeded' USING ERRCODE='P0001';
 END IF;

 v_exp := v_now + (public.ipn_setting('fraud_mark_ttl_seconds') * interval '1 second');

 INSERT INTO public.fraud_marks(
   reporting_participant, target_participant, target_institution, account_token, typology,
   evidence_sha256, related_uetr, submitted_at, expires_at
 ) VALUES (actor, p_target, v_target_inst, v_token, p_typology, p_evidence_sha256, p_uetr, v_now, v_exp)
 RETURNING fraud_marks.mark_id, fraud_marks.expires_at INTO v_id, v_exp;

 RETURN QUERY SELECT v_id, v_exp;
END $$;
REVOKE ALL ON FUNCTION public.gateway_fraud_mark_submit(text,text,text,text,text,uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.gateway_fraud_mark_submit(text,text,text,text,text,uuid,text) TO ipn_gateway,ipn_app;

DROP FUNCTION public.gateway_fraud_mark_query(text,text,text);
CREATE FUNCTION public.gateway_fraud_mark_query(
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
   SELECT m.reporting_participant, m.typology, m.related_uetr, m.submitted_at, m.disputed_at
   FROM public.fraud_marks m
   WHERE m.target_participant=p_target
     AND coalesce(m.target_institution,m.target_participant)=v_target_inst
     AND m.account_token=v_token
     AND m.retracted_at IS NULL AND m.expires_at > v_now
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
          (coalesce(h.total_marks,0) >= v_min_sample
           AND (coalesce(h.flagged_marks,0) * 100.0 / h.total_marks) > v_guard) AS downgraded
   FROM active_raw ar
   LEFT JOIN reporter_health h ON h.reporting_participant=ar.reporting_participant
 )
 SELECT count(DISTINCT a.reporting_participant)::integer,
        count(DISTINCT a.reporting_participant) FILTER (WHERE NOT a.downgraded AND a.disputed_at IS NULL)::integer,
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
          WHERE NOT a2.downgraded AND a2.disputed_at IS NULL AND a2.related_uetr IS NOT NULL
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
REVOKE ALL ON FUNCTION public.gateway_fraud_mark_query(text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.gateway_fraud_mark_query(text,text,text,text) TO ipn_gateway,ipn_app;

-- ============================================================================
-- 4. Independent witness verification of sponsorship history, eligibility & routing
-- ============================================================================
ALTER TABLE public.indirect_sponsorship_history
  ADD COLUMN status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','SUSPENDED','ENDED')),
  ADD COLUMN since date,
  ADD COLUMN until date;

-- Backfill version=1 (REGISTERED) for existing indirect_participants missing an initial history row.
INSERT INTO public.indirect_sponsorship_history(
  indirect_id, sponsor, version, action, status, per_transfer_limit, daily_limit, since, until, recorded_by
)
SELECT ip.indirect_id, ip.sponsor, 1, 'REGISTERED', ip.status, ip.per_transfer_limit, ip.daily_limit,
       ip.since, ip.until, 'migration'
FROM public.indirect_participants ip
WHERE NOT EXISTS (
  SELECT 1 FROM public.indirect_sponsorship_history h
  WHERE h.indirect_id=ip.indirect_id AND h.version=1
);

ALTER TABLE public.indirect_sponsorship_history
  ADD CONSTRAINT indirect_sponsorship_history_version_unique UNIQUE (indirect_id, version);

CREATE FUNCTION public.record_initial_indirect_sponsorship() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 INSERT INTO public.indirect_sponsorship_history(
   indirect_id, sponsor, version, action, status, per_transfer_limit, daily_limit, since, until, recorded_by
 ) VALUES (
   NEW.indirect_id, NEW.sponsor, NEW.version, 'REGISTERED', NEW.status,
   NEW.per_transfer_limit, NEW.daily_limit, NEW.since, NEW.until, current_user
 );
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION public.record_initial_indirect_sponsorship() FROM PUBLIC;
CREATE TRIGGER indirect_participants_record_initial
 AFTER INSERT ON public.indirect_participants
 FOR EACH ROW EXECUTE FUNCTION public.record_initial_indirect_sponsorship();

CREATE OR REPLACE FUNCTION public.gateway_sponsor_set_indirect_status(actor text, p_indirect text, p_status text) RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
 row_rec public.indirect_participants%ROWTYPE;
 v_day date := (clock_timestamp() AT TIME ZONE public.ipn_text_setting('settlement_timezone'))::date;
 v_ver bigint;
BEGIN
 PERFORM public.gateway_lock_actor(actor);
 PERFORM public.gov_read_committed();
 IF p_status NOT IN ('ACTIVE','SUSPENDED') THEN RAISE EXCEPTION 'invalid status' USING ERRCODE='22023'; END IF;
 SELECT * INTO row_rec FROM public.indirect_participants WHERE indirect_id=p_indirect AND sponsor=actor FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'indirect institution not found' USING ERRCODE='P0002'; END IF;
 IF row_rec.status='ENDED' OR (row_rec.until IS NOT NULL AND row_rec.until < v_day) THEN
   RAISE EXCEPTION 'sponsorship ended' USING ERRCODE='23514';
 END IF;
 v_ver := row_rec.version + 1;
 UPDATE public.indirect_participants SET status=p_status, version=v_ver WHERE indirect_id=p_indirect;
 INSERT INTO public.indirect_sponsorship_history(
   indirect_id, sponsor, version, action, status, per_transfer_limit, daily_limit, since, until, recorded_by
 ) VALUES (
   p_indirect, actor, v_ver, CASE WHEN p_status='SUSPENDED' THEN 'SUSPENDED' ELSE 'RESUMED' END,
   p_status, row_rec.per_transfer_limit, row_rec.daily_limit, row_rec.since, row_rec.until, actor
 );
 RETURN v_ver;
END $$;

CREATE OR REPLACE FUNCTION public.gateway_sponsor_set_indirect_limits(
 actor text, p_indirect text, p_per_transfer numeric, p_daily numeric
) RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
 row_rec public.indirect_participants%ROWTYPE;
 v_day date := (clock_timestamp() AT TIME ZONE public.ipn_text_setting('settlement_timezone'))::date;
 v_sponsor_per_tx numeric(20,4);
 v_sponsor_daily numeric(20,4);
 v_sponsor_cap numeric(20,4);
 v_ver bigint;
BEGIN
 PERFORM public.gateway_lock_actor(actor);
 PERFORM public.gov_read_committed();
 IF p_per_transfer IS NULL OR p_per_transfer <= 0 OR p_daily IS NULL OR p_daily <= 0 OR p_per_transfer > p_daily THEN
   RAISE EXCEPTION 'invalid indirect limits' USING ERRCODE='22023';
 END IF;
 SELECT * INTO row_rec FROM public.indirect_participants WHERE indirect_id=p_indirect AND sponsor=actor FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'indirect institution not found' USING ERRCODE='P0002'; END IF;
 IF row_rec.status='ENDED' OR (row_rec.until IS NOT NULL AND row_rec.until < v_day) THEN
   RAISE EXCEPTION 'sponsorship ended' USING ERRCODE='23514';
 END IF;
 SELECT p.per_transfer, p.daily_limit INTO STRICT v_sponsor_per_tx, v_sponsor_daily
   FROM public.participants p WHERE p.id=actor;
 SELECT coalesce(e.max_aggregate_daily_exposure, public.ipn_setting('sponsor_default_aggregate_exposure_ghs'))
   INTO v_sponsor_cap
   FROM (SELECT 1) x LEFT JOIN public.sponsor_exposure_policies e ON e.sponsor=actor;
 IF p_per_transfer > row_rec.max_per_transfer_limit OR p_per_transfer > v_sponsor_per_tx
    OR p_daily > row_rec.max_daily_limit OR p_daily > v_sponsor_daily OR p_daily > v_sponsor_cap THEN
   RAISE EXCEPTION 'indirect limit exceeds governed exposure ceiling' USING ERRCODE='23514';
 END IF;
 v_ver := row_rec.version + 1;
 UPDATE public.indirect_participants SET per_transfer_limit=p_per_transfer, daily_limit=p_daily, version=v_ver
   WHERE indirect_id=p_indirect;
 INSERT INTO public.indirect_sponsorship_history(
   indirect_id, sponsor, version, action, status, per_transfer_limit, daily_limit, since, until, recorded_by
 ) VALUES (
   p_indirect, actor, v_ver, 'LIMITS_UPDATED', row_rec.status, p_per_transfer, p_daily, row_rec.since, row_rec.until, actor
 );
 RETURN v_ver;
END $$;

ALTER TABLE public.transfer_sponsored_routing
  ADD CONSTRAINT transfer_sponsored_routing_debtor_ver_check
    CHECK ((debtor_agent = sending_sponsor) = (debtor_sponsorship_version IS NULL)),
  ADD CONSTRAINT transfer_sponsored_routing_creditor_ver_check
    CHECK ((creditor_agent = receiving_sponsor) = (creditor_sponsorship_version IS NULL));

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
   debtor_sponsorship_version, creditor_sponsorship_version)
 VALUES(p_transfer, p_sending_sponsor, p_receiving_sponsor, p_debtor_agent, p_creditor_agent,
   v_debtor_ver, v_creditor_ver);
END $$;
REVOKE ALL ON FUNCTION public.sponsored_validate_and_record(uuid,text,text,text,text,numeric) FROM PUBLIC,ipn_app,ipn_gateway;

-- Update ipn_reserve to call the 13-arg customer_observe with debtor_agent / creditor_agent.
CREATE OR REPLACE FUNCTION public.ipn_reserve(p_sender text,p_receiver text,p_id uuid,p_amount numeric,p_payload_hash text,p_source uuid)
RETURNS TABLE(id uuid,sender text,receiver text,amount numeric,state text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
#variable_conflict use_column
DECLARE active int; cap numeric; v jsonb; original public.transfers%ROWTYPE; used numeric; taken smallint;
 v_debtor_agent text; v_creditor_agent text;
BEGIN
 PERFORM public.gov_read_committed();
 IF p_id IS NULL OR p_sender IS NULL OR p_receiver IS NULL
    OR p_amount IS NULL OR p_amount<=0 OR p_amount<>trunc(p_amount,4)
    OR p_payload_hash IS NULL OR p_payload_hash !~ '^[0-9a-f]{64}$'
 THEN RAISE EXCEPTION 'invalid reservation arguments' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('uetr:'||p_id::text,0));
 PERFORM public.gov_assert_open(p_sender,p_receiver);
 SELECT terms INTO v FROM public.financial_authorizations WHERE participant=p_sender AND request_id=p_source AND kind='DEBIT';
 IF v IS NULL THEN RAISE EXCEPTION 'independent debit authorization required' USING ERRCODE='P3501'; END IF;
 IF v->>'receiver' IS DISTINCT FROM p_receiver OR (v->>'amount')::numeric IS DISTINCT FROM p_amount
 OR (v->>'transfer' IS NOT NULL AND (v->>'transfer')::uuid IS DISTINCT FROM p_id)
 OR (v->>'digest' IS NOT NULL AND v->>'digest' IS DISTINCT FROM p_payload_hash)
 THEN RAISE EXCEPTION 'authorization terms mismatch' USING ERRCODE='P3402'; END IF;
 PERFORM public.financial_assert_credential(p_sender,p_source);
 IF EXISTS(SELECT 1 FROM public.transfers WHERE id=p_id) THEN
   IF NOT EXISTS(SELECT 1 FROM public.transfers WHERE id=p_id AND sender=p_sender AND receiver=p_receiver AND amount=p_amount AND payload_hash=p_payload_hash AND source_request=p_source)
   THEN RAISE EXCEPTION 'transfer identity conflict' USING ERRCODE='P3402'; END IF;
   RETURN;
 END IF;
 v_debtor_agent := coalesce(v->>'debtorAgent', p_sender);
 v_creditor_agent := coalesce(v->>'creditorAgent', p_receiver);
 IF v->>'operation'='pacs.008' THEN
   PERFORM pg_advisory_xact_lock(hashtextextended('authority-message:'||p_sender||':'||(v->>'message'),350035));
   PERFORM pg_advisory_xact_lock(hashtextextended('authority-transaction:'||p_sender||':'||(v->>'transaction'),350035));
   IF EXISTS(SELECT 1 FROM public.financial_authorizations f JOIN public.transfers t ON t.sender=f.participant AND t.source_request=f.request_id
     WHERE f.participant=p_sender AND f.kind='DEBIT' AND f.terms->>'operation'='pacs.008' AND f.terms->>'message'=v->>'message')
   OR EXISTS(SELECT 1 FROM public.financial_authorizations f JOIN public.transfers t ON t.sender=f.participant AND t.source_request=f.request_id
     WHERE f.participant=p_sender AND f.kind='DEBIT' AND f.terms->>'operation'='pacs.008' AND f.terms->>'transaction'=v->>'transaction')
   THEN RAISE EXCEPTION 'duplicate signed payment identity' USING ERRCODE='P3402'; END IF;
   PERFORM public.customer_observe(p_sender,p_receiver,p_id,p_amount,v->>'payer',v->>'payee',v->>'channel',
      (v->>'added')::timestamptz,(v->>'verification')::uuid,(v->>'verified')::timestamptz,p_source,
      v_debtor_agent,v_creditor_agent);
 ELSIF v->>'operation'='pacs.004' THEN
   PERFORM pg_advisory_xact_lock(hashtextextended('authority-return:'||p_sender||':'||(v->>'returnId'),350035));
   PERFORM pg_advisory_xact_lock(hashtextextended('authority-return-global:'||(v->>'message')||':'||(v->>'returnId'),350035));
   IF EXISTS(SELECT 1 FROM public.financial_authorizations f JOIN public.transfers t ON t.sender=f.participant AND t.source_request=f.request_id
     WHERE f.participant=p_sender AND f.kind='DEBIT' AND f.terms->>'operation'='pacs.004' AND f.terms->>'returnId'=v->>'returnId')
   OR EXISTS(SELECT 1 FROM public.financial_authorizations f JOIN public.transfers t ON t.sender=f.participant AND t.source_request=f.request_id
     WHERE f.kind='DEBIT' AND f.terms->>'operation'='pacs.004' AND f.terms->>'message'=v->>'message' AND f.terms->>'returnId'=v->>'returnId')
   THEN RAISE EXCEPTION 'duplicate return identifier' USING ERRCODE='P3402'; END IF;
   SELECT * INTO original FROM public.transfers WHERE id=(v->>'original')::uuid FOR UPDATE;
   IF NOT FOUND OR original.state<>'SETTLED_FINAL' OR original.sender<>p_receiver OR original.receiver<>p_sender
   OR original.amount IS DISTINCT FROM (v->>'originalAmount')::numeric
   OR NOT EXISTS(SELECT 1 FROM public.financial_authorizations f WHERE f.participant=original.sender AND f.request_id=original.source_request
      AND f.terms->>'message'=v->>'originalMessage' AND f.terms->>'end'=v->>'originalEnd' AND f.terms->>'transaction'=v->>'originalTransaction')
   THEN RAISE EXCEPTION 'return authorization reference mismatch' USING ERRCODE='P3402'; END IF;
   SELECT coalesce(sum(t.amount),0) INTO used FROM public.financial_authorizations f JOIN public.transfers t
     ON t.sender=f.participant AND t.source_request=f.request_id
     WHERE f.kind='DEBIT' AND f.terms->>'operation'='pacs.004' AND f.terms->>'original' IS NOT NULL
       AND (f.terms->>'original')::uuid=original.id AND t.state<>'REJECTED';
   IF used+p_amount>original.amount THEN RAISE EXCEPTION 'return cap exceeded' USING ERRCODE='P3402'; END IF;
 END IF;
 IF p_source IS NULL THEN RAISE EXCEPTION 'debit is not authorized by the sending participant' USING ERRCODE='P3402'; END IF;
 SELECT count(*) FILTER (WHERE l.status='ACTIVE'),max(l.per_transfer) FILTER (WHERE l.id=p_sender)
   INTO active,cap FROM public.lock_ipn_participants(p_sender,p_receiver) l;
 IF active<>2 OR p_sender=p_receiver THEN RAISE EXCEPTION 'participant unavailable' USING ERRCODE='P3404'; END IF;
 IF p_amount>cap THEN RAISE EXCEPTION 'per-transfer limit exceeded' USING ERRCODE='P3405'; END IF;
 taken:=public.claim_conversion_slot(p_id,p_sender,p_receiver,p_amount,p_source,v->>'operation',v->>'payee');
 IF taken IS NULL THEN taken:=public.position_take(p_sender,p_id,p_amount); END IF;
 INSERT INTO public.transfers(id,sender,receiver,amount,payload_hash,source_request,stripe)
 VALUES (p_id,p_sender,p_receiver,p_amount,p_payload_hash,p_source,taken) ON CONFLICT (id) DO NOTHING;
 IF NOT FOUND THEN
   IF EXISTS(SELECT 1 FROM public.id_claim_conversions WHERE attempt_id=p_id) THEN
     RAISE EXCEPTION 'claim transfer identity conflict' USING ERRCODE='P3402'; END IF;
   UPDATE public.position_stripes SET available=available+p_amount,reserved=reserved-p_amount WHERE participant=p_sender AND stripe=taken;
   IF NOT EXISTS(SELECT 1 FROM public.transfers t WHERE t.id=p_id AND t.sender=p_sender
      AND t.receiver=p_receiver AND t.amount=p_amount AND t.payload_hash=p_payload_hash AND t.source_request=p_source)
   THEN RAISE EXCEPTION 'transfer identity conflict' USING ERRCODE='P3402'; END IF;
   RETURN;
 END IF;
 IF v->>'operation'='pacs.008' AND (v_debtor_agent <> p_sender OR v_creditor_agent <> p_receiver) THEN
   PERFORM public.sponsored_validate_and_record(p_id, p_sender, p_receiver, v_debtor_agent, v_creditor_agent, p_amount);
 END IF;
 RETURN QUERY SELECT t.id,t.sender,t.receiver,t.amount,t.state FROM public.transfers t WHERE t.id=p_id;
END;
$f$;

-- Hardened witness functions (strictly ipn_witness + witness_authorized() guard).
DROP FUNCTION public.witness_sponsored_routing(uuid);
CREATE FUNCTION public.witness_sponsored_routing(p_transfer uuid)
RETURNS TABLE(
 sending_sponsor text, receiving_sponsor text, debtor_agent text, creditor_agent text,
 debtor_sponsorship_version bigint, creditor_sponsorship_version bigint, recorded_at timestamptz
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
 IF NOT public.witness_authorized() THEN
   RAISE EXCEPTION 'witness login required' USING ERRCODE='42501';
 END IF;
 RETURN QUERY
   SELECT r.sending_sponsor, r.receiving_sponsor, r.debtor_agent, r.creditor_agent,
          r.debtor_sponsorship_version, r.creditor_sponsorship_version, r.recorded_at
   FROM public.transfer_sponsored_routing r
   WHERE r.transfer = p_transfer;
END $$;
REVOKE ALL ON FUNCTION public.witness_sponsored_routing(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.witness_sponsored_routing(uuid) TO ipn_witness;

CREATE FUNCTION public.witness_sponsorship_history()
RETURNS TABLE(
 id bigint, indirect_id text, sponsor text, version bigint, action text, status text,
 per_transfer_limit numeric, daily_limit numeric, since date, until date, recorded_at timestamptz
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
 IF NOT public.witness_authorized() THEN
   RAISE EXCEPTION 'witness login required' USING ERRCODE='42501';
 END IF;
 RETURN QUERY
   SELECT h.id, h.indirect_id, h.sponsor, h.version, h.action, h.status,
          h.per_transfer_limit, h.daily_limit, h.since, h.until, h.recorded_at
   FROM public.indirect_sponsorship_history h
   ORDER BY h.id;
END $$;
REVOKE ALL ON FUNCTION public.witness_sponsorship_history() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.witness_sponsorship_history() TO ipn_witness;

CREATE FUNCTION public.witness_sponsored_routing_all()
RETURNS TABLE(
 transfer uuid, sending_sponsor text, receiving_sponsor text, debtor_agent text, creditor_agent text,
 debtor_sponsorship_version bigint, creditor_sponsorship_version bigint, recorded_at timestamptz
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
 IF NOT public.witness_authorized() THEN
   RAISE EXCEPTION 'witness login required' USING ERRCODE='42501';
 END IF;
 RETURN QUERY
   SELECT r.transfer, r.sending_sponsor, r.receiving_sponsor, r.debtor_agent, r.creditor_agent,
          r.debtor_sponsorship_version, r.creditor_sponsorship_version, r.recorded_at
   FROM public.transfer_sponsored_routing r
   ORDER BY r.transfer;
END $$;
REVOKE ALL ON FUNCTION public.witness_sponsored_routing_all() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.witness_sponsored_routing_all() TO ipn_witness;

-- ============================================================================
-- 5 & 6. Monotonic emitted_at on event projection, lossless risk_evaluate, and
--        removal of multi-recipient single-transaction project_all_participant_events
-- ============================================================================
CREATE OR REPLACE FUNCTION public.project_participant_events(actor text, max_batch integer) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  v_min integer;
  v_max integer;
  v_lim integer;
  v_seq bigint;
  v_prev_emitted timestamptz;
  v_count integer;
  v_new_seq bigint;
BEGIN
  PERFORM public.gov_read_committed();
  IF actor IS NULL OR NOT EXISTS(SELECT 1 FROM public.participants WHERE id=actor) THEN
    RAISE EXCEPTION 'unknown participant' USING ERRCODE='22023';
  END IF;
  SELECT min_value::integer, max_value::integer INTO STRICT v_min, v_max
    FROM public.ipn_settings WHERE key='event_projection_batch_size';
  v_lim := least(greatest(coalesce(max_batch, public.ipn_setting('event_projection_batch_size')::integer), v_min), v_max);

  IF NOT EXISTS(SELECT 1 FROM public.participant_event_outbox o WHERE o.recipient=actor) THEN
    RETURN 0;
  END IF;

  INSERT INTO public.participant_event_cursor(recipient, last_sequence)
  VALUES (actor, coalesce((SELECT max(sequence) FROM public.participant_event WHERE recipient=actor), 0))
  ON CONFLICT (recipient) DO NOTHING;

  SELECT last_sequence INTO STRICT v_seq
    FROM public.participant_event_cursor WHERE recipient=actor FOR UPDATE;

  -- Preserve monotonic emitted_at per recipient across out-of-order commits (prevents risk_evaluate undercounting and camt clock inversion).
  v_prev_emitted := coalesce(
    (SELECT e.emitted_at FROM public.participant_event e WHERE e.recipient=actor AND e.sequence=v_seq),
    '-infinity'::timestamptz
  );

  WITH batch AS (
    SELECT o.id
    FROM public.participant_event_outbox o
    WHERE o.recipient=actor
    ORDER BY o.id
    LIMIT v_lim
    FOR UPDATE SKIP LOCKED
  ),
  claimed AS (
    DELETE FROM public.participant_event_outbox o
    USING batch b
    WHERE o.id=b.id
    RETURNING o.id, o.recipient, o.transfer, o.kind, o.sender, o.receiver, o.amount, o.emitted_at
  ),
  numbered AS (
    SELECT c.recipient, v_seq + row_number() OVER (ORDER BY c.id) AS seq,
           c.transfer, c.kind, c.sender, c.receiver, c.amount,
           GREATEST(v_prev_emitted, max(c.emitted_at) OVER (ORDER BY c.id ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW)) AS emitted_at
    FROM claimed c
  ),
  ins AS (
    INSERT INTO public.participant_event(recipient,sequence,transfer,kind,sender,receiver,amount,emitted_at)
    SELECT recipient,seq,transfer,kind,sender,receiver,amount,emitted_at
    FROM numbered
    RETURNING sequence
  )
  SELECT count(*)::integer, coalesce(max(sequence), v_seq) INTO v_count, v_new_seq FROM ins;

  IF v_count > 0 THEN
    UPDATE public.participant_event_cursor SET last_sequence=v_new_seq WHERE recipient=actor;
  END IF;
  RETURN v_count;
END $$;

CREATE OR REPLACE FUNCTION public.risk_evaluate(actor text) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE p public.risk_policy_v1%ROWTYPE; ev public.participant_event%ROWTYPE;
 cursor_seq bigint; recent_n integer; prior_n integer; repeat_n integer; fanout_n integer; sample_n integer;
 graph_n integer; reciprocal boolean; triangle boolean; avail numeric; held numeric; observed timestamptz;
 points integer:=0; why text[]:=ARRAY[]::text[]; cfg jsonb; feat jsonb;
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
 p.participant:=actor;p.large_amount:=5000;p.burst_count:=50;p.repeat_count:=20;p.fanout_count:=10;
 p.minimum_available:=0;p.reserved_percent:=80;
 END IF;
 cfg:=to_jsonb(p);
 -- Sequence prefix (e.sequence<=ev.sequence) already bounds the causal prefix; omit upper emitted_at bound
 -- as defense-in-depth against any pre-V111 out-of-order timestamps.
 WITH sample AS MATERIALIZED (
 SELECT e.receiver,e.emitted_at FROM public.participant_event e
 WHERE e.recipient=actor AND e.sender=actor AND e.kind='TRANSFER_RESERVED'
 AND e.sequence<=ev.sequence AND e.emitted_at >= ev.emitted_at-interval '11 minutes'
 ORDER BY e.emitted_at DESC,e.sequence DESC LIMIT 1001
 )
 SELECT count(*)::integer,count(*) FILTER(WHERE emitted_at>ev.emitted_at-interval '1 minute')::integer,
 count(*) FILTER(WHERE emitted_at<=ev.emitted_at-interval '1 minute')::integer,
 count(*) FILTER(WHERE receiver=ev.receiver AND emitted_at>ev.emitted_at-interval '1 minute')::integer,
 count(DISTINCT receiver) FILTER(WHERE emitted_at>ev.emitted_at-interval '1 minute')::integer
 INTO sample_n,recent_n,prior_n,repeat_n,fanout_n FROM sample;
 WITH recent_journal AS MATERIALIZED (
 SELECT j.debit,j.credit,j.transfer FROM public.journal j ORDER BY j.seq DESC LIMIT 2001
 ), edges AS MATERIALIZED (
 SELECT DISTINCT j.debit,j.credit FROM recent_journal j JOIN public.transfers t ON t.id=j.transfer
 WHERE t.state='SETTLED_FINAL' AND t.decided_at >= ev.emitted_at-interval '15 minutes'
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
 IF sample_n<1001 AND prior_n>=10 AND recent_n>=5 AND recent_n*10>=3*prior_n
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
 'historyCapped',sample_n>=1001,'graphCapped',graph_n>=2001,'reciprocal',reciprocal,'cycle',triangle,
 'liquidityObservedAt',observed,'available',avail,'reserved',held);
 INSERT INTO public.risk_assessments_v1(participant,sequence,transfer,score,reasons,features,policy)
 VALUES(actor,ev.sequence,ev.transfer,least(points,100),why,feat,cfg);
 UPDATE public.risk_cursor_v1 SET last_sequence=ev.sequence WHERE participant=actor;
 RETURN least(points,100);
END $$;
REVOKE ALL ON FUNCTION public.risk_evaluate(text) FROM PUBLIC, ipn_app;
GRANT EXECUTE ON FUNCTION public.risk_evaluate(text) TO ipn_risk_worker;

-- Eliminate single-transaction cross-participant lock accumulation; callers must project each recipient in its own tx.
DROP FUNCTION public.project_all_participant_events(integer);
