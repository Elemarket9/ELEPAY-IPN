-- Ghana Card branch payments: provider-signed identity verification and account holder protection.
--
-- Before: a BRANCH payment carried the sending bank's own claim that it verified the customer's Ghana Card with
-- NIA. A dishonest bank, or anyone holding the bank's signing key, could make that claim for any payment.
-- Now:
--   * the supplement carries the identity provider's signed result (IdentityAttestation): signed by an
--     NIA-licensed provider (IVSP) under keys the scheme authority attested to that provider, issued to this
--     sending bank, and bound to exactly this payment (sender, UETR, amount, receiver, both accounts);
--   * the independent authority verifies it and records VERIFIED / INVALID / ABSENT / UNCHECKED in the
--     authorization terms; this migration refuses any branch payment that is not VERIFIED
--     (branch_identity_attestation_required);
--   * the card holder appears only as the provider's per-bank pseudonym. Once an account has a verified holder
--     (a settled branch payment), a branch payment from it by a different card holder raises
--     BRANCH_IDENTITY_HOLDER_CHANGE, which holds the payment for the sending bank's mandatory review (V033);
--   * the branch freshness window, clock allowance and the customer risk defaults move to ipn_settings;
--   * pseudonyms are erased after branch_identity_retention_seconds by the erase job (V043).

ALTER TABLE ipn_settings DROP CONSTRAINT ipn_settings_unit_check;
ALTER TABLE ipn_settings ADD CONSTRAINT ipn_settings_unit_check CHECK (unit IN ('seconds','count','GHS'));

INSERT INTO ipn_settings(key,value,unit,min_value,max_value,description) VALUES
 ('branch_identity_attestation_required',1,'count',0,1,'1: a BRANCH payment is refused unless an attested identity provider''s signed Ghana Card match for that exact payment verified. 0: off; never in production.'),
 ('branch_verification_max_age_seconds',300,'seconds',60,1800,'Oldest a branch identity verification may be when the payment is processed.'),
 ('branch_verification_clock_skew_seconds',30,'seconds',0,300,'How far in the future a branch verification time may be, to allow for clock differences.'),
 ('branch_identity_retention_seconds',157680000,'seconds',2592000,315360000,'How long the card holder pseudonym on a branch payment is kept for holder checks (5 years by default; set with compliance). The erase job then removes it.'),
 ('customer_large_amount_default',5000,'GHS',1,100000000,'Payment amount that raises a large-payment alert for the sending bank, unless it has its own customer_risk_policy row.'),
 ('customer_new_payee_amount_default',1000,'GHS',1,100000000,'Amount at which a payment to a new payee raises an alert, unless the sending bank has its own policy.'),
 ('customer_new_payee_hours_default',24,'count',1,720,'Hours a payee counts as new, unless the sending bank has its own policy.'),
 ('customer_flood_count_default',5,'count',2,1000,'Incoming payments to one account within the flood window that raise a flood alert, unless the receiving bank has its own policy.'),
 ('customer_flood_window_seconds_default',60,'seconds',10,600,'Window for incoming flood detection, unless the receiving bank has its own policy.'),
 ('customer_flood_amount_default',10000,'GHS',1,100000000,'Incoming total to one account within the flood window that raises a flood alert, unless the receiving bank has its own policy.');

ALTER TABLE customer_payment_observations ADD COLUMN identity_provider text CHECK(identity_provider IS NULL OR identity_provider ~ '^IVSP-[A-Z0-9-]{1,27}$');
ALTER TABLE customer_payment_observations ADD COLUMN identity_subject text CHECK(identity_subject IS NULL OR identity_subject ~ '^[0-9a-f]{64}$');
ALTER TABLE customer_payment_observations ADD CONSTRAINT customer_identity_pair CHECK((identity_provider IS NULL)=(identity_subject IS NULL));
CREATE INDEX customer_branch_holders ON customer_payment_observations(sender,payer_token) WHERE identity_subject IS NOT NULL;
ALTER TABLE customer_review_alerts DROP CONSTRAINT customer_review_alerts_reason_check;
ALTER TABLE customer_review_alerts ADD CONSTRAINT customer_review_alerts_reason_check CHECK(reason IN
 ('LARGE_PAYMENT','NEW_PAYEE_LARGE_PAYMENT','PAYEE_FLOOD_COUNT','PAYEE_FLOOD_AMOUNT','BRANCH_IDENTITY_HOLDER_CHANGE'));

-- Fills the provider and pseudonym from the independent authority's verdict, and refuses unverified branch payments.
CREATE FUNCTION branch_identity_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE t jsonb;
BEGIN
 IF NEW.channel<>'BRANCH' THEN
   IF NEW.identity_subject IS NOT NULL THEN RAISE EXCEPTION 'identity on a digital payment' USING ERRCODE='P3101'; END IF;
   RETURN NEW;
 END IF;
 SELECT f.terms INTO t FROM public.financial_authorizations f
 WHERE f.participant=NEW.sender AND f.kind='DEBIT' AND f.terms->>'transfer'=NEW.transfer::text
 ORDER BY f.created_at DESC LIMIT 1;
 IF t IS NOT NULL AND t->>'identity'='VERIFIED' THEN
   IF (t->>'verification')::uuid IS DISTINCT FROM NEW.verification_ref THEN
     RAISE EXCEPTION 'branch identity verification does not match this payment' USING ERRCODE='P3101'; END IF;
   NEW.identity_provider:=t->>'identityProvider';NEW.identity_subject:=t->>'identitySubject';
 ELSIF public.ipn_setting('branch_identity_attestation_required')=1 THEN
   RAISE EXCEPTION 'branch identity not verified by an attested identity provider (%)',
     coalesce(t->>'identityError',t->>'identity','no authorization') USING ERRCODE='P3101';
 ELSE NEW.identity_provider:=NULL;NEW.identity_subject:=NULL;
 END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION branch_identity_guard() FROM PUBLIC;
CREATE TRIGGER branch_identity BEFORE INSERT ON customer_payment_observations FOR EACH ROW EXECUTE FUNCTION branch_identity_guard();

CREATE OR REPLACE FUNCTION customer_observe(actor text,target text,tid uuid,value numeric,payer text,payee text,origin text,
 added timestamptz,verification uuid,verified timestamptz) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE secret_key bytea; source_token bytea; destination_token bytea; stamp timestamptz;
 p public.customer_risk_policy%ROWTYPE; n bigint; total numeric; new_payee boolean; first_seen timestamptz;
 party text; who text; seen_by text;
BEGIN
 IF session_user<>'ipn_app' THEN RAISE EXCEPTION 'trusted core required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 IF actor IS NULL OR target IS NULL OR actor=target OR tid IS NULL OR value IS NULL OR value<=0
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
 -- One destination account lock across sending institutions. This serializes concurrent flood checks.
 PERFORM pg_advisory_xact_lock(hashtextextended(encode(destination_token,'hex'),310031));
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
 -- Account holder protection: a branch payment from an account whose verified holder is already known (by a
 -- settled branch payment) but made by a different card holder needs the sending bank's mandatory review.
 SELECT o.identity_provider,o.identity_subject INTO who,seen_by FROM public.customer_payment_observations o WHERE o.transfer=tid;
 IF seen_by IS NOT NULL
    AND EXISTS(SELECT 1 FROM public.customer_payment_observations o JOIN public.journal j ON j.transfer=o.transfer
               WHERE o.sender=actor AND o.payer_token=source_token AND o.identity_subject IS NOT NULL AND o.transfer<>tid)
    AND NOT EXISTS(SELECT 1 FROM public.customer_payment_observations o JOIN public.journal j ON j.transfer=o.transfer
               WHERE o.sender=actor AND o.payer_token=source_token AND o.identity_provider=who AND o.identity_subject=seen_by AND o.transfer<>tid)
 THEN PERFORM public.customer_alert(actor,tid,'BRANCH_IDENTITY_HOLDER_CHANGE',value); END IF;
END $$;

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
      OR (NEW.transfer,NEW.sender,NEW.receiver,NEW.payer_token,NEW.payee_token,NEW.amount,NEW.observed_at,NEW.channel,NEW.payee_added_at,NEW.verification_ref,NEW.verified_at)
         IS DISTINCT FROM (OLD.transfer,OLD.sender,OLD.receiver,OLD.payer_token,OLD.payee_token,OLD.amount,OLD.observed_at,OLD.channel,OLD.payee_added_at,OLD.verification_ref,OLD.verified_at)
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
DROP TRIGGER customer_observation_immutable ON customer_payment_observations;
CREATE TRIGGER customer_observation_immutable BEFORE DELETE OR TRUNCATE ON customer_payment_observations FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE TRIGGER customer_observation_erase_only BEFORE UPDATE ON customer_payment_observations FOR EACH ROW EXECUTE FUNCTION personal_data_erase_guard();

CREATE OR REPLACE FUNCTION ipn_erase_expired_personal_data() RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE cutoff timestamptz:=clock_timestamp()-public.ipn_setting('name_enquiry_retention_seconds')*interval '1 second';
 ids uuid[]; n integer; orphans integer;
BEGIN
 PERFORM set_config('ipn.personal_data_erase','on',true);
 SELECT array_agg(lookup_id) INTO ids FROM (
   SELECT q.lookup_id FROM public.native_cop_queries q
   WHERE q.erased_at IS NULL AND q.created_at<cutoff
   ORDER BY q.created_at LIMIT public.ipn_setting('personal_data_erase_batch')::integer FOR UPDATE SKIP LOCKED) d;
 n:=coalesce(cardinality(ids),0);
 IF n>0 THEN
   UPDATE public.ingress_inbox i SET body=convert_to('ERASED','UTF8')
    FROM public.native_cop_queries q WHERE q.lookup_id=ANY(ids) AND i.participant=q.requester AND i.request_id=q.request_id;
   UPDATE public.ingress_inbox i SET body=convert_to('ERASED','UTF8')
    FROM public.native_cop_answers a WHERE a.lookup_id=ANY(ids) AND i.participant=a.responder AND i.request_id=a.request_id
    AND i.body IS DISTINCT FROM convert_to('ERASED','UTF8');
   UPDATE public.native_cop_answers SET name=NULL,erased_at=clock_timestamp() WHERE lookup_id=ANY(ids);
   UPDATE public.native_cop_queries SET account=NULL,erased_at=clock_timestamp() WHERE lookup_id=ANY(ids);
   INSERT INTO public.personal_data_erasures(cutoff,lookups) VALUES(cutoff,n);
 END IF;
 -- Name enquiry bodies with no lookup behind them (denied requests, refused or conflicting answers) go too.
 WITH due AS (
   SELECT i.participant,i.request_id FROM public.authenticated_requests a JOIN public.ingress_inbox i USING(participant,request_id)
   WHERE a.operation IN ('ipn.cop.request','ipn.cop.answer') AND a.accepted_at<cutoff
     AND i.body IS DISTINCT FROM convert_to('ERASED','UTF8')
   LIMIT public.ipn_setting('personal_data_erase_batch')::integer)
 UPDATE public.ingress_inbox i SET body=convert_to('ERASED','UTF8') FROM due
  WHERE i.participant=due.participant AND i.request_id=due.request_id;
 GET DIAGNOSTICS orphans=ROW_COUNT;
 IF orphans>0 THEN INSERT INTO public.personal_data_erasures(cutoff,lookups) VALUES(cutoff,0); END IF;
 n:=n+orphans;
 -- Branch identity pseudonyms on payment observations go after branch_identity_retention_seconds.
 WITH due AS (
   SELECT o.transfer FROM public.customer_payment_observations o
   WHERE o.identity_subject IS NOT NULL
     AND o.observed_at<clock_timestamp()-public.ipn_setting('branch_identity_retention_seconds')*interval '1 second'
   ORDER BY o.observed_at LIMIT public.ipn_setting('personal_data_erase_batch')::integer FOR UPDATE SKIP LOCKED)
 UPDATE public.customer_payment_observations o SET identity_subject=NULL,identity_provider=NULL FROM due WHERE o.transfer=due.transfer;
 GET DIAGNOSTICS orphans=ROW_COUNT;
 n:=n+orphans;
 PERFORM set_config('ipn.personal_data_erase','off',true);
 RETURN n;
END $$;
