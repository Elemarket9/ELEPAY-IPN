-- Parameterize hardcoded operational windows, page limits, domestic settlement currency,
-- and customer review verification methods via ipn_settings and ipn_text_settings.

INSERT INTO ipn_settings(key,value,unit,min_value,max_value,description) VALUES
 ('claim_signature_freshness_seconds',30,'seconds',5,300,'Maximum freshness window in seconds for signed claim attestations, funding authorizations, and receipts.'),
 ('event_page_limit',100,'count',1,1000,'Maximum rows returned per gateway or financial risk event feed page.'),
 ('audit_page_limit',100,'count',1,1000,'Maximum rows returned per security audit or incident feed page.'),
 ('witness_settlement_statement_window',31,'count',1,366,'Maximum settlement account statements returned by witness_settlement_statements().'),
 ('claim_platform_max_batch_items',100,'count',1,1000,'Maximum items accepted in a single platform claim batch.');

CREATE TABLE ipn_text_settings(
 key text PRIMARY KEY CHECK (key ~ '^[a-z][a-z0-9_]{2,63}$'),
 value text NOT NULL CHECK (length(value) BETWEEN 1 AND 500),
 pattern text NOT NULL CHECK (length(pattern) BETWEEN 1 AND 256),
 description text NOT NULL CHECK (length(description) BETWEEN 10 AND 500),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CHECK (value ~ pattern)
);
CREATE TABLE ipn_text_settings_history(
 sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 key text NOT NULL,
 old_value text,
 new_value text NOT NULL,
 changed_by name NOT NULL DEFAULT session_user,
 changed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TRIGGER ipn_text_settings_history_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON ipn_text_settings_history
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();

CREATE FUNCTION ipn_text_settings_audit() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'text settings cannot be deleted' USING ERRCODE='23514'; END IF;
 IF TG_OP='UPDATE' AND (NEW.key<>OLD.key OR NEW.pattern<>OLD.pattern) THEN
   RAISE EXCEPTION 'only a text setting''s value can change; pattern changes by migration' USING ERRCODE='23514';
 END IF;
 NEW.updated_at := clock_timestamp();
 INSERT INTO public.ipn_text_settings_history(key,old_value,new_value)
 VALUES (NEW.key,CASE WHEN TG_OP='UPDATE' THEN OLD.value END,NEW.value);
 RETURN NEW;
END $f$;
REVOKE ALL ON FUNCTION public.ipn_text_settings_audit() FROM PUBLIC;
CREATE TRIGGER ipn_text_settings_audit BEFORE INSERT OR UPDATE OR DELETE ON ipn_text_settings
 FOR EACH ROW EXECUTE FUNCTION ipn_text_settings_audit();

REVOKE ALL ON ipn_text_settings,ipn_text_settings_history FROM PUBLIC;
GRANT SELECT ON ipn_text_settings,ipn_text_settings_history TO ipn_app,ipn_recovery_reader;

CREATE FUNCTION ipn_text_setting(k text) RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE v text;
BEGIN
 SELECT value INTO v FROM public.ipn_text_settings WHERE key=k;
 IF v IS NULL THEN RAISE EXCEPTION 'unknown IPN text setting %',k USING ERRCODE='22023'; END IF;
 RETURN v;
END $f$;
REVOKE ALL ON FUNCTION public.ipn_text_setting(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.ipn_text_setting(text) TO ipn_app;

INSERT INTO ipn_text_settings(key,value,pattern,description) VALUES
 ('settlement_currency','GHS','^[A-Z]{3}$','Domestic ISO 4217 settlement currency used by finality evidence, journal hashing, risk evaluation, and FX route guards.'),
 ('review_verification_methods','REGISTERED_CONTACT_CALLBACK,IN_PERSON_NIA_BIOMETRIC,TRUSTED_DEVICE_CONFIRMATION,IN_PERSON_NATIONAL_ID_BIOMETRIC','^[A-Z][A-Z0-9_]{2,63}(,[A-Z][A-Z0-9_]{2,63})*$','Comma-separated verification methods accepted for customer review approval.');

-- Relax hardcoded CHECK constraints and enforce dynamic domestic currency guard via trigger.
ALTER TABLE customer_review_decisions DROP CONSTRAINT customer_review_evidence;
ALTER TABLE customer_review_decisions ADD CONSTRAINT customer_review_evidence CHECK(
 (decision='DENY' AND verification_method IS NULL AND verified_at IS NULL AND payment_digest IS NULL)
 OR (decision='APPROVE' AND verification_method ~ '^[A-Z][A-Z0-9_]{2,63}$'
 AND verification_method IS NOT NULL AND verified_at IS NOT NULL AND payment_digest IS NOT NULL AND payment_digest~'^[0-9a-f]{64}$')
) NOT VALID;

ALTER TABLE claim_fx_routes DROP CONSTRAINT claim_fx_routes_currency_check;
ALTER TABLE claim_fx_routes ADD CONSTRAINT claim_fx_routes_currency_check CHECK(currency ~ '^[A-Z]{3}$');

ALTER TABLE claim_fx_quotes DROP CONSTRAINT claim_fx_quotes_currency_check;
ALTER TABLE claim_fx_quotes ADD CONSTRAINT claim_fx_quotes_currency_check CHECK(currency ~ '^[A-Z]{3}$');

ALTER TABLE claim_platform_fx_requests DROP CONSTRAINT claim_platform_fx_requests_currency_check;
ALTER TABLE claim_platform_fx_requests ADD CONSTRAINT claim_platform_fx_requests_currency_check CHECK(currency ~ '^[A-Z]{3}$');

CREATE FUNCTION fx_foreign_currency_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF NEW.currency = public.ipn_text_setting('settlement_currency') THEN
   RAISE EXCEPTION 'FX currency must differ from domestic settlement currency' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $f$;
REVOKE ALL ON FUNCTION public.fx_foreign_currency_guard() FROM PUBLIC;

CREATE TRIGGER claim_fx_routes_foreign_currency BEFORE INSERT OR UPDATE ON claim_fx_routes
 FOR EACH ROW EXECUTE FUNCTION fx_foreign_currency_guard();
CREATE TRIGGER claim_fx_quotes_foreign_currency BEFORE INSERT OR UPDATE ON claim_fx_quotes
 FOR EACH ROW EXECUTE FUNCTION fx_foreign_currency_guard();
CREATE TRIGGER claim_platform_fx_requests_foreign_currency BEFORE INSERT OR UPDATE ON claim_platform_fx_requests
 FOR EACH ROW EXECUTE FUNCTION fx_foreign_currency_guard();

-- A. 12 claim freshness functions (claim_signature_freshness_seconds)

CREATE OR REPLACE FUNCTION claim_credit_record(cid uuid,aid uuid,actor text,kid text,rid uuid,posting uuid,
 digest text,account_hash text,amt numeric,payment_hash text,journal_entry_hash text,credit_stamp text,sign_stamp text,pq bytea,ec bytea)
RETURNS uuid LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE ctx record; ct timestamptz; st timestamptz; prior public.id_claim_credit_receipts%ROWTYPE;
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 SELECT * INTO ctx FROM public.claim_credit_context(cid,aid,actor,kid);
 IF NOT FOUND OR (ctx.intent_digest,ctx.account_digest,ctx.amount,ctx.payment_digest,ctx.journal_hash)
 IS DISTINCT FROM (digest,account_hash,amt,payment_hash,journal_entry_hash)
 THEN RAISE EXCEPTION 'settled claim credit terms mismatch' USING ERRCODE='P3501'; END IF;
 IF credit_stamp IS NULL OR sign_stamp IS NULL OR credit_stamp !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$'
 OR sign_stamp !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$'
 THEN RAISE EXCEPTION 'invalid credit timestamps' USING ERRCODE='22023'; END IF;
 ct:=credit_stamp::timestamptz; st:=sign_stamp::timestamptz;
 IF ct<ctx.settled_at OR ct>st OR st>ctx.checked_at OR st<ctx.checked_at-public.ipn_setting('claim_signature_freshness_seconds')*interval '1 second'
 OR st<ctx.valid_from OR st>=ctx.valid_until
 THEN RAISE EXCEPTION 'credit evidence invalid or stale' USING ERRCODE='P3503'; END IF;
 SELECT * INTO prior FROM public.id_claim_credit_receipts WHERE claim_id=cid;
 IF FOUND THEN
  IF (prior.attempt_id,prior.receiver,prior.posting_reference,prior.intent_digest,prior.account_digest,prior.amount,
      prior.payment_digest,prior.journal_hash,prior.credited_at_exact)
  IS DISTINCT FROM (aid,actor,posting,digest,account_hash,amt,payment_hash,journal_entry_hash,credit_stamp)
  THEN RAISE EXCEPTION 'conflicting customer credit receipt' USING ERRCODE='23505'; END IF;
  RETURN prior.reference;
 END IF;
 PERFORM public.claim_credit_reference_guard(actor,posting,rid);
 INSERT INTO public.id_claim_credit_receipts(claim_id,attempt_id,receiver,key_id,reference,posting_reference,intent_digest,account_digest,
 amount,payment_digest,journal_hash,credited_at,credited_at_exact,signed_at,signed_at_exact,pq_signature,ec_signature)
 VALUES(cid,aid,actor,kid,rid,posting,digest,account_hash,amt,payment_hash,journal_entry_hash,ct,credit_stamp,st,sign_stamp,pq,ec);
 RETURN rid;
END $$;

CREATE OR REPLACE FUNCTION claim_discovery_read(rid uuid,actor text,kid text,provider_id text,pkid text,kv integer,tag text,after_id uuid,
 only_id uuid,biometric_stamp text,issued_stamp text,iref uuid,bref uuid,ipq bytea,iec bytea,bpq bytea,bec bytea)
RETURNS TABLE(claim_id uuid,platform text,amount numeric,purpose text,expires_at timestamptz,intent_digest text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE ctx record; bt timestamptz; st timestamptz; page_size integer;
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 SELECT * INTO ctx FROM public.claim_discovery_context(actor,kid,provider_id,pkid);
 IF NOT FOUND THEN RAISE EXCEPTION 'discovery unavailable' USING ERRCODE='P3501'; END IF;
 IF biometric_stamp IS NULL OR issued_stamp IS NULL OR biometric_stamp !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$'
 OR issued_stamp !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$'
 THEN RAISE EXCEPTION 'invalid discovery time' USING ERRCODE='22023'; END IF;
 IF only_id IS NOT NULL AND after_id IS NOT NULL THEN RAISE EXCEPTION 'single-claim lookup has no pages' USING ERRCODE='22023'; END IF;
 bt:=biometric_stamp::timestamptz; st:=issued_stamp::timestamptz;
 IF bt>st OR st>ctx.checked_at OR bt<ctx.checked_at-ctx.max_age_seconds*interval '1 second'
 OR st<ctx.checked_at-public.ipn_setting('claim_signature_freshness_seconds')*interval '1 second'
 OR st<greatest(ctx.bank_from,ctx.provider_from) OR st>=least(ctx.bank_until,ctx.provider_until)
 THEN RAISE EXCEPTION 'discovery evidence expired' USING ERRCODE='P3503'; END IF;
 INSERT INTO public.id_claim_discovery_audit(request_id,institution,key_id,provider,provider_key,identity_key_version,identity_tag,
 after_claim,biometric_at_exact,issued_at_exact,identity_reference,bank_reference,identity_pq,identity_ec,bank_pq,bank_ec,consumed_at,only_claim)
 VALUES(rid,actor,kid,provider_id,pkid,kv,tag,after_id,biometric_stamp,issued_stamp,iref,bref,ipq,iec,bpq,bec,ctx.checked_at,only_id);
 INSERT INTO public.id_claim_discovery_references VALUES(iref,rid,'IDENTITY_PROVIDER'),(bref,rid,'REQUESTING_INSTITUTION');
 page_size:=ctx.page_limit;
 RETURN QUERY SELECT i.claim_id,i.platform,i.amount,i.purpose,i.expires_at,i.intent_digest
 FROM public.id_claim_intents i
 JOIN public.id_claim_holds h ON h.claim_id=i.claim_id AND h.sponsor=i.sponsor AND h.amount=i.amount
 JOIN public.participants p ON p.id=i.sponsor AND p.status='ACTIVE'
 WHERE i.identity_key_version=kv AND i.identity_tag=tag AND i.expires_at>ctx.checked_at
 AND (after_id IS NULL OR i.claim_id>after_id)
 AND (only_id IS NULL OR i.claim_id=only_id)
 AND NOT EXISTS(SELECT 1 FROM public.participant_lifecycle l WHERE l.participant=i.sponsor)
 AND NOT EXISTS(SELECT 1 FROM public.governance_controls g WHERE g.scope=i.sponsor AND g.paused)
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_expirations e WHERE e.claim_id=i.claim_id)
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_conversions x WHERE x.claim_id=i.claim_id)
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_local_dispatch x WHERE x.claim_id=i.claim_id)
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_redemption_authorizations a WHERE a.claim_id=i.claim_id AND a.usable_until>ctx.checked_at)
 ORDER BY i.claim_id LIMIT page_size+1;
END $$;

CREATE OR REPLACE FUNCTION claim_funding_record(cid uuid,actor text,rid uuid,kid text,cert text,stamp text,digest text,pq bytea,ec bytea)
RETURNS uuid LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE ctx record; prior public.id_claim_funding_authorizations%ROWTYPE; signed timestamptz; checked timestamptz;
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 PERFORM public.gov_assert_open(actor,actor);
 PERFORM pg_advisory_xact_lock(hashtextextended('claim-funding-request:'||actor||':'||rid::text,870087));
 PERFORM pg_advisory_xact_lock(hashtextextended('claim-hold:'||cid::text,730073));
 SELECT * INTO ctx FROM public.claim_funding_context(cid,actor,kid,cert);
 IF NOT FOUND OR ctx.intent_digest IS DISTINCT FROM digest THEN RAISE EXCEPTION 'claim funding terms or credentials unavailable' USING ERRCODE='P3501'; END IF;
 IF stamp IS NULL OR stamp !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$' THEN
  RAISE EXCEPTION 'invalid signing time' USING ERRCODE='22023'; END IF;
 signed:=stamp::timestamptz;checked:=clock_timestamp();
 IF signed<ctx.valid_from OR signed>=ctx.valid_until OR signed>checked OR checked>=ctx.valid_until
  OR signed<checked-public.ipn_setting('claim_signature_freshness_seconds')*interval '1 second'
 THEN RAISE EXCEPTION 'expired funding authorization' USING ERRCODE='P3503'; END IF;
 SELECT * INTO prior FROM (
 SELECT * FROM public.id_claim_funding_authorizations
 UNION ALL SELECT * FROM public.id_claim_funding_renewals
 ) a WHERE a.sponsor=actor AND a.request_id=rid;
 IF FOUND THEN
  IF (prior.claim_id,prior.key_id,prior.cert_fingerprint,prior.signed_at_exact,prior.intent_digest,prior.pq_signature,prior.ec_signature)
  IS DISTINCT FROM (cid,kid,cert,stamp,digest,pq,ec)
  THEN RAISE EXCEPTION 'claim funding authorization conflict' USING ERRCODE='23505'; END IF;
  RETURN cid;
 END IF;
 SELECT * INTO prior FROM public.claim_effective_funding WHERE claim_id=cid;
 IF FOUND THEN
  IF EXISTS(SELECT 1 FROM public.id_claim_holds h WHERE h.claim_id=cid)
   OR prior.sponsor IS DISTINCT FROM actor OR prior.intent_digest IS DISTINCT FROM digest
   OR prior.signed_at>=checked-public.ipn_setting('claim_signature_freshness_seconds')*interval '1 second' OR signed<=prior.signed_at
  THEN RAISE EXCEPTION 'claim funding authorization conflict' USING ERRCODE='23505'; END IF;
  INSERT INTO public.id_claim_funding_renewals(claim_id,sponsor,request_id,key_id,cert_fingerprint,signed_at,signed_at_exact,
   intent_digest,pq_signature,ec_signature,verified_at)
  VALUES(cid,actor,rid,kid,cert,signed,stamp,digest,pq,ec,checked);
 ELSE
  INSERT INTO public.id_claim_funding_authorizations(claim_id,sponsor,request_id,key_id,cert_fingerprint,signed_at,signed_at_exact,
   intent_digest,pq_signature,ec_signature,verified_at)
  VALUES(cid,actor,rid,kid,cert,signed,stamp,digest,pq,ec,checked);
 END IF;
 IF clock_timestamp()>=ctx.expires_at OR clock_timestamp()>=ctx.valid_until
  OR clock_timestamp()>signed+public.ipn_setting('claim_signature_freshness_seconds')*interval '1 second'
 THEN RAISE EXCEPTION 'expired funding authorization' USING ERRCODE='P3503'; END IF;
 RETURN cid;
END $$;

CREATE OR REPLACE FUNCTION claim_fx_execution_record(cid uuid,qid uuid,pkid text,skid text,exref uuid,alref uuid,pr uuid,sr uuid,digest text,
 exstamp text,alstamp text,sstamp text,ppq bytea,pec bytea,spq bytea,sec bytea)
RETURNS uuid LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE ctx record;ex_at timestamptz;al_at timestamptz;si_at timestamptz;prior public.claim_fx_execution_receipts%ROWTYPE;
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 SELECT * INTO ctx FROM public.claim_fx_execution_context(cid,qid,pkid,skid);
 IF NOT FOUND OR ctx.intent_digest IS DISTINCT FROM digest THEN RAISE EXCEPTION 'FX execution terms unavailable' USING ERRCODE='P3501'; END IF;
 IF exstamp IS NULL OR alstamp IS NULL OR sstamp IS NULL OR exstamp !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$'
 OR alstamp !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$'
 OR sstamp !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$'
 THEN RAISE EXCEPTION 'invalid FX execution timestamps' USING ERRCODE='22023'; END IF;
 ex_at:=exstamp::timestamptz;al_at:=alstamp::timestamptz;si_at:=sstamp::timestamptz;
 IF ex_at<ctx.bound_at OR ex_at>=ctx.quote_expiry OR al_at<ex_at OR si_at<al_at OR si_at>ctx.checked_at
 OR si_at<ctx.checked_at-public.ipn_setting('claim_signature_freshness_seconds')*interval '1 second'
 OR si_at<greatest(ctx.partner_from,ctx.sponsor_from)
 OR si_at>=least(ctx.partner_until,ctx.sponsor_until)
 THEN RAISE EXCEPTION 'invalid or stale FX execution evidence' USING ERRCODE='P3503'; END IF;
 SELECT * INTO prior FROM public.claim_fx_execution_receipts WHERE claim_id=cid;
 IF FOUND THEN
  IF (prior.quote_id,prior.execution_reference,prior.allocation_reference,prior.intent_digest,prior.executed_exact,prior.allocated_exact)
  IS DISTINCT FROM (qid,exref,alref,digest,exstamp,alstamp)
  THEN RAISE EXCEPTION 'FX execution conflict' USING ERRCODE='23505'; END IF;
  RETURN cid;
 END IF;
 INSERT INTO public.claim_fx_execution_receipts(claim_id,quote_id,partner,partner_key,sponsor,sponsor_key,execution_reference,allocation_reference,
 partner_proof,sponsor_proof,intent_digest,executed_at,executed_exact,allocated_at,allocated_exact,signed_at,signed_exact,partner_pq,partner_ec,sponsor_pq,sponsor_ec)
 VALUES(cid,qid,ctx.partner,pkid,ctx.sponsor,skid,exref,alref,pr,sr,digest,ex_at,exstamp,al_at,alstamp,si_at,sstamp,ppq,pec,spq,sec);
 INSERT INTO public.claim_fx_execution_proofs VALUES(pr,cid,'PARTNER'),(sr,cid,'SPONSOR');
 RETURN cid;
END $$;

CREATE OR REPLACE FUNCTION claim_fx_record(qid uuid,cid uuid,plat text,ref uuid,sp text,ccy text,src numeric,
 p text,kid text,pref uuid,fx numeric,issued text,partner_exp text,pq bytea,ec bytea)
RETURNS TABLE(gross numeric,markup numeric,net numeric,bps integer,expiry timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE ctx record; it timestamptz; et timestamptz; until_at timestamptz; g numeric; fee numeric; n numeric;
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 SELECT * INTO ctx FROM public.claim_fx_context(p,kid,sp,ccy);
 IF NOT FOUND THEN RAISE EXCEPTION 'FX route unavailable' USING ERRCODE='P3501'; END IF;
 IF src IS NULL OR src<=0 OR src<>trunc(src,ctx.source_scale) OR src>=10000000000000000::numeric
 OR fx IS NULL OR fx<=0 OR fx<>trunc(fx,8) OR fx>=10000000000000000::numeric
 THEN RAISE EXCEPTION 'invalid FX terms' USING ERRCODE='22023'; END IF;
 IF issued IS NULL OR partner_exp IS NULL OR issued !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$'
 OR partner_exp !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$'
 THEN RAISE EXCEPTION 'invalid quote timestamps' USING ERRCODE='22023'; END IF;
 it:=issued::timestamptz;et:=partner_exp::timestamptz;
 until_at:=least(et,it+ctx.ttl_seconds*interval '1 second',ctx.valid_until);
 IF it>ctx.checked_at OR it<ctx.checked_at-public.ipn_setting('claim_signature_freshness_seconds')*interval '1 second'
 OR it<ctx.valid_from OR until_at<=ctx.checked_at
 THEN RAISE EXCEPTION 'stale FX offer' USING ERRCODE='P3503'; END IF;
 g:=public.claim_fx_round_cents(src*fx);
 fee:=public.claim_fx_round_cents(g*ctx.markup_bps/10000);
 n:=g-fee;
 IF n<=0 OR g>=10000000000000000::numeric THEN RAISE EXCEPTION 'invalid converted amount' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(plat||'|'||ref::text,710071));
 IF EXISTS(SELECT 1 FROM public.id_claim_intents i WHERE i.claim_id=cid OR (i.platform=plat AND i.platform_reference=ref))
 THEN RAISE EXCEPTION 'claim already exists' USING ERRCODE='23505'; END IF;
 IF clock_timestamp()>=until_at THEN RAISE EXCEPTION 'quote expired' USING ERRCODE='P3503'; END IF;
 INSERT INTO public.claim_fx_quotes(quote_id,claim_id,platform,platform_reference,sponsor,currency,source_amount,
 partner,key_id,partner_reference,rate,gross_ghs,markup_bps,markup_ghs,net_ghs,issued_at,issued_at_exact,
 partner_expires_at,partner_expires_exact,expires_at,verified_at,pq_signature,ec_signature)
 VALUES(qid,cid,plat,ref,sp,ccy,src,p,kid,pref,fx,g,ctx.markup_bps,fee,n,it,issued,et,partner_exp,until_at,ctx.checked_at,pq,ec);
 RETURN QUERY SELECT g,fee,n,ctx.markup_bps,until_at;
END $$;

CREATE OR REPLACE FUNCTION claim_hold_accounting()
RETURNS TABLE(sponsor text,stripe smallint,amount numeric,business_day date,open boolean,consistent boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT h.sponsor,h.stripe,h.amount,h.business_day,e.claim_id IS NULL AND x.claim_id IS NULL AND lr.claim_id IS NULL,
 (h.sponsor=i.sponsor AND h.amount=i.amount AND a.sponsor=i.sponsor AND a.intent_digest=i.intent_digest
 AND a.signed_at<=a.verified_at AND a.verified_at<=h.reserved_at AND h.reserved_at<i.expires_at
 AND h.reserved_at<=statement_timestamp() AND h.reserved_at<=a.signed_at+public.ipn_setting('claim_signature_freshness_seconds')*interval '1 second'
 AND (e.claim_id IS NULL OR (e.released_at>=i.expires_at AND e.released_at<=statement_timestamp()))
 AND (x.claim_id IS NULL OR (e.claim_id IS NULL AND x.attempt_id IS NOT NULL AND EXISTS(SELECT 1 FROM public.transfers t WHERE t.id=x.attempt_id AND t.sender=h.sponsor AND t.amount=h.amount AND t.stripe=h.stripe AND t.source_request=x.source_request)))
 AND (ld.claim_id IS NULL OR (e.claim_id IS NULL AND x.claim_id IS NULL AND EXISTS(SELECT 1 FROM public.id_claim_redemption_authorizations a2 WHERE a2.attempt_id=ld.attempt_id AND a2.claim_id=h.claim_id AND a2.receiver=h.sponsor AND ld.dispatched_at>=a2.authorized_at AND ld.dispatched_at<a2.usable_until AND ld.dispatched_at<i.expires_at)))
 AND (lr.claim_id IS NULL OR EXISTS(SELECT 1 FROM public.id_claim_local_receipts r WHERE r.claim_id=h.claim_id AND r.attempt_id=ld.attempt_id AND r.receiver=h.sponsor AND r.amount=h.amount AND r.recorded_at<=lr.released_at))
 AND (e.claim_id IS NOT NULL OR x.claim_id IS NOT NULL OR lr.claim_id IS NOT NULL OR EXISTS(SELECT 1 FROM public.position_stripes s WHERE s.participant=h.sponsor AND s.stripe=h.stripe)))
 FROM public.id_claim_holds h JOIN public.id_claim_intents i USING(claim_id)
 JOIN public.claim_effective_funding a USING(claim_id)
 LEFT JOIN public.id_claim_expirations e USING(claim_id)
 LEFT JOIN public.id_claim_conversions x USING(claim_id)
 LEFT JOIN public.id_claim_local_dispatch ld USING(claim_id)
 LEFT JOIN public.id_claim_local_releases lr USING(claim_id)
 WHERE public.ipn_exclusive_service_role('ipn_app') OR public.ipn_exclusive_service_role('ipn_recovery_reader')
$$;

CREATE OR REPLACE FUNCTION claim_local_credit_record(cid uuid,aid uuid,actor text,kid text,rid uuid,posting uuid,digest text,account_hash text,
 amt numeric,credit_stamp text,sign_stamp text,pq bytea,ec bytea) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE ctx record; ct timestamptz; st timestamptz; prior public.id_claim_local_receipts%ROWTYPE;
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 SELECT * INTO ctx FROM public.claim_local_credit_context(cid,aid,actor,kid);
 IF NOT FOUND OR (ctx.intent_digest,ctx.account_digest,ctx.amount) IS DISTINCT FROM (digest,account_hash,amt)
 THEN RAISE EXCEPTION 'local credit terms mismatch' USING ERRCODE='P3501'; END IF;
 IF credit_stamp IS NULL OR sign_stamp IS NULL OR credit_stamp !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$'
 OR sign_stamp !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$'
 THEN RAISE EXCEPTION 'invalid local credit timestamps' USING ERRCODE='22023'; END IF;
 ct:=credit_stamp::timestamptz; st:=sign_stamp::timestamptz;
 IF ct<ctx.dispatched_at OR ct>st OR st>ctx.checked_at
 OR st<ctx.checked_at-public.ipn_setting('claim_signature_freshness_seconds')*interval '1 second'
 OR st<ctx.valid_from OR st>=ctx.valid_until THEN RAISE EXCEPTION 'local credit evidence invalid or stale' USING ERRCODE='P3503'; END IF;
 SELECT * INTO prior FROM public.id_claim_local_receipts WHERE claim_id=cid;
 IF FOUND THEN
  IF (prior.attempt_id,prior.receiver,prior.posting_reference,prior.intent_digest,prior.account_digest,prior.amount,prior.credited_at_exact)
  IS DISTINCT FROM (aid,actor,posting,digest,account_hash,amt,credit_stamp)
  THEN RAISE EXCEPTION 'conflicting local posting' USING ERRCODE='23505'; END IF;
  RETURN prior.reference;
 END IF;
 PERFORM public.claim_credit_reference_guard(actor,posting,rid);
 INSERT INTO public.id_claim_local_receipts(claim_id,attempt_id,receiver,key_id,reference,posting_reference,intent_digest,account_digest,amount,
 credited_at,credited_at_exact,signed_at,signed_at_exact,pq_signature,ec_signature)
 VALUES(cid,aid,actor,kid,rid,posting,digest,account_hash,amt,ct,credit_stamp,st,sign_stamp,pq,ec);
 RETURN rid;
END $$;

CREATE OR REPLACE FUNCTION claim_local_noncredit_record(cid uuid,aid uuid,actor text,ckid text,rkid text,closure uuid,cr uuid,rr uuid,
 digest text,account_hash text,amt numeric,closed_stamp text,sign_stamp text,cpq bytea,cec bytea,rpq bytea,rec bytea)
RETURNS uuid LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE ctx record;ct timestamptz;st timestamptz;prior public.id_claim_local_noncredit%ROWTYPE;
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 SELECT * INTO ctx FROM public.claim_local_noncredit_context(cid,aid,actor,ckid,rkid);
 IF NOT FOUND OR (ctx.intent_digest,ctx.account_digest,ctx.amount) IS DISTINCT FROM (digest,account_hash,amt)
 THEN RAISE EXCEPTION 'local noncredit terms unavailable' USING ERRCODE='P3501'; END IF;
 IF closed_stamp IS NULL OR sign_stamp IS NULL OR closed_stamp !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$'
 OR sign_stamp !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$'
 THEN RAISE EXCEPTION 'invalid noncredit timestamps' USING ERRCODE='22023'; END IF;
 ct:=closed_stamp::timestamptz;st:=sign_stamp::timestamptz;
 IF ct<ctx.dispatched_at OR ct>st OR st>ctx.checked_at
 OR st<ctx.checked_at-public.ipn_setting('claim_signature_freshness_seconds')*interval '1 second'
 OR st<greatest(ctx.control_from,ctx.reconcile_from) OR st>=least(ctx.control_until,ctx.reconcile_until)
 THEN RAISE EXCEPTION 'stale or invalid noncredit evidence' USING ERRCODE='P3503'; END IF;
 SELECT * INTO prior FROM public.id_claim_local_noncredit WHERE claim_id=cid;
 IF FOUND THEN
  IF (prior.attempt_id,prior.receiver,prior.closure_reference,prior.intent_digest,prior.account_digest,prior.amount,prior.closed_exact)
  IS DISTINCT FROM (aid,actor,closure,digest,account_hash,amt,closed_stamp)
  THEN RAISE EXCEPTION 'conflicting noncredit closure' USING ERRCODE='23505'; END IF;
  RETURN prior.closure_reference;
 END IF;
 INSERT INTO public.id_claim_local_noncredit(claim_id,attempt_id,receiver,control_key,reconcile_key,closure_reference,control_reference,reconcile_reference,
 intent_digest,account_digest,amount,closed_at,closed_exact,signed_at,signed_exact,control_pq,control_ec,reconcile_pq,reconcile_ec)
 VALUES(cid,aid,actor,ckid,rkid,closure,cr,rr,digest,account_hash,amt,ct,closed_stamp,st,sign_stamp,cpq,cec,rpq,rec);
 INSERT INTO public.id_claim_local_noncredit_refs VALUES(cr,cid,'POSTING_CONTROL'),(rr,cid,'INDEPENDENT_RECONCILIATION');
 RETURN closure;
END $$;

CREATE OR REPLACE FUNCTION claim_sponsor_funding_status(actor text,cert text,cid uuid,rid uuid)
RETURNS TABLE(claim_id uuid,platform text,platform_reference uuid,amount numeric,purpose text,
 expires_at timestamptz,intent_digest text,request_recorded boolean,request_verified_at timestamptz,
 effective_request uuid,effective_signed_at timestamptz,reserved_at timestamptz,state text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 IF NOT EXISTS(SELECT 1 FROM public.participant_certificates c WHERE c.participant=actor
   AND c.fingerprint=cert AND c.revoked_at IS NULL
   AND c.valid_from<=statement_timestamp() AND c.valid_until>statement_timestamp())
 THEN RETURN; END IF;
 RETURN QUERY SELECT i.claim_id,i.platform,i.platform_reference,i.amount,i.purpose,i.expires_at,i.intent_digest,
   original.request_id IS NOT NULL,original.verified_at,a.request_id,a.signed_at,h.reserved_at,
   CASE WHEN lr.claim_id IS NOT NULL THEN 'LOCAL_RELEASE_RECORDED'
        WHEN nc.claim_id IS NOT NULL THEN 'LOCAL_NONCREDIT_UNDER_REVIEW'
        WHEN ld.claim_id IS NOT NULL THEN 'LOCAL_DISPATCH_RECORDED'
        WHEN x.claim_id IS NOT NULL THEN 'INTERBANK_CONVERSION_RECORDED'
        WHEN e.claim_id IS NOT NULL THEN 'EXPIRED_RELEASED'
        WHEN h.claim_id IS NOT NULL AND i.expires_at<=statement_timestamp() THEN 'EXPIRY_PENDING_RELEASE'
        WHEN h.claim_id IS NOT NULL THEN 'RESERVED'
        WHEN i.expires_at<=statement_timestamp() THEN 'INTENT_EXPIRED'
        WHEN b.claim_id IS NOT NULL AND fx.claim_id IS NULL THEN 'AWAITING_FX_EXECUTION'
        WHEN a.claim_id IS NULL THEN 'PENDING_FUNDING'
        WHEN a.signed_at<statement_timestamp()-public.ipn_setting('claim_signature_freshness_seconds')*interval '1 second' THEN 'AUTHORIZATION_STALE'
        ELSE 'AUTHORIZED_NOT_RESERVED' END
 FROM public.id_claim_intents i
 LEFT JOIN LATERAL (
   SELECT f.request_id,f.signed_at,f.claim_id FROM public.claim_effective_funding f WHERE f.claim_id=i.claim_id
 ) a ON true
 LEFT JOIN LATERAL (
   SELECT f.request_id,f.verified_at FROM public.id_claim_funding_authorizations f
    WHERE f.claim_id=i.claim_id AND f.sponsor=actor AND f.request_id=rid
   UNION ALL SELECT f.request_id,f.verified_at FROM public.id_claim_funding_renewals f
    WHERE f.claim_id=i.claim_id AND f.sponsor=actor AND f.request_id=rid
 ) original ON true
 LEFT JOIN public.id_claim_holds h ON h.claim_id=i.claim_id
 LEFT JOIN public.id_claim_expirations e ON e.claim_id=i.claim_id
 LEFT JOIN public.id_claim_conversions x ON x.claim_id=i.claim_id
 LEFT JOIN public.id_claim_local_dispatch ld ON ld.claim_id=i.claim_id
 LEFT JOIN public.id_claim_local_releases lr ON lr.claim_id=i.claim_id
 LEFT JOIN public.id_claim_local_noncredit nc ON nc.claim_id=i.claim_id
 LEFT JOIN public.claim_fx_bindings b ON b.claim_id=i.claim_id
 LEFT JOIN public.claim_fx_execution_receipts fx ON fx.claim_id=i.claim_id
 WHERE i.claim_id=cid AND i.sponsor=actor;
END $$;

CREATE OR REPLACE FUNCTION claim_worker_backlog(actor text)
RETURNS TABLE(stale_funding bigint,unknown_local_credit bigint,expired_unreleased bigint,noncredit_held bigint)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.ipn_exclusive_service_role('ipn_app') THEN RAISE EXCEPTION 'exclusive clearing role required' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT
 (SELECT count(*) FROM public.id_claim_intents i JOIN public.claim_effective_funding a ON a.claim_id=i.claim_id
 WHERE i.sponsor=actor AND a.signed_at<statement_timestamp()-public.ipn_setting('claim_signature_freshness_seconds')*interval '1 second'
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_holds h WHERE h.claim_id=i.claim_id)),
 (SELECT count(*) FROM public.id_claim_local_dispatch d JOIN public.id_claim_intents i ON i.claim_id=d.claim_id
 WHERE i.sponsor=actor AND NOT EXISTS(SELECT 1 FROM public.id_claim_local_receipts r WHERE r.claim_id=d.claim_id)
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_local_noncredit n WHERE n.claim_id=d.claim_id)),
 (SELECT count(*) FROM public.id_claim_intents i JOIN public.id_claim_holds h ON h.claim_id=i.claim_id
 WHERE i.sponsor=actor AND i.expires_at<=statement_timestamp()
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_expirations e WHERE e.claim_id=i.claim_id)
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_conversions x WHERE x.claim_id=i.claim_id)
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_local_dispatch d WHERE d.claim_id=i.claim_id)),
 (SELECT count(*) FROM public.id_claim_local_noncredit n JOIN public.id_claim_intents i ON i.claim_id=n.claim_id
 WHERE i.sponsor=actor AND NOT EXISTS(SELECT 1 FROM public.id_claim_local_releases l WHERE l.claim_id=n.claim_id));
END $$;

CREATE OR REPLACE FUNCTION claim_worker_candidates(actor text,action text,after_id uuid,lim integer)
RETURNS TABLE(claim_id uuid)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.ipn_exclusive_service_role('ipn_app') THEN RAISE EXCEPTION 'exclusive clearing role required' USING ERRCODE='42501'; END IF;
 IF actor IS NULL OR actor !~ '^[A-Z0-9][A-Z0-9-]{0,31}$' OR lim IS NULL OR lim NOT BETWEEN 1 AND 1000
 THEN RAISE EXCEPTION 'invalid claim worker page' USING ERRCODE='22023'; END IF;
 IF pg_is_in_recovery() OR NOT EXISTS(SELECT 1 FROM public.recovery_state WHERE singleton AND NOT recovering)
 THEN RAISE EXCEPTION 'recovery fence active' USING ERRCODE='P3001'; END IF;
 IF action='RESERVE' THEN
  RETURN QUERY SELECT i.claim_id FROM public.id_claim_intents i
  JOIN public.claim_effective_funding a ON a.claim_id=i.claim_id AND a.sponsor=i.sponsor AND a.intent_digest=i.intent_digest
  WHERE i.sponsor=actor AND (after_id IS NULL OR i.claim_id>after_id)
  AND i.expires_at>statement_timestamp()
  AND a.signed_at>=statement_timestamp()-public.ipn_setting('claim_signature_freshness_seconds')*interval '1 second'
  AND NOT EXISTS(SELECT 1 FROM public.id_claim_holds h WHERE h.claim_id=i.claim_id)
  ORDER BY i.claim_id LIMIT lim;
 ELSIF action='EXPIRE' THEN
  RETURN QUERY SELECT i.claim_id FROM public.id_claim_intents i
  JOIN public.id_claim_holds h ON h.claim_id=i.claim_id AND h.sponsor=i.sponsor
  WHERE i.sponsor=actor AND (after_id IS NULL OR i.claim_id>after_id) AND i.expires_at<=statement_timestamp()
  AND NOT EXISTS(SELECT 1 FROM public.id_claim_expirations e WHERE e.claim_id=i.claim_id)
  AND NOT EXISTS(SELECT 1 FROM public.id_claim_conversions x WHERE x.claim_id=i.claim_id)
  AND NOT EXISTS(SELECT 1 FROM public.id_claim_local_dispatch d WHERE d.claim_id=i.claim_id)
  ORDER BY i.claim_id LIMIT lim;
 ELSIF action='FINISH_LOCAL' THEN
  RETURN QUERY SELECT i.claim_id FROM public.id_claim_intents i
  JOIN public.id_claim_local_receipts r ON r.claim_id=i.claim_id AND r.receiver=i.sponsor
  WHERE i.sponsor=actor AND (after_id IS NULL OR i.claim_id>after_id)
  AND NOT EXISTS(SELECT 1 FROM public.id_claim_local_releases l WHERE l.claim_id=i.claim_id)
  ORDER BY i.claim_id LIMIT lim;
 ELSE RAISE EXCEPTION 'invalid claim worker action' USING ERRCODE='22023';
 END IF;
END $$;

CREATE OR REPLACE FUNCTION ipn_claim_reserve(cid uuid) RETURNS text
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
 PERFORM public.charge_admission_quota(i.sponsor,(stamp AT TIME ZONE 'Africa/Accra')::date,slot,i.amount);
 IF clock_timestamp()>=i.expires_at OR clock_timestamp()>a.signed_at+public.ipn_setting('claim_signature_freshness_seconds')*interval '1 second' THEN
  RAISE EXCEPTION 'expired funding authorization' USING ERRCODE='P3503'; END IF;
 RETURN 'RESERVED';
END $$;

-- B. 6 event/risk/gateway feed functions (event_page_limit)

CREATE OR REPLACE FUNCTION gateway_customer_alerts(actor text,after_seq bigint)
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
 WHERE a.recipient=actor AND a.sequence>after_seq ORDER BY a.sequence
 LIMIT public.ipn_setting('event_page_limit')::integer;
END $$;

CREATE OR REPLACE FUNCTION gateway_events(actor text,after_seq bigint)
RETURNS TABLE(sequence bigint,transfer uuid,kind text,sender text,receiver text,amount numeric,emitted_at timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM public.gateway_assert_actor(actor);
 RETURN QUERY SELECT e.sequence,e.transfer,e.kind,e.sender,e.receiver,e.amount,e.emitted_at
 FROM public.participant_event e WHERE e.recipient=actor AND e.sequence>after_seq ORDER BY e.sequence
 LIMIT public.ipn_setting('event_page_limit')::integer;
END $$;

CREATE OR REPLACE FUNCTION gateway_liquidity_alerts(actor text,after_seq bigint)
RETURNS TABLE(sequence bigint,kind text,available numeric,floor numeric,raised_at timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM public.gateway_assert_actor(actor);
 IF after_seq IS NULL OR after_seq<0 THEN RAISE EXCEPTION 'invalid cursor' USING ERRCODE='22023'; END IF;
 RETURN QUERY SELECT a.sequence,a.kind,a.available,a.floor,a.raised_at FROM public.liquidity_alerts a
 WHERE a.participant=actor AND a.sequence>after_seq ORDER BY a.sequence
 LIMIT public.ipn_setting('event_page_limit')::integer;
END $$;

CREATE OR REPLACE FUNCTION risk_feed(actor text,after_sequence bigint)
RETURNS TABLE(sequence bigint,transfer uuid,evaluated_at timestamptz,score integer,reasons text[],features jsonb,policy jsonb)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.risk_authorized(false) THEN RAISE EXCEPTION 'risk reader required' USING ERRCODE='42501'; END IF;
 IF after_sequence IS NULL OR after_sequence<0 OR actor IS NULL OR
 NOT EXISTS(SELECT 1 FROM public.participants WHERE id=actor)
 THEN RAISE EXCEPTION 'invalid cursor' USING ERRCODE='22023'; END IF;
 RETURN QUERY SELECT a.sequence,a.transfer,a.evaluated_at,a.score,a.reasons,a.features,a.policy
 FROM public.risk_assessments_v1 a WHERE a.participant=actor AND a.sequence>after_sequence
 ORDER BY a.sequence LIMIT public.ipn_setting('event_page_limit')::integer;
END $$;

CREATE OR REPLACE FUNCTION risk_liquidity_feed(actor text,after_bucket bigint)
RETURNS TABLE(minute_bucket bigint,observed_at timestamptz,available numeric,reserved numeric,previous_available numeric,previous_observed_at timestamptz,signals text[])
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.risk_authorized(false) THEN RAISE EXCEPTION 'risk reader required' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT s.minute_bucket,s.observed_at,s.available,s.reserved,s.previous_available,s.previous_observed_at,s.signals
 FROM public.risk_liquidity_samples s WHERE s.participant=actor AND s.minute_bucket>after_bucket ORDER BY s.minute_bucket
 LIMIT public.ipn_setting('event_page_limit')::integer;
END $$;

CREATE OR REPLACE FUNCTION risk_network_feed(after_bucket bigint)
RETURNS TABLE(minute_bucket bigint,observed_at timestamptz,hard_requests integer,members integer,sample_capped boolean,signal boolean)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.risk_authorized(false) THEN RAISE EXCEPTION 'risk reader required' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT s.minute_bucket,s.observed_at,s.hard_requests,s.members,s.sample_capped,s.signal
 FROM public.risk_network_samples s WHERE s.minute_bucket>after_bucket ORDER BY s.minute_bucket
 LIMIT public.ipn_setting('event_page_limit')::integer;
END $$;

-- C. 2 security audit/incident feed functions (audit_page_limit)

CREATE OR REPLACE FUNCTION security_audit_events(actor text,after_sequence bigint)
RETURNS TABLE(sequence bigint,request_id uuid,signal text,stamp text,previous_hash bytea,event_hash bytea)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.security_auditor_authorized() THEN RAISE EXCEPTION 'security auditor required' USING ERRCODE='42501'; END IF;
 IF after_sequence IS NULL OR after_sequence<0 OR actor IS NULL OR
 NOT EXISTS(SELECT 1 FROM public.participants WHERE id=actor)
 THEN RAISE EXCEPTION 'invalid audit cursor' USING ERRCODE='22023'; END IF;
 RETURN QUERY SELECT e.sequence,e.request_id,e.signal,
 to_char(e.observed_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
 e.previous_hash,e.event_hash FROM public.security_events e
 WHERE e.participant=actor AND e.sequence>after_sequence ORDER BY e.sequence
 LIMIT public.ipn_setting('audit_page_limit')::integer;
END $$;

CREATE OR REPLACE FUNCTION security_incident_feed(actor text,after_sequence bigint)
RETURNS TABLE(through_sequence bigint,detected_at timestamptz,hard_count bigint,soft_count bigint,action text,anchor_hash bytea)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT(public.security_monitor_authorized() OR public.security_auditor_authorized()) THEN
 RAISE EXCEPTION 'security audit identity required' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT i.through_sequence,i.detected_at,i.hard_count,i.soft_count,i.action,e.event_hash
 FROM public.security_incidents i JOIN public.security_events e ON e.participant=i.participant AND e.sequence=i.through_sequence
 WHERE i.participant=actor AND i.through_sequence>after_sequence ORDER BY i.through_sequence
 LIMIT public.ipn_setting('audit_page_limit')::integer;
END $$;

-- D. 1 witness statement window function (witness_settlement_statement_window)

CREATE OR REPLACE FUNCTION witness_settlement_statements()
RETURNS TABLE(statement_id uuid,balance numeric,as_of timestamptz,encoded text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.witness_authorized() THEN RAISE EXCEPTION 'witness login required' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT s.statement_id,s.balance,s.as_of,s.encoded FROM public.settlement_account_statements s
  ORDER BY s.as_of DESC,s.statement_id LIMIT public.ipn_setting('witness_settlement_statement_window')::integer;
END $$;

-- E. 5 domestic settlement currency functions (settlement_currency)

CREATE OR REPLACE FUNCTION claim_platform_fx_submit(cert text,qid uuid,cid uuid,ref uuid,ccy text,src numeric)
RETURNS TABLE(quote_id uuid,claim_id uuid,platform_reference uuid,currency text,source_amount numeric,
 rate numeric,gross_ghs numeric,markup_bps integer,markup_ghs numeric,net_ghs numeric,expires_at timestamptz,state text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE scope record;prior public.claim_platform_fx_requests%ROWTYPE;stamp timestamptz;
BEGIN
 SELECT * INTO scope FROM public.claim_platform_auth(cert);
 IF NOT FOUND OR NOT scope.allow_foreign THEN RAISE EXCEPTION 'platform FX scope rejected' USING ERRCODE='42501'; END IF;
 IF qid IS NULL OR cid IS NULL OR ref IS NULL OR ccy IS NULL OR ccy !~ '^[A-Z]{3}$'
 OR ccy=public.ipn_text_setting('settlement_currency')
 OR src IS NULL OR src<=0 OR src<>trunc(src,4) OR src>=10000000000000000::numeric THEN RAISE EXCEPTION 'invalid FX request' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(scope.platform||'|'||ref::text,710071));
 SELECT * INTO prior FROM public.claim_platform_fx_requests r WHERE r.quote_id=qid;
 IF FOUND THEN
  IF (prior.claim_id,prior.platform,prior.sponsor,prior.platform_reference,prior.currency,prior.source_amount)
  IS DISTINCT FROM (cid,scope.platform,scope.sponsor,ref,ccy,src) THEN RAISE EXCEPTION 'FX request conflict' USING ERRCODE='23505'; END IF;
  RETURN QUERY SELECT * FROM public.claim_platform_fx_status(cert,qid);RETURN;
 END IF;
 IF EXISTS(SELECT 1 FROM public.id_claim_intents i WHERE i.claim_id=cid OR (i.platform=scope.platform AND i.platform_reference=ref))
 OR EXISTS(SELECT 1 FROM public.claim_fx_quotes q WHERE q.quote_id=qid) THEN RAISE EXCEPTION 'claim or quote exists' USING ERRCODE='23505'; END IF;
 PERFORM public.gov_assert_open(scope.sponsor,scope.sponsor);
 IF NOT EXISTS(SELECT 1 FROM public.claim_fx_routes r WHERE r.sponsor=scope.sponsor AND r.currency=ccy AND r.enabled AND src=trunc(src,r.source_scale))
 THEN RAISE EXCEPTION 'FX route unavailable' USING ERRCODE='P3501'; END IF;
 stamp:=clock_timestamp();
 INSERT INTO public.claim_platform_fx_requests VALUES(qid,cid,scope.platform,scope.sponsor,ref,ccy,src,session_user,stamp,
 stamp+public.ipn_setting('claim_fx_request_lifetime_seconds')*interval '1 second');
 RETURN QUERY SELECT * FROM public.claim_platform_fx_status(cert,qid);
END $$;

CREATE OR REPLACE FUNCTION finality_evidence(tid uuid,kid text) RETURNS bytea
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT convert_to(CASE WHEN j.shard=0 THEN concat_ws(chr(10),CASE WHEN public.ipn_network_id() IS NULL THEN 'ELEPAY-IPN-CORE-LEDGER-FINALITY-DEVELOPMENT-V1' ELSE 'ELEPAY-IPN-CORE-LEDGER-FINALITY-PRODUCTION-V1:'||public.ipn_network_id() END,kid,t.id::text,
   t.sender,t.receiver,t.amount::text,public.ipn_text_setting('settlement_currency'),'SETTLED_FINAL',j.shard_seq::text,encode(j.prev_hash,'hex'),
   encode(j.entry_hash,'hex'),t.payload_hash,to_char(t.decided_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'))
  ELSE concat_ws(chr(10),CASE WHEN public.ipn_network_id() IS NULL THEN 'ELEPAY-IPN-CORE-LEDGER-FINALITY-DEVELOPMENT-V2' ELSE 'ELEPAY-IPN-CORE-LEDGER-FINALITY-PRODUCTION-V2:'||public.ipn_network_id() END,kid,t.id::text,
   t.sender,t.receiver,t.amount::text,public.ipn_text_setting('settlement_currency'),'SETTLED_FINAL',j.shard::text,j.shard_seq::text,encode(j.prev_hash,'hex'),
   encode(j.entry_hash,'hex'),t.payload_hash,to_char(t.decided_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')) END,'UTF8')
 FROM public.transfers t JOIN public.journal j ON j.transfer=t.id
 WHERE t.id=tid AND t.state='SETTLED_FINAL' AND j.debit=t.sender AND j.credit=t.receiver AND j.amount=t.amount
$$;

CREATE OR REPLACE FUNCTION ipn_journal_hash(prev bytea,seq bigint,t uuid,debit text,credit text,amount numeric)
RETURNS bytea LANGUAGE sql STABLE STRICT SET search_path=pg_catalog,pg_temp AS $f$
 SELECT sha256(convert_to('ELEPAY-IPN-JOURNAL-JAVA-V1','UTF8') || '\x00'::bytea || prev || int8send(seq) || uuid_send(t)
   || int4send(octet_length(convert_to(debit,'UTF8'))) || convert_to(debit,'UTF8')
   || int4send(octet_length(convert_to(credit,'UTF8'))) || convert_to(credit,'UTF8')
   || int4send(octet_length(convert_to(round(amount,4)::text,'UTF8'))) || convert_to(round(amount,4)::text,'UTF8')
   || int4send(octet_length(convert_to(public.ipn_text_setting('settlement_currency'),'UTF8')))
   || convert_to(public.ipn_text_setting('settlement_currency'),'UTF8'))
$f$;

CREATE OR REPLACE FUNCTION ipn_journal_hash(shard smallint,prev bytea,seq bigint,t uuid,debit text,credit text,amount numeric)
RETURNS bytea LANGUAGE sql STABLE STRICT SET search_path=pg_catalog,pg_temp AS $f$
 SELECT CASE WHEN shard=0 THEN public.ipn_journal_hash(prev,seq,t,debit,credit,amount)
  ELSE sha256(convert_to('ELEPAY-IPN-JOURNAL-JAVA-V2','UTF8') || '\x00'::bytea || int2send(shard) || prev || int8send(seq) || uuid_send(t)
   || int4send(octet_length(convert_to(debit,'UTF8'))) || convert_to(debit,'UTF8')
   || int4send(octet_length(convert_to(credit,'UTF8'))) || convert_to(credit,'UTF8')
   || int4send(octet_length(convert_to(round(amount,4)::text,'UTF8'))) || convert_to(round(amount,4)::text,'UTF8')
   || int4send(octet_length(convert_to(public.ipn_text_setting('settlement_currency'),'UTF8')))
   || convert_to(public.ipn_text_setting('settlement_currency'),'UTF8')) END
$f$;

CREATE OR REPLACE FUNCTION risk_evaluate(actor text) RETURNS integer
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
 INSERT INTO public.risk_cursor_v1 VALUES(actor,0) ON CONFLICT DO NOTHING;
 SELECT last_sequence INTO STRICT cursor_seq FROM public.risk_cursor_v1 WHERE participant=actor FOR UPDATE;
 SELECT * INTO ev FROM public.participant_event e WHERE e.recipient=actor AND e.sender=actor
 AND e.kind='TRANSFER_RESERVED' AND e.sequence>cursor_seq ORDER BY e.sequence LIMIT 1;
 IF NOT FOUND THEN RETURN -1; END IF;
 SELECT * INTO p FROM public.risk_policy_v1 WHERE participant=actor;
 IF NOT FOUND THEN
 p.participant:=actor;p.large_amount:=5000;p.burst_count:=50;p.repeat_count:=20;p.fanout_count:=10;
 p.minimum_available:=0;p.reserved_percent:=80;
 END IF;
 cfg:=to_jsonb(p);
 WITH sample AS MATERIALIZED (
 SELECT e.receiver,e.emitted_at FROM public.participant_event e
 WHERE e.recipient=actor AND e.sender=actor AND e.kind='TRANSFER_RESERVED'
 AND e.sequence<=ev.sequence AND e.emitted_at BETWEEN ev.emitted_at-interval '11 minutes' AND ev.emitted_at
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
 WHERE t.state='SETTLED_FINAL' AND t.decided_at BETWEEN ev.emitted_at-interval '15 minutes' AND ev.emitted_at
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

-- F. 1 customer review verification method function (review_verification_methods)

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
   IF method IS NULL OR NOT (method = ANY(string_to_array(public.ipn_text_setting('review_verification_methods'), ',')))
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
