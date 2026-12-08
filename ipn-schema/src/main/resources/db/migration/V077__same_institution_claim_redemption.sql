-- Same-institution redemption: no fabricated interbank transfer or journal entry.
-- Original reserved funds remain locked until independent verification of a committed local credit.
CREATE TABLE id_claim_local_dispatch(
 claim_id uuid PRIMARY KEY REFERENCES id_claim_holds(claim_id),
 attempt_id uuid NOT NULL UNIQUE REFERENCES id_claim_redemption_authorizations(attempt_id),
 dispatched_at timestamptz NOT NULL
);
CREATE TABLE id_claim_local_receipts(
 claim_id uuid PRIMARY KEY REFERENCES id_claim_local_dispatch(claim_id),
 attempt_id uuid NOT NULL UNIQUE REFERENCES id_claim_local_dispatch(attempt_id),
 receiver text NOT NULL,key_id text NOT NULL,
 reference uuid NOT NULL UNIQUE,posting_reference uuid NOT NULL,
 intent_digest text NOT NULL CHECK(intent_digest ~ '^[0-9a-f]{64}$'),
 account_digest text NOT NULL CHECK(account_digest ~ '^[0-9a-f]{64}$'),
 amount numeric(20,4) NOT NULL CHECK(amount>0),
 credited_at timestamptz NOT NULL,credited_at_exact text NOT NULL,
 signed_at timestamptz NOT NULL,signed_at_exact text NOT NULL,
 pq_signature bytea NOT NULL CHECK(octet_length(pq_signature)=3309),
 ec_signature bytea NOT NULL CHECK(octet_length(ec_signature) BETWEEN 8 AND 72),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 FOREIGN KEY(receiver,key_id) REFERENCES claim_credit_keys(receiver,key_id),
 UNIQUE(receiver,posting_reference),
 CHECK(credited_at<=signed_at AND signed_at<=recorded_at)
);
CREATE TABLE id_claim_local_releases(
 claim_id uuid PRIMARY KEY REFERENCES id_claim_local_receipts(claim_id),
 released_at timestamptz NOT NULL
);
REVOKE ALL ON id_claim_local_dispatch,id_claim_local_receipts,id_claim_local_releases FROM PUBLIC,ipn_app,ipn_gateway,ipn_authority,ipn_claim_intake;
GRANT SELECT ON id_claim_local_dispatch,id_claim_local_receipts,id_claim_local_releases TO ipn_recovery_reader;
CREATE TRIGGER claim_local_dispatch_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON id_claim_local_dispatch FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE TRIGGER claim_local_receipts_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON id_claim_local_receipts FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE TRIGGER claim_local_releases_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON id_claim_local_releases FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();

-- Shared cross-rail receipt identity lock. No reused posting or receipt across local and interbank paths.
CREATE FUNCTION claim_credit_reference_guard(actor text,posting uuid,rid uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE lock_id bigint;
BEGIN
 FOR lock_id IN SELECT DISTINCT k FROM unnest(ARRAY[hashtextextended('credit-posting:'||actor||':'||posting::text,770077),hashtextextended('credit-reference:'||rid::text,770077)]) k ORDER BY k
 LOOP PERFORM pg_advisory_xact_lock(lock_id); END LOOP;
 IF EXISTS(SELECT 1 FROM public.id_claim_local_receipts r WHERE r.reference=rid OR (r.receiver=actor AND r.posting_reference=posting))
 OR EXISTS(SELECT 1 FROM public.id_claim_credit_receipts r WHERE r.reference=rid OR (r.receiver=actor AND r.posting_reference=posting))
 THEN RAISE EXCEPTION 'credit posting or reference already used' USING ERRCODE='23505'; END IF;
END $$;
REVOKE ALL ON FUNCTION claim_credit_reference_guard(text,uuid,uuid) FROM PUBLIC;

CREATE FUNCTION ipn_claim_local_begin(aid uuid) RETURNS timestamptz
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE a public.id_claim_redemption_authorizations%ROWTYPE; h public.id_claim_holds%ROWTYPE; d public.id_claim_local_dispatch%ROWTYPE; stamp timestamptz; expiry timestamptz; cap numeric;
BEGIN
 IF NOT public.ipn_exclusive_service_role('ipn_app') THEN RAISE EXCEPTION 'exclusive clearing role required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 SELECT * INTO a FROM public.id_claim_redemption_authorizations WHERE attempt_id=aid;
 IF NOT FOUND THEN RAISE EXCEPTION 'local claim authorization absent' USING ERRCODE='P3501'; END IF;
 SELECT * INTO STRICT h FROM public.id_claim_holds WHERE claim_id=a.claim_id;
 IF a.receiver IS DISTINCT FROM h.sponsor THEN RAISE EXCEPTION 'not a same-institution claim' USING ERRCODE='P3402'; END IF;
 PERFORM public.gov_assert_open(h.sponsor,h.sponsor);
 PERFORM pg_advisory_xact_lock(hashtextextended('claim-hold:'||a.claim_id::text,730073));
 SELECT * INTO d FROM public.id_claim_local_dispatch WHERE claim_id=a.claim_id;
 IF FOUND THEN
  IF d.attempt_id<>aid THEN RAISE EXCEPTION 'claim already dispatched' USING ERRCODE='P3407'; END IF;
  RETURN d.dispatched_at;
 END IF;
 IF EXISTS(SELECT 1 FROM public.id_claim_expirations e WHERE e.claim_id=a.claim_id)
 OR EXISTS(SELECT 1 FROM public.id_claim_conversions x WHERE x.claim_id=a.claim_id)
 THEN RAISE EXCEPTION 'claim no longer redeemable' USING ERRCODE='P3407'; END IF;
 SELECT per_transfer INTO cap FROM public.participants WHERE id=h.sponsor AND status='ACTIVE' FOR SHARE;
 IF NOT FOUND OR EXISTS(SELECT 1 FROM public.participant_lifecycle WHERE participant=h.sponsor) OR h.amount>cap
 THEN RAISE EXCEPTION 'participant unavailable or limit exceeded' USING ERRCODE='P3404'; END IF;
 SELECT expires_at INTO STRICT expiry FROM public.id_claim_intents WHERE claim_id=a.claim_id AND intent_digest=a.intent_digest AND amount=h.amount AND sponsor=h.sponsor;
 stamp:=clock_timestamp();
 IF a.authorized_at>stamp OR stamp>=least(a.usable_until,expiry) THEN RAISE EXCEPTION 'redemption expired' USING ERRCODE='P3503'; END IF;
 PERFORM 1 FROM public.claim_payout_keys rk
 JOIN public.participant_signing_keys k ON k.participant=rk.receiver AND k.key_id=rk.key_id
 JOIN public.claim_ivsp_keys v ON v.provider=a.provider AND v.key_id=a.provider_key
 WHERE rk.receiver=a.receiver AND rk.key_id=a.receiver_key AND rk.disabled_at IS NULL AND k.revoked_at IS NULL AND v.revoked_at IS NULL
 AND stamp>=greatest(k.valid_from,v.valid_from) AND stamp<least(k.valid_until,v.valid_until)
 AND stamp<a.identity_issued::timestamptz+public.ipn_setting('claim_redemption_max_age_seconds')*interval '1 second'
 AND stamp<a.ownership_issued::timestamptz+public.ipn_setting('claim_redemption_max_age_seconds')*interval '1 second'
 FOR SHARE OF rk,k,v;
 IF NOT FOUND THEN RAISE EXCEPTION 'redemption credentials unavailable' USING ERRCODE='P3503'; END IF;
 PERFORM 1 FROM public.position_stripes WHERE participant=h.sponsor AND stripe=h.stripe AND reserved>=h.amount FOR NO KEY UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'claim reserved funds absent' USING ERRCODE='P3408'; END IF;
 stamp:=clock_timestamp();
 IF stamp>=least(a.usable_until,expiry) THEN RAISE EXCEPTION 'redemption expired' USING ERRCODE='P3503'; END IF;
 INSERT INTO public.id_claim_local_dispatch VALUES(a.claim_id,aid,stamp);
 RETURN stamp;
END $$;
REVOKE ALL ON FUNCTION ipn_claim_local_begin(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ipn_claim_local_begin(uuid) TO ipn_app;

CREATE FUNCTION claim_local_credit_context(cid uuid,aid uuid,actor text,kid text)
RETURNS TABLE(intent_digest text,account_digest text,amount numeric,dispatched_at timestamptz,
 ml_dsa bytea,ecdsa bytea,valid_from timestamptz,valid_until timestamptz,attestation text,checked_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE stamp timestamptz;
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 PERFORM pg_advisory_xact_lock_shared(140014,1);
 IF pg_is_in_recovery() OR NOT EXISTS(SELECT 1 FROM public.recovery_state WHERE singleton AND NOT recovering)
 THEN RAISE EXCEPTION 'recovery fence active' USING ERRCODE='P3001'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('claim-hold:'||cid::text,730073));
 stamp:=clock_timestamp();
 RETURN QUERY SELECT a.intent_digest,a.account_digest,h.amount,d.dispatched_at,k.ml_dsa,k.ecdsa,k.valid_from,k.valid_until,at.attestation,stamp
 FROM public.id_claim_local_dispatch d
 JOIN public.id_claim_redemption_authorizations a ON a.attempt_id=d.attempt_id AND a.claim_id=d.claim_id
 JOIN public.id_claim_holds h ON h.claim_id=d.claim_id AND h.sponsor=a.receiver
 JOIN public.claim_credit_keys ck ON ck.receiver=actor AND ck.key_id=kid
 JOIN public.participant_signing_keys k ON k.participant=ck.receiver AND k.key_id=ck.key_id
 JOIN public.participant_key_attestations at ON at.participant=k.participant AND at.key_id=k.key_id
 WHERE d.claim_id=cid AND d.attempt_id=aid AND h.sponsor=actor AND ck.disabled_at IS NULL AND k.revoked_at IS NULL
 AND stamp>=k.valid_from AND stamp<k.valid_until
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_expirations e WHERE e.claim_id=cid)
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_conversions x WHERE x.claim_id=cid)
 FOR SHARE OF ck,k,at;
END $$;
REVOKE ALL ON FUNCTION claim_local_credit_context(uuid,uuid,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_local_credit_context(uuid,uuid,text,text) TO ipn_authority;

CREATE FUNCTION claim_local_credit_record(cid uuid,aid uuid,actor text,kid text,rid uuid,posting uuid,digest text,account_hash text,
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
 IF ct<ctx.dispatched_at OR ct>st OR st>ctx.checked_at OR st<ctx.checked_at-interval '30 seconds'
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
REVOKE ALL ON FUNCTION claim_local_credit_record(uuid,uuid,text,text,uuid,uuid,text,text,numeric,text,text,bytea,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_local_credit_record(uuid,uuid,text,text,uuid,uuid,text,text,numeric,text,text,bytea,bytea) TO ipn_authority;

-- No net interbank movement; only remove the encumbrance on the original sponsor's original stripe.
-- No expiry release or retry can return these funds independently after local dispatch.
CREATE FUNCTION ipn_claim_local_finish(cid uuid) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE h public.id_claim_holds%ROWTYPE; d public.id_claim_local_dispatch%ROWTYPE; r public.id_claim_local_receipts%ROWTYPE; a public.id_claim_redemption_authorizations%ROWTYPE;
BEGIN
 IF NOT public.ipn_exclusive_service_role('ipn_app') THEN RAISE EXCEPTION 'exclusive clearing role required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 SELECT * INTO h FROM public.id_claim_holds WHERE claim_id=cid;
 IF NOT FOUND THEN RAISE EXCEPTION 'claim absent' USING ERRCODE='P3501'; END IF;
 PERFORM public.gov_assert_open(h.sponsor,h.sponsor);
 PERFORM pg_advisory_xact_lock(hashtextextended('claim-hold:'||cid::text,730073));
 IF EXISTS(SELECT 1 FROM public.id_claim_local_releases WHERE claim_id=cid) THEN RETURN 'LOCAL_COMPLETED'; END IF;
 SELECT * INTO r FROM public.id_claim_local_receipts WHERE claim_id=cid;
 IF NOT FOUND THEN RAISE EXCEPTION 'verified local credit required' USING ERRCODE='P3501'; END IF;
 SELECT * INTO STRICT d FROM public.id_claim_local_dispatch WHERE claim_id=cid;
 SELECT * INTO STRICT a FROM public.id_claim_redemption_authorizations WHERE attempt_id=d.attempt_id AND claim_id=cid;
 IF r.attempt_id IS DISTINCT FROM d.attempt_id OR r.receiver IS DISTINCT FROM h.sponsor OR a.receiver IS DISTINCT FROM h.sponsor
 OR r.intent_digest IS DISTINCT FROM a.intent_digest OR r.account_digest IS DISTINCT FROM a.account_digest OR r.amount IS DISTINCT FROM h.amount
 OR r.credited_at<d.dispatched_at OR r.recorded_at>clock_timestamp()
 OR EXISTS(SELECT 1 FROM public.id_claim_expirations WHERE claim_id=cid)
 OR EXISTS(SELECT 1 FROM public.id_claim_conversions WHERE claim_id=cid)
 THEN RAISE EXCEPTION 'local release terms mismatch' USING ERRCODE='P3402'; END IF;
 UPDATE public.position_stripes SET reserved=reserved-h.amount,available=available+h.amount
 WHERE participant=h.sponsor AND stripe=h.stripe AND reserved>=h.amount;
 IF NOT FOUND THEN RAISE EXCEPTION 'claim reserved funds absent' USING ERRCODE='P3408'; END IF;
 INSERT INTO public.id_claim_local_releases VALUES(cid,clock_timestamp());
 RETURN 'LOCAL_COMPLETED';
END $$;
REVOKE ALL ON FUNCTION ipn_claim_local_finish(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ipn_claim_local_finish(uuid) TO ipn_app;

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
 SELECT * INTO a FROM public.id_claim_funding_authorizations WHERE claim_id=cid;
 IF NOT FOUND OR a.sponsor IS DISTINCT FROM i.sponsor OR a.intent_digest IS DISTINCT FROM i.intent_digest
 THEN RAISE EXCEPTION 'independent funding authorization required' USING ERRCODE='P3501'; END IF;
 SELECT per_transfer INTO cap FROM public.participants WHERE id=i.sponsor AND status='ACTIVE' FOR SHARE;
 IF NOT FOUND OR EXISTS(SELECT 1 FROM public.participant_lifecycle WHERE participant=i.sponsor)
 THEN RAISE EXCEPTION 'participant unavailable' USING ERRCODE='P3404'; END IF;
 IF i.amount>cap THEN RAISE EXCEPTION 'per-transfer limit exceeded' USING ERRCODE='P3405'; END IF;
 stamp:=clock_timestamp();
 IF i.expires_at<=stamp OR a.signed_at>stamp OR a.verified_at>stamp OR a.verified_at<a.signed_at OR
    a.signed_at<stamp-interval '30 seconds'
 THEN RAISE EXCEPTION 'expired funding authorization' USING ERRCODE='P3503'; END IF;
 -- Recheck current credentials and hold locks through commit, including against revocation.
 PERFORM 1 FROM public.participant_signing_keys k JOIN public.participant_certificates c ON c.participant=k.participant
 JOIN public.participant_key_attestations t ON t.participant=k.participant AND t.key_id=k.key_id
 WHERE k.participant=i.sponsor AND k.key_id=a.key_id AND c.fingerprint=a.cert_fingerprint
 AND k.revoked_at IS NULL AND c.revoked_at IS NULL
 AND a.signed_at>=greatest(k.valid_from,c.valid_from) AND stamp<least(k.valid_until,c.valid_until)
 FOR SHARE OF k,c,t;
 IF NOT FOUND THEN RAISE EXCEPTION 'funding credential unavailable' USING ERRCODE='P3503'; END IF;
 slot:=public.position_take(i.sponsor,cid,i.amount);
 -- Check again after potentially waiting for the stripe, not just at entry.
 stamp:=clock_timestamp();
 IF i.expires_at<=stamp OR a.signed_at<stamp-interval '30 seconds' OR NOT EXISTS(
  SELECT 1 FROM public.participant_signing_keys k JOIN public.participant_certificates c ON c.participant=k.participant
  WHERE k.participant=i.sponsor AND k.key_id=a.key_id AND c.fingerprint=a.cert_fingerprint AND stamp<least(k.valid_until,c.valid_until))
 THEN RAISE EXCEPTION 'expired funding authorization' USING ERRCODE='P3503'; END IF;
 INSERT INTO public.id_claim_holds(claim_id,sponsor,amount,stripe,reserved_at) VALUES(cid,i.sponsor,i.amount,slot,stamp);
 PERFORM public.charge_admission_quota(i.sponsor,(stamp AT TIME ZONE 'Africa/Accra')::date,slot,i.amount);
 IF clock_timestamp()>=i.expires_at OR clock_timestamp()>a.signed_at+interval '30 seconds' THEN
  RAISE EXCEPTION 'expired funding authorization' USING ERRCODE='P3503'; END IF;
 RETURN 'RESERVED';
END $$;
REVOKE ALL ON FUNCTION ipn_claim_reserve(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ipn_claim_reserve(uuid) TO ipn_app;

-- Expiry can return an unspent hold only to its original sponsor. No destination parameter.
-- No claim can be paid yet: redemption will have to share this same lock and terminal-state fence.
CREATE OR REPLACE FUNCTION ipn_claim_expire(cid uuid) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE h public.id_claim_holds%ROWTYPE; expiry timestamptz; stamp timestamptz;
BEGIN
 IF NOT public.ipn_exclusive_service_role('ipn_app') THEN RAISE EXCEPTION 'exclusive clearing role required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 SELECT * INTO h FROM public.id_claim_holds WHERE claim_id=cid;
 IF NOT FOUND THEN RAISE EXCEPTION 'claim hold unavailable' USING ERRCODE='P3501'; END IF;
 PERFORM public.gov_assert_open(h.sponsor,h.sponsor);
 PERFORM pg_advisory_xact_lock(hashtextextended('claim-hold:'||cid::text,730073));
 IF EXISTS(SELECT 1 FROM public.id_claim_local_releases WHERE claim_id=cid) THEN RETURN 'LOCAL_COMPLETED'; END IF;
 IF EXISTS(SELECT 1 FROM public.id_claim_local_dispatch WHERE claim_id=cid) THEN RETURN 'LOCAL_PENDING'; END IF;
 IF EXISTS(SELECT 1 FROM public.id_claim_conversions WHERE claim_id=cid) THEN RETURN 'CONVERTED'; END IF;
 IF EXISTS(SELECT 1 FROM public.id_claim_expirations WHERE claim_id=cid) THEN RETURN 'EXPIRED'; END IF;
 SELECT expires_at INTO STRICT expiry FROM public.id_claim_intents WHERE claim_id=cid;
 stamp:=clock_timestamp();
 IF stamp<expiry THEN RAISE EXCEPTION 'claim not expired' USING ERRCODE='P3407'; END IF;
 UPDATE public.position_stripes SET reserved=reserved-h.amount,available=available+h.amount
 WHERE participant=h.sponsor AND stripe=h.stripe AND reserved>=h.amount;
 IF NOT FOUND THEN RAISE EXCEPTION 'expected reserved funds absent' USING ERRCODE='P3408'; END IF;
 INSERT INTO public.id_claim_expirations VALUES(cid,stamp);
 -- Gross admission quota is not refunded.
 RETURN 'EXPIRED';
END $$;
REVOKE ALL ON FUNCTION ipn_claim_expire(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ipn_claim_expire(uuid) TO ipn_app;



CREATE OR REPLACE FUNCTION claim_redemption_context(cid uuid,receiver_id text,rkid text,provider_id text,pkid text)
RETURNS TABLE(platform text,platform_reference uuid,sponsor text,identity_key_version integer,identity_tag text,
 amount numeric,purpose text,expires_at timestamptz,intent_digest text,
 receiver_pq bytea,receiver_ec bytea,receiver_from timestamptz,receiver_until timestamptz,receiver_attestation text,
 provider_pq bytea,provider_ec bytea,provider_from timestamptz,provider_until timestamptz,provider_attestation text,
 checked_at timestamptz,max_age_seconds integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE debtor text; stamp timestamptz;
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 SELECT h.sponsor INTO debtor FROM public.id_claim_holds h WHERE h.claim_id=cid;
 IF NOT FOUND THEN RETURN; END IF;
 PERFORM public.gov_assert_open(debtor,receiver_id);
 PERFORM pg_advisory_xact_lock(hashtextextended('claim-hold:'||cid::text,730073));
 PERFORM 1 FROM public.participants p WHERE p.id IN (debtor,receiver_id) ORDER BY p.id FOR SHARE;
 IF EXISTS(SELECT 1 FROM public.participants p WHERE p.id IN (debtor,receiver_id) AND p.status<>'ACTIVE')
 OR EXISTS(SELECT 1 FROM public.participant_lifecycle l WHERE l.participant IN (debtor,receiver_id))
 OR EXISTS(SELECT 1 FROM public.id_claim_expirations e WHERE e.claim_id=cid)
 OR EXISTS(SELECT 1 FROM public.id_claim_conversions x WHERE x.claim_id=cid)
 OR EXISTS(SELECT 1 FROM public.id_claim_local_dispatch x WHERE x.claim_id=cid) THEN RETURN; END IF;
 stamp:=clock_timestamp();
 RETURN QUERY SELECT i.platform,i.platform_reference,i.sponsor,i.identity_key_version,i.identity_tag,i.amount,i.purpose,i.expires_at,i.intent_digest,
 k.ml_dsa,k.ecdsa,k.valid_from,k.valid_until,at.attestation,v.ml_dsa,v.ecdsa,v.valid_from,v.valid_until,v.attestation,
 stamp,public.ipn_setting('claim_redemption_max_age_seconds')::integer
 FROM public.id_claim_intents i
 JOIN public.id_claim_holds h ON h.claim_id=i.claim_id AND h.sponsor=i.sponsor AND h.amount=i.amount
 JOIN public.claim_payout_keys rk ON rk.receiver=receiver_id AND rk.key_id=rkid
 JOIN public.participant_signing_keys k ON k.participant=rk.receiver AND k.key_id=rk.key_id
 JOIN public.participant_key_attestations at ON at.participant=k.participant AND at.key_id=k.key_id
 JOIN public.claim_ivsp_keys v ON v.provider=provider_id AND v.key_id=pkid
 WHERE i.claim_id=cid AND i.expires_at>stamp AND rk.disabled_at IS NULL AND k.revoked_at IS NULL AND v.revoked_at IS NULL
 AND stamp>=greatest(k.valid_from,v.valid_from) AND stamp<least(k.valid_until,v.valid_until)
 FOR SHARE OF rk,k,at,v;
END $$;
REVOKE ALL ON FUNCTION claim_redemption_context(uuid,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_redemption_context(uuid,text,text,text,text) TO ipn_authority;



CREATE OR REPLACE FUNCTION claim_conversion_slot(tid uuid,debtor text,creditor text,amt numeric,source_id uuid,op text,payee text) RETURNS smallint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE a public.id_claim_redemption_authorizations%ROWTYPE; h public.id_claim_holds%ROWTYPE; stamp timestamptz; expiry timestamptz;
BEGIN
 IF NOT public.ipn_exclusive_service_role('ipn_app') THEN RAISE EXCEPTION 'exclusive clearing role required' USING ERRCODE='42501'; END IF;
 SELECT * INTO a FROM public.id_claim_redemption_authorizations WHERE attempt_id=tid;
 IF NOT FOUND THEN
   IF coalesce(payee,'') LIKE 'LOCAL:C-%' THEN RAISE EXCEPTION 'claim account requires verified redemption' USING ERRCODE='P3501'; END IF;
   RETURN NULL;
 END IF;
 PERFORM public.gov_assert_open(debtor,creditor);
 PERFORM pg_advisory_xact_lock(hashtextextended('claim-hold:'||a.claim_id::text,730073));
 SELECT * INTO STRICT h FROM public.id_claim_holds WHERE claim_id=a.claim_id;
 SELECT expires_at INTO STRICT expiry FROM public.id_claim_intents WHERE claim_id=a.claim_id AND intent_digest=a.intent_digest;
 stamp:=clock_timestamp();
 IF op IS DISTINCT FROM 'pacs.008' OR debtor IS DISTINCT FROM h.sponsor OR creditor IS DISTINCT FROM a.receiver
 OR amt IS DISTINCT FROM h.amount OR payee IS NULL OR payee !~ '^LOCAL:C-[0-9a-f]{32}$'
 OR a.account_digest IS DISTINCT FROM public.claim_account_digest(creditor,payee)
 THEN RAISE EXCEPTION 'claim redemption payment terms mismatch' USING ERRCODE='P3402'; END IF;
 IF a.usable_until<=stamp OR expiry<=stamp OR a.authorized_at>stamp
 OR EXISTS(SELECT 1 FROM public.id_claim_expirations e WHERE e.claim_id=a.claim_id)
 OR EXISTS(SELECT 1 FROM public.id_claim_conversions x WHERE x.claim_id=a.claim_id)
 OR EXISTS(SELECT 1 FROM public.id_claim_local_dispatch x WHERE x.claim_id=a.claim_id)
 THEN RAISE EXCEPTION 'claim no longer redeemable' USING ERRCODE='P3407'; END IF;
 -- Revalidate key permissions and freshness under locks through commit. Independent authority
 -- already checked both hybrid signatures and pinned scheme attestations.
 PERFORM 1 FROM public.claim_payout_keys rk
 JOIN public.participant_signing_keys k ON k.participant=rk.receiver AND k.key_id=rk.key_id
 JOIN public.claim_ivsp_keys v ON v.provider=a.provider AND v.key_id=a.provider_key
 WHERE rk.receiver=a.receiver AND rk.key_id=a.receiver_key AND rk.disabled_at IS NULL
 AND k.revoked_at IS NULL AND v.revoked_at IS NULL
 AND stamp>=greatest(k.valid_from,v.valid_from) AND stamp<least(k.valid_until,v.valid_until)
 AND stamp< a.identity_issued::timestamptz+public.ipn_setting('claim_redemption_max_age_seconds')*interval '1 second'
 AND stamp< a.ownership_issued::timestamptz+public.ipn_setting('claim_redemption_max_age_seconds')*interval '1 second'
 FOR SHARE OF rk,k,v;
 IF NOT FOUND THEN RAISE EXCEPTION 'redemption credentials unavailable' USING ERRCODE='P3503'; END IF;
 -- Lock the existing hold stripe; no debit or new reservation, no second quota charge.
 PERFORM 1 FROM public.position_stripes WHERE participant=h.sponsor AND stripe=h.stripe AND reserved>=h.amount FOR NO KEY UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'claim reserved funds absent' USING ERRCODE='P3408'; END IF;
 stamp:=clock_timestamp();
 IF stamp>=least(a.usable_until,expiry) THEN RAISE EXCEPTION 'redemption expired' USING ERRCODE='P3503'; END IF;
 INSERT INTO public.id_claim_conversions VALUES(a.claim_id,tid,source_id,stamp);
 RETURN h.stripe;
END $$;
REVOKE ALL ON FUNCTION claim_conversion_slot(uuid,text,text,numeric,uuid,text,text) FROM PUBLIC;


CREATE OR REPLACE FUNCTION claim_hold_accounting()
RETURNS TABLE(sponsor text,stripe smallint,amount numeric,business_day date,open boolean,consistent boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT h.sponsor,h.stripe,h.amount,h.business_day,e.claim_id IS NULL AND x.claim_id IS NULL AND lr.claim_id IS NULL,
 (h.sponsor=i.sponsor AND h.amount=i.amount AND a.sponsor=i.sponsor AND a.intent_digest=i.intent_digest
 AND a.signed_at<=a.verified_at AND a.verified_at<=h.reserved_at AND h.reserved_at<i.expires_at
 AND h.reserved_at<=statement_timestamp() AND h.reserved_at<=a.signed_at+interval '30 seconds'
 AND (e.claim_id IS NULL OR (e.released_at>=i.expires_at AND e.released_at<=statement_timestamp()))
 AND (x.claim_id IS NULL OR (e.claim_id IS NULL AND x.attempt_id IS NOT NULL AND EXISTS(SELECT 1 FROM public.transfers t WHERE t.id=x.attempt_id AND t.sender=h.sponsor AND t.amount=h.amount AND t.stripe=h.stripe AND t.source_request=x.source_request)))
 AND (ld.claim_id IS NULL OR (e.claim_id IS NULL AND x.claim_id IS NULL AND EXISTS(SELECT 1 FROM public.id_claim_redemption_authorizations a2 WHERE a2.attempt_id=ld.attempt_id AND a2.claim_id=h.claim_id AND a2.receiver=h.sponsor AND ld.dispatched_at>=a2.authorized_at AND ld.dispatched_at<a2.usable_until AND ld.dispatched_at<i.expires_at)))
 AND (lr.claim_id IS NULL OR EXISTS(SELECT 1 FROM public.id_claim_local_receipts r WHERE r.claim_id=h.claim_id AND r.attempt_id=ld.attempt_id AND r.receiver=h.sponsor AND r.amount=h.amount AND r.recorded_at<=lr.released_at))
 AND (e.claim_id IS NOT NULL OR x.claim_id IS NOT NULL OR lr.claim_id IS NOT NULL OR EXISTS(SELECT 1 FROM public.position_stripes s WHERE s.participant=h.sponsor AND s.stripe=h.stripe)))
 FROM public.id_claim_holds h JOIN public.id_claim_intents i USING(claim_id)
 JOIN public.id_claim_funding_authorizations a USING(claim_id)
 LEFT JOIN public.id_claim_expirations e USING(claim_id)
 LEFT JOIN public.id_claim_conversions x USING(claim_id)
 LEFT JOIN public.id_claim_local_dispatch ld USING(claim_id)
 LEFT JOIN public.id_claim_local_releases lr USING(claim_id)
 WHERE public.ipn_exclusive_service_role('ipn_app') OR public.ipn_exclusive_service_role('ipn_recovery_reader')
$$;
REVOKE ALL ON FUNCTION claim_hold_accounting() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_hold_accounting() TO ipn_app,ipn_recovery_reader;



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
 IF ct<ctx.settled_at OR ct>st OR st>ctx.checked_at OR st<ctx.checked_at-interval '30 seconds'
 OR st<ctx.valid_from OR st>=ctx.valid_until
 THEN RAISE EXCEPTION 'credit evidence invalid or stale' USING ERRCODE='P3503'; END IF;
 SELECT * INTO prior FROM public.id_claim_credit_receipts WHERE claim_id=cid;
 IF FOUND THEN
  -- Freshly signed retries of the same customer posting are safe. A different posting or credit time is not.
  IF (prior.attempt_id,prior.receiver,prior.posting_reference,prior.intent_digest,prior.account_digest,prior.amount,
      prior.payment_digest,prior.journal_hash,prior.credited_at_exact)
  IS DISTINCT FROM (aid,actor,posting,digest,account_hash,amt,payment_hash,journal_entry_hash,credit_stamp)
  THEN RAISE EXCEPTION 'conflicting customer credit receipt' USING ERRCODE='23505'; END IF;
  RETURN prior.reference;
 END IF;
 PERFORM public.claim_credit_reference_guard(actor,posting,rid);
 -- Cross-claim posting uniqueness at the receiving institution. Reference reuse across any accepted receipt is denied.
 INSERT INTO public.id_claim_credit_receipts(claim_id,attempt_id,receiver,key_id,reference,posting_reference,intent_digest,account_digest,
 amount,payment_digest,journal_hash,credited_at,credited_at_exact,signed_at,signed_at_exact,pq_signature,ec_signature)
 VALUES(cid,aid,actor,kid,rid,posting,digest,account_hash,amt,payment_hash,journal_entry_hash,ct,credit_stamp,st,sign_stamp,pq,ec);
 RETURN rid;
END $$;
REVOKE ALL ON FUNCTION claim_credit_record(uuid,uuid,text,text,uuid,uuid,text,text,numeric,text,text,text,text,bytea,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_credit_record(uuid,uuid,text,text,uuid,uuid,text,text,numeric,text,text,text,text,bytea,bytea) TO ipn_authority;

-- Independent witness obtains historical evidence even after a key is revoked. All signatures rechecked.
CREATE FUNCTION witness_claim_local(cid uuid)
RETURNS TABLE(attempt_id uuid,receiver text,account_digest text,dispatched_at timestamptz,authorized_at timestamptz,usable_until timestamptz,
 identity_reference uuid,ownership_reference uuid,identity_issued text,ownership_issued text,
 identity_pq bytea,identity_ec bytea,ownership_pq bytea,ownership_ec bytea,
 provider text,provider_key text,provider_pq bytea,provider_ec bytea,provider_from timestamptz,provider_until timestamptz,provider_revoked timestamptz,provider_attestation text,
 receiver_key text,receiver_pq bytea,receiver_ec bytea,receiver_from timestamptz,receiver_until timestamptz,receiver_revoked timestamptz,receiver_attestation text,
 receipt_reference uuid,posting_reference uuid,receipt_attempt uuid,receipt_receiver text,receipt_intent text,receipt_account text,receipt_amount numeric,
 credited_at_exact text,signed_at_exact text,recorded_at timestamptz,receipt_pq bytea,receipt_ec bytea,credit_key text,
 credit_pq bytea,credit_ec bytea,credit_from timestamptz,credit_until timestamptz,credit_revoked timestamptz,credit_attestation text,released_at timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.witness_authorized() THEN RAISE EXCEPTION 'witness login required' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT d.attempt_id,a.receiver,a.account_digest,d.dispatched_at,a.authorized_at,a.usable_until,
 a.identity_reference,a.ownership_reference,a.identity_issued,a.ownership_issued,a.identity_pq,a.identity_ec,a.ownership_pq,a.ownership_ec,
 v.provider,v.key_id,v.ml_dsa,v.ecdsa,v.valid_from,v.valid_until,v.revoked_at,v.attestation,
 k.key_id,k.ml_dsa,k.ecdsa,k.valid_from,k.valid_until,least(k.revoked_at,rk.disabled_at),ka.attestation,
 r.reference,r.posting_reference,r.attempt_id,r.receiver,r.intent_digest,r.account_digest,r.amount,r.credited_at_exact,r.signed_at_exact,r.recorded_at,
 r.pq_signature,r.ec_signature,r.key_id,ck.ml_dsa,ck.ecdsa,ck.valid_from,ck.valid_until,least(ck.revoked_at,cp.disabled_at),ca.attestation,lr.released_at
 FROM public.id_claim_local_dispatch d
 LEFT JOIN public.id_claim_redemption_authorizations a ON a.attempt_id=d.attempt_id AND a.claim_id=d.claim_id
 LEFT JOIN public.claim_ivsp_keys v ON v.provider=a.provider AND v.key_id=a.provider_key
 LEFT JOIN public.claim_payout_keys rk ON rk.receiver=a.receiver AND rk.key_id=a.receiver_key
 LEFT JOIN public.participant_signing_keys k ON k.participant=rk.receiver AND k.key_id=rk.key_id
 LEFT JOIN public.participant_key_attestations ka ON ka.participant=k.participant AND ka.key_id=k.key_id
 LEFT JOIN public.id_claim_local_receipts r ON r.claim_id=d.claim_id
 LEFT JOIN public.claim_credit_keys cp ON cp.receiver=r.receiver AND cp.key_id=r.key_id
 LEFT JOIN public.participant_signing_keys ck ON ck.participant=cp.receiver AND ck.key_id=cp.key_id
 LEFT JOIN public.participant_key_attestations ca ON ca.participant=ck.participant AND ca.key_id=ck.key_id
 LEFT JOIN public.id_claim_local_releases lr ON lr.claim_id=d.claim_id
 WHERE d.claim_id=cid;
END $$;
REVOKE ALL ON FUNCTION witness_claim_local(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION witness_claim_local(uuid) TO ipn_witness;
