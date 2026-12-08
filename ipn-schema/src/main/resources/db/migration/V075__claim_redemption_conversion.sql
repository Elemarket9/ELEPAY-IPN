-- Convert an existing hold into the ordinary native interbank transfer. No new settlement primitive.
-- Requires synchronized deployment of clearing, witness, and updated schema.
CREATE TABLE id_claim_conversions(
 claim_id uuid PRIMARY KEY REFERENCES id_claim_holds(claim_id),
 attempt_id uuid NOT NULL UNIQUE REFERENCES id_claim_redemption_authorizations(attempt_id),
 source_request uuid NOT NULL,
 converted_at timestamptz NOT NULL,
 FOREIGN KEY(attempt_id) REFERENCES transfers(id) DEFERRABLE INITIALLY DEFERRED
);
REVOKE ALL ON id_claim_conversions FROM PUBLIC,ipn_app,ipn_authority,ipn_claim_intake,ipn_gateway;
GRANT SELECT ON id_claim_conversions TO ipn_recovery_reader;
CREATE TRIGGER claim_conversion_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON id_claim_conversions
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();

-- Receiver issues a random 128-bit opaque account token, not a number or hash of a real account.
-- Signed payment creditor account must be LOCAL:C-<32 lowercase hex>, and the two ownership proofs
-- must bind its network- and receiver-specific digest. Never treat the token as a credential.
CREATE FUNCTION claim_account_digest(actor text,account text) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT encode(sha256(convert_to(
 (CASE WHEN public.ipn_network_id() IS NULL THEN 'ELEPAY-IPN-CLAIM-ACCOUNT-V1'
 ELSE 'ELEPAY-IPN-CLAIM-ACCOUNT-PRODUCTION-V2:'||public.ipn_network_id() END)
 ||chr(10)||actor||chr(10)||account,'UTF8')),'hex')
$$;
REVOKE ALL ON FUNCTION claim_account_digest(text,text) FROM PUBLIC;

CREATE FUNCTION claim_conversion_slot(tid uuid,debtor text,creditor text,amt numeric,source_id uuid,op text,payee text) RETURNS smallint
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

-- Prevent another insertion path from treating a claim UETR or claim account as an ordinary payment.
-- Check the exact independently authorized signed credit and immutable link, not a session variable.
CREATE FUNCTION claim_transfer_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE a public.id_claim_redemption_authorizations%ROWTYPE; x public.id_claim_conversions%ROWTYPE; h public.id_claim_holds%ROWTYPE; terms jsonb;
BEGIN
 SELECT * INTO a FROM public.id_claim_redemption_authorizations WHERE attempt_id=NEW.id;
 SELECT f.terms INTO terms FROM public.financial_authorizations f WHERE f.participant=NEW.sender AND f.request_id=NEW.source_request;
 IF a.attempt_id IS NULL THEN
   IF coalesce(terms->>'payee','') LIKE 'LOCAL:C-%' THEN RAISE EXCEPTION 'unbound claim account' USING ERRCODE='P3501'; END IF;
   RETURN NEW;
 END IF;
 SELECT * INTO x FROM public.id_claim_conversions WHERE attempt_id=NEW.id AND claim_id=a.claim_id;
 SELECT * INTO h FROM public.id_claim_holds WHERE claim_id=a.claim_id;
 IF x.claim_id IS NULL OR x.source_request IS DISTINCT FROM NEW.source_request OR NEW.sender IS DISTINCT FROM h.sponsor
 OR NEW.receiver IS DISTINCT FROM a.receiver OR NEW.amount IS DISTINCT FROM h.amount OR NEW.stripe IS DISTINCT FROM h.stripe
 OR terms->>'operation' IS DISTINCT FROM 'pacs.008' OR terms->>'payee' IS NULL
 OR a.account_digest IS DISTINCT FROM public.claim_account_digest(NEW.receiver,terms->>'payee')
 THEN RAISE EXCEPTION 'unbound claim transfer' USING ERRCODE='P3501'; END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION claim_transfer_guard() FROM PUBLIC;
CREATE TRIGGER ab_claim_transfer_guard BEFORE INSERT ON transfers FOR EACH ROW EXECUTE FUNCTION claim_transfer_guard();

CREATE OR REPLACE FUNCTION enforce_admission_quota() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM public.id_claim_conversions WHERE attempt_id=NEW.id) THEN
   PERFORM public.charge_admission_quota(NEW.sender,NEW.admission_day,NEW.stripe,NEW.amount);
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
 taken:=public.claim_conversion_slot(p_id,p_sender,p_receiver,p_amount,p_source,v->>'operation',v->>'payee');
 IF taken IS NULL THEN taken:=public.position_take(p_sender,p_id,p_amount); END IF;
 INSERT INTO public.transfers(id,sender,receiver,amount,payload_hash,source_request,stripe)
 VALUES (p_id,p_sender,p_receiver,p_amount,p_payload_hash,p_source,taken) ON CONFLICT (id) DO NOTHING;
 IF NOT FOUND THEN   -- a concurrent identical reservation won: give the funds back on the stripe this call still holds
   IF EXISTS(SELECT 1 FROM public.id_claim_conversions WHERE attempt_id=p_id) THEN
     RAISE EXCEPTION 'claim transfer identity conflict' USING ERRCODE='P3402'; END IF;
   UPDATE public.position_stripes SET available=available+p_amount,reserved=reserved-p_amount WHERE participant=p_sender AND stripe=taken;
   IF NOT EXISTS(SELECT 1 FROM public.transfers t WHERE t.id=p_id AND t.sender=p_sender
      AND t.receiver=p_receiver AND t.amount=p_amount AND t.payload_hash=p_payload_hash AND t.source_request=p_source)
   THEN RAISE EXCEPTION 'transfer identity conflict' USING ERRCODE='P3402'; END IF;
   RETURN;
 END IF;
 RETURN QUERY SELECT t.id,t.sender,t.receiver,t.amount,t.state FROM public.transfers t WHERE t.id=p_id;
END;
$f$;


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
 OR EXISTS(SELECT 1 FROM public.id_claim_conversions x WHERE x.claim_id=cid) THEN RETURN; END IF;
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


CREATE OR REPLACE FUNCTION claim_hold_accounting()
RETURNS TABLE(sponsor text,stripe smallint,amount numeric,business_day date,open boolean,consistent boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT h.sponsor,h.stripe,h.amount,h.business_day,e.claim_id IS NULL AND x.claim_id IS NULL,
 (h.sponsor=i.sponsor AND h.amount=i.amount AND a.sponsor=i.sponsor AND a.intent_digest=i.intent_digest
 AND a.signed_at<=a.verified_at AND a.verified_at<=h.reserved_at AND h.reserved_at<i.expires_at
 AND h.reserved_at<=statement_timestamp() AND h.reserved_at<=a.signed_at+interval '30 seconds'
 AND (e.claim_id IS NULL OR (e.released_at>=i.expires_at AND e.released_at<=statement_timestamp()))
 AND (x.claim_id IS NULL OR (e.claim_id IS NULL AND x.attempt_id IS NOT NULL AND EXISTS(SELECT 1 FROM public.transfers t WHERE t.id=x.attempt_id AND t.sender=h.sponsor AND t.amount=h.amount AND t.stripe=h.stripe AND t.source_request=x.source_request)))
 AND (e.claim_id IS NOT NULL OR x.claim_id IS NOT NULL OR EXISTS(SELECT 1 FROM public.position_stripes s WHERE s.participant=h.sponsor AND s.stripe=h.stripe)))
 FROM public.id_claim_holds h JOIN public.id_claim_intents i USING(claim_id)
 JOIN public.id_claim_funding_authorizations a USING(claim_id)
 LEFT JOIN public.id_claim_expirations e USING(claim_id)
 LEFT JOIN public.id_claim_conversions x USING(claim_id)
 WHERE public.ipn_exclusive_service_role('ipn_app') OR public.ipn_exclusive_service_role('ipn_recovery_reader')
$$;
REVOKE ALL ON FUNCTION claim_hold_accounting() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_hold_accounting() TO ipn_app,ipn_recovery_reader;


CREATE FUNCTION claim_converted_transfers() RETURNS TABLE(transfer uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT attempt_id FROM public.id_claim_conversions
 WHERE public.ipn_exclusive_service_role('ipn_app') OR public.ipn_exclusive_service_role('ipn_recovery_reader')
$$;
REVOKE ALL ON FUNCTION claim_converted_transfers() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_converted_transfers() TO ipn_app,ipn_recovery_reader;

-- The outside witness receives exact signed proof material, not a boolean from the core.
CREATE FUNCTION witness_claim_conversion(cid uuid)
RETURNS TABLE(attempt_id uuid,receiver text,account_digest text,converted_at timestamptz,authorized_at timestamptz,usable_until timestamptz,
 identity_reference uuid,ownership_reference uuid,identity_issued text,ownership_issued text,
 identity_pq bytea,identity_ec bytea,ownership_pq bytea,ownership_ec bytea,
 provider text,provider_key text,provider_pq bytea,provider_ec bytea,provider_from timestamptz,provider_until timestamptz,provider_revoked timestamptz,provider_attestation text,
 receiver_key text,receiver_pq bytea,receiver_ec bytea,receiver_from timestamptz,receiver_until timestamptz,receiver_revoked timestamptz,receiver_attestation text,
 payment_sender text,payment_receiver text,payment_amount numeric,payment_stripe smallint,hold_stripe smallint,
 source_request uuid,payment_key text,payment_signed text,payment_body bytea,payment_pq bytea,payment_ec bytea,
 sender_pq bytea,sender_ec bytea,sender_from timestamptz,sender_until timestamptz,sender_revoked timestamptz,sender_attestation text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.witness_authorized() THEN RAISE EXCEPTION 'witness login required' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT x.attempt_id,a.receiver,a.account_digest,x.converted_at,a.authorized_at,a.usable_until,
 a.identity_reference,a.ownership_reference,a.identity_issued,a.ownership_issued,a.identity_pq,a.identity_ec,a.ownership_pq,a.ownership_ec,
 v.provider,v.key_id,v.ml_dsa,v.ecdsa,v.valid_from,v.valid_until,v.revoked_at,v.attestation,
 k.key_id,k.ml_dsa,k.ecdsa,k.valid_from,k.valid_until,least(k.revoked_at,rk.disabled_at),ka.attestation,
 t.sender,t.receiver,t.amount,t.stripe,h.stripe,x.source_request,ar.key_id,ar.signed_at_exact,b.body,b.pq_signature,b.ec_signature,
 sk.ml_dsa,sk.ecdsa,greatest(sk.valid_from,cert.valid_from),least(sk.valid_until,cert.valid_until),least(sk.revoked_at,cert.revoked_at),sa.attestation
 FROM public.id_claim_conversions x
 LEFT JOIN public.id_claim_redemption_authorizations a ON a.attempt_id=x.attempt_id AND a.claim_id=x.claim_id
 LEFT JOIN public.id_claim_holds h ON h.claim_id=x.claim_id
 LEFT JOIN public.claim_ivsp_keys v ON v.provider=a.provider AND v.key_id=a.provider_key
 LEFT JOIN public.claim_payout_keys rk ON rk.receiver=a.receiver AND rk.key_id=a.receiver_key
 LEFT JOIN public.participant_signing_keys k ON k.participant=rk.receiver AND k.key_id=rk.key_id
 LEFT JOIN public.participant_key_attestations ka ON ka.participant=k.participant AND ka.key_id=k.key_id
 LEFT JOIN public.transfers t ON t.id=x.attempt_id AND t.source_request=x.source_request
 LEFT JOIN public.authenticated_requests ar ON ar.participant=t.sender AND ar.request_id=t.source_request AND ar.operation='pacs.008'
 LEFT JOIN public.ingress_inbox b ON b.participant=ar.participant AND b.request_id=ar.request_id
 LEFT JOIN public.participant_signing_keys sk ON sk.participant=ar.participant AND sk.key_id=ar.key_id
 LEFT JOIN public.participant_certificates cert ON cert.fingerprint=ar.cert_fingerprint AND cert.participant=ar.participant
 LEFT JOIN public.participant_key_attestations sa ON sa.participant=sk.participant AND sa.key_id=sk.key_id
 WHERE x.claim_id=cid;
END $$;
REVOKE ALL ON FUNCTION witness_claim_conversion(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION witness_claim_conversion(uuid) TO ipn_witness;
