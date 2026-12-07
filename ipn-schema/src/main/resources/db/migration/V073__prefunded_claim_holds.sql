-- Claim holds share the existing prefunded striped balance. No redemption or dispatch authority.
-- Deploy updated core reconciliation and outside witness before invoking the new reserve function.
CREATE FUNCTION charge_admission_quota(actor text,day date,slot smallint,value numeric) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE cap numeric; n integer; k integer; used numeric; remaining numeric; share numeric;
BEGIN
 SELECT daily_limit,position_stripes INTO STRICT cap,n FROM public.participants WHERE id=actor FOR SHARE;
 IF value > cap THEN RAISE EXCEPTION 'daily admission limit exceeded' USING ERRCODE='P1001'; END IF;
 IF NOT EXISTS(SELECT 1 FROM public.participant_daily_usage WHERE participant=actor AND business_day=day) THEN
   INSERT INTO public.participant_daily_usage(participant,business_day,stripe,admitted,allowance)
   SELECT actor,day,s,0,CASE WHEN s=0 THEN cap-trunc(cap/n,4)*(n-1) ELSE trunc(cap/n,4) END
   FROM generate_series(0,n-1) s ON CONFLICT DO NOTHING;
 END IF;
 -- As in position_take: a failed conditional UPDATE keeps its row lock unless its subtransaction is rolled back.
 BEGIN
   UPDATE public.participant_daily_usage SET admitted=admitted+value
   WHERE participant=actor AND business_day=day AND stripe=slot AND admitted+value<=allowance;
   IF NOT FOUND THEN RAISE EXCEPTION 'allowance short' USING ERRCODE='P1099'; END IF;
   RETURN;
 EXCEPTION WHEN SQLSTATE 'P1099' THEN NULL;
 END;
 -- Rebalance the day's headroom: every row of this sender and day, locked in ascending stripe order.
 INSERT INTO public.participant_daily_usage(participant,business_day,stripe,admitted,allowance)
 VALUES(actor,day,slot,0,0) ON CONFLICT DO NOTHING;
 PERFORM 1 FROM public.participant_daily_usage WHERE participant=actor AND business_day=day ORDER BY stripe FOR UPDATE;
 SELECT count(*),sum(admitted) INTO k,used FROM public.participant_daily_usage WHERE participant=actor AND business_day=day;
 remaining:=cap-used-value;
 IF remaining < 0 THEN RAISE EXCEPTION 'daily admission limit exceeded' USING ERRCODE='P1001'; END IF;
 share:=trunc(remaining/k,4);
 UPDATE public.participant_daily_usage
 SET allowance=admitted+share+CASE WHEN stripe=slot THEN value+(remaining-share*k) ELSE 0 END,
     admitted=admitted+CASE WHEN stripe=slot THEN value ELSE 0 END
 WHERE participant=actor AND business_day=day;
 RETURN;
END;
$$;
REVOKE ALL ON FUNCTION charge_admission_quota(text,date,smallint,numeric) FROM PUBLIC;


CREATE OR REPLACE FUNCTION enforce_admission_quota() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM public.charge_admission_quota(NEW.sender,NEW.admission_day,NEW.stripe,NEW.amount);
 RETURN NEW;
END $$;

CREATE TABLE id_claim_holds(
 claim_id uuid PRIMARY KEY REFERENCES id_claim_funding_authorizations(claim_id),
 sponsor text NOT NULL REFERENCES participants(id),
 amount numeric(20,4) NOT NULL CHECK(amount>0),
 stripe smallint NOT NULL CHECK(stripe BETWEEN 0 AND 63),
 reserved_at timestamptz NOT NULL,
 business_day date GENERATED ALWAYS AS ((reserved_at AT TIME ZONE 'Africa/Accra')::date) STORED
);
CREATE INDEX id_claim_holds_sponsor ON id_claim_holds(sponsor,stripe);
CREATE TABLE id_claim_expirations(
 claim_id uuid PRIMARY KEY REFERENCES id_claim_holds(claim_id),
 released_at timestamptz NOT NULL
);
REVOKE ALL ON id_claim_holds,id_claim_expirations FROM PUBLIC,ipn_app,ipn_authority,ipn_claim_intake,ipn_gateway;
GRANT SELECT ON id_claim_holds,id_claim_expirations TO ipn_recovery_reader;
CREATE TRIGGER id_claim_holds_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON id_claim_holds
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE TRIGGER id_claim_expirations_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON id_claim_expirations
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();

-- Shared claim lock, same financial gates and balance primitives as ordinary transfers.
-- Core receives only a claim identifier; sponsor, amount, credentials and expiry come from independent evidence.
CREATE FUNCTION ipn_claim_reserve(cid uuid) RETURNS text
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
CREATE FUNCTION ipn_claim_expire(cid uuid) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE h public.id_claim_holds%ROWTYPE; expiry timestamptz; stamp timestamptz;
BEGIN
 IF NOT public.ipn_exclusive_service_role('ipn_app') THEN RAISE EXCEPTION 'exclusive clearing role required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 SELECT * INTO h FROM public.id_claim_holds WHERE claim_id=cid;
 IF NOT FOUND THEN RAISE EXCEPTION 'claim hold unavailable' USING ERRCODE='P3501'; END IF;
 PERFORM public.gov_assert_open(h.sponsor,h.sponsor);
 PERFORM pg_advisory_xact_lock(hashtextextended('claim-hold:'||cid::text,730073));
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

-- Narrow accounting projection; no Ghana Card tag or signature material is given to core reconciliation.
CREATE FUNCTION claim_hold_accounting()
RETURNS TABLE(sponsor text,stripe smallint,amount numeric,business_day date,open boolean,consistent boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT h.sponsor,h.stripe,h.amount,h.business_day,e.claim_id IS NULL,
 (h.sponsor=i.sponsor AND h.amount=i.amount AND a.sponsor=i.sponsor AND a.intent_digest=i.intent_digest
 AND a.signed_at<=a.verified_at AND a.verified_at<=h.reserved_at AND h.reserved_at<i.expires_at
 AND h.reserved_at<=statement_timestamp() AND h.reserved_at<=a.signed_at+interval '30 seconds'
 AND (e.claim_id IS NULL OR (e.released_at>=i.expires_at AND e.released_at<=statement_timestamp()))
 AND (e.claim_id IS NOT NULL OR EXISTS(SELECT 1 FROM public.position_stripes s WHERE s.participant=h.sponsor AND s.stripe=h.stripe)))
 FROM public.id_claim_holds h JOIN public.id_claim_intents i USING(claim_id)
 JOIN public.id_claim_funding_authorizations a USING(claim_id)
 LEFT JOIN public.id_claim_expirations e USING(claim_id)
 WHERE public.ipn_exclusive_service_role('ipn_app') OR public.ipn_exclusive_service_role('ipn_recovery_reader')
$$;
REVOKE ALL ON FUNCTION claim_hold_accounting() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_hold_accounting() TO ipn_app,ipn_recovery_reader;

-- Witness reads the actual signed claim terms, independently verifies them, and adds only verified open holds.
-- Key material is public and subject is a protected HMAC tag, not a raw identifier.
CREATE FUNCTION witness_claim_holds()
RETURNS TABLE(claim_id uuid,platform text,platform_reference uuid,sponsor text,identity_key_version integer,identity_tag text,
 amount numeric,purpose text,expires_at timestamptz,intent_digest text,hold_sponsor text,hold_amount numeric,reserved_at timestamptz,
 released_at timestamptz,request_id uuid,key_id text,cert_fingerprint text,signed_at_exact text,verified_at timestamptz,
 pq_signature bytea,ec_signature bytea,ml_dsa bytea,ecdsa bytea,valid_from timestamptz,valid_until timestamptz,
 revoked_at timestamptz,attestation text,credential_bound boolean)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.witness_authorized() THEN RAISE EXCEPTION 'witness login required' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT i.claim_id,i.platform,i.platform_reference,i.sponsor,i.identity_key_version,i.identity_tag,
 i.amount,i.purpose,i.expires_at,i.intent_digest,h.sponsor,h.amount,h.reserved_at,e.released_at,
 a.request_id,a.key_id,a.cert_fingerprint,a.signed_at_exact,a.verified_at,a.pq_signature,a.ec_signature,k.ml_dsa,k.ecdsa,
 greatest(k.valid_from,c.valid_from),least(k.valid_until,c.valid_until),least(k.revoked_at,c.revoked_at),t.attestation,
 (a.sponsor=i.sponsor AND a.intent_digest=i.intent_digest AND c.participant=i.sponsor)
 FROM public.id_claim_holds h JOIN public.id_claim_intents i ON i.claim_id=h.claim_id
 JOIN public.id_claim_funding_authorizations a ON a.claim_id=h.claim_id
 JOIN public.participant_signing_keys k ON k.participant=a.sponsor AND k.key_id=a.key_id
 JOIN public.participant_certificates c ON c.fingerprint=a.cert_fingerprint
 LEFT JOIN public.participant_key_attestations t ON t.participant=k.participant AND t.key_id=k.key_id
 LEFT JOIN public.id_claim_expirations e ON e.claim_id=h.claim_id
 ORDER BY i.claim_id;
END $$;
REVOKE ALL ON FUNCTION witness_claim_holds() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION witness_claim_holds() TO ipn_witness;
