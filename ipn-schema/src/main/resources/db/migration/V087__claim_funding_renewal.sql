-- Preserve every signed authorization. A fresh instruction can supersede stale evidence only before any hold exists.
CREATE TABLE id_claim_funding_renewals(
 claim_id uuid NOT NULL REFERENCES id_claim_funding_authorizations(claim_id),
 sponsor text NOT NULL,
 request_id uuid NOT NULL,
 key_id text NOT NULL,
 cert_fingerprint text NOT NULL REFERENCES participant_certificates(fingerprint),
 signed_at timestamptz NOT NULL,
 signed_at_exact text NOT NULL,
 intent_digest text NOT NULL CHECK(intent_digest ~ '^[0-9a-f]{64}$'),
 pq_signature bytea NOT NULL CHECK(octet_length(pq_signature)=3309),
 ec_signature bytea NOT NULL CHECK(octet_length(ec_signature) BETWEEN 8 AND 72),
 verified_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 FOREIGN KEY(sponsor,key_id) REFERENCES participant_signing_keys(participant,key_id),
 PRIMARY KEY(sponsor,request_id),
 CHECK(signed_at<=verified_at)
);
CREATE INDEX claim_funding_renewal_latest ON id_claim_funding_renewals(claim_id,signed_at DESC);
REVOKE ALL ON id_claim_funding_renewals FROM PUBLIC,ipn_authority,ipn_app,ipn_claim_intake,ipn_gateway,ipn_claim_webhook;
GRANT SELECT ON id_claim_funding_renewals TO ipn_recovery_reader;
CREATE TRIGGER claim_funding_renewals_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON id_claim_funding_renewals
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE TRIGGER claim_fx_renewal_gate BEFORE INSERT ON id_claim_funding_renewals FOR EACH ROW EXECUTE FUNCTION claim_fx_funding_gate();

-- No direct runtime access. Original and renewal columns intentionally share exactly the same shape.
CREATE VIEW claim_effective_funding AS
 SELECT DISTINCT ON (claim_id) *
 FROM (SELECT * FROM id_claim_funding_authorizations UNION ALL SELECT * FROM id_claim_funding_renewals) evidence
 ORDER BY claim_id,signed_at DESC,verified_at DESC,request_id;
REVOKE ALL ON claim_effective_funding FROM PUBLIC,ipn_authority,ipn_app,ipn_claim_intake,ipn_gateway,ipn_claim_webhook;

CREATE OR REPLACE FUNCTION claim_funding_record(cid uuid,actor text,rid uuid,kid text,cert text,stamp text,digest text,pq bytea,ec bytea)
RETURNS uuid LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE ctx record; prior public.id_claim_funding_authorizations%ROWTYPE; signed timestamptz; checked timestamptz;
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 -- Governance first, then sponsor request lock, then the exact same hold lock as clearing.
 PERFORM public.gov_assert_open(actor,actor);
 PERFORM pg_advisory_xact_lock(hashtextextended('claim-funding-request:'||actor||':'||rid::text,870087));
 PERFORM pg_advisory_xact_lock(hashtextextended('claim-hold:'||cid::text,730073));
 SELECT * INTO ctx FROM public.claim_funding_context(cid,actor,kid,cert);
 IF NOT FOUND OR ctx.intent_digest IS DISTINCT FROM digest THEN RAISE EXCEPTION 'claim funding terms or credentials unavailable' USING ERRCODE='P3501'; END IF;
 IF stamp IS NULL OR stamp !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$' THEN
  RAISE EXCEPTION 'invalid signing time' USING ERRCODE='22023'; END IF;
 signed:=stamp::timestamptz;checked:=clock_timestamp();
 IF signed<ctx.valid_from OR signed>=ctx.valid_until OR signed>checked OR checked>=ctx.valid_until OR signed<checked-interval '30 seconds'
 THEN RAISE EXCEPTION 'expired funding authorization' USING ERRCODE='P3503'; END IF;
 -- Cross-generation replay identity; no original/renewal request ID can back two claims.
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
   OR prior.signed_at>=checked-interval '30 seconds' OR signed<=prior.signed_at
  THEN RAISE EXCEPTION 'claim funding authorization conflict' USING ERRCODE='23505'; END IF;
  INSERT INTO public.id_claim_funding_renewals(claim_id,sponsor,request_id,key_id,cert_fingerprint,signed_at,signed_at_exact,
   intent_digest,pq_signature,ec_signature,verified_at)
  VALUES(cid,actor,rid,kid,cert,signed,stamp,digest,pq,ec,checked);
 ELSE
  INSERT INTO public.id_claim_funding_authorizations(claim_id,sponsor,request_id,key_id,cert_fingerprint,signed_at,signed_at_exact,
   intent_digest,pq_signature,ec_signature,verified_at)
  VALUES(cid,actor,rid,kid,cert,signed,stamp,digest,pq,ec,checked);
 END IF;
 IF clock_timestamp()>=ctx.expires_at OR clock_timestamp()>=ctx.valid_until OR clock_timestamp()>signed+interval '30 seconds'
 THEN RAISE EXCEPTION 'expired funding authorization' USING ERRCODE='P3503'; END IF;
 RETURN cid;
END $$;
REVOKE ALL ON FUNCTION claim_funding_record(uuid,text,uuid,text,text,text,text,bytea,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_funding_record(uuid,text,uuid,text,text,text,text,bytea,bytea) TO ipn_authority;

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
 JOIN public.claim_effective_funding a USING(claim_id)
 LEFT JOIN public.id_claim_expirations e USING(claim_id)
 LEFT JOIN public.id_claim_conversions x USING(claim_id)
 LEFT JOIN public.id_claim_local_dispatch ld USING(claim_id)
 LEFT JOIN public.id_claim_local_releases lr USING(claim_id)
 WHERE public.ipn_exclusive_service_role('ipn_app') OR public.ipn_exclusive_service_role('ipn_recovery_reader')
$$;
REVOKE ALL ON FUNCTION claim_hold_accounting() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_hold_accounting() TO ipn_app,ipn_recovery_reader;




CREATE OR REPLACE FUNCTION witness_claim_holds()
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
 JOIN public.claim_effective_funding a ON a.claim_id=h.claim_id
 JOIN public.participant_signing_keys k ON k.participant=a.sponsor AND k.key_id=a.key_id
 JOIN public.participant_certificates c ON c.fingerprint=a.cert_fingerprint
 LEFT JOIN public.participant_key_attestations t ON t.participant=k.participant AND t.key_id=k.key_id
 LEFT JOIN public.id_claim_expirations e ON e.claim_id=h.claim_id
 ORDER BY i.claim_id;
END $$;
REVOKE ALL ON FUNCTION witness_claim_holds() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION witness_claim_holds() TO ipn_witness;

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
  AND i.expires_at>statement_timestamp() AND a.signed_at>=statement_timestamp()-interval '30 seconds'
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
REVOKE ALL ON FUNCTION claim_worker_candidates(text,text,uuid,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_worker_candidates(text,text,uuid,integer) TO ipn_app;

-- Counts only, so operators can detect evidence that needs intervention instead of silently dropping it.
CREATE OR REPLACE FUNCTION claim_worker_backlog(actor text)
RETURNS TABLE(stale_funding bigint,unknown_local_credit bigint,expired_unreleased bigint)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.ipn_exclusive_service_role('ipn_app') THEN RAISE EXCEPTION 'exclusive clearing role required' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT
 (SELECT count(*) FROM public.id_claim_intents i JOIN public.claim_effective_funding a ON a.claim_id=i.claim_id
 WHERE i.sponsor=actor AND a.signed_at<statement_timestamp()-interval '30 seconds'
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_holds h WHERE h.claim_id=i.claim_id)),
 (SELECT count(*) FROM public.id_claim_local_dispatch d JOIN public.id_claim_intents i ON i.claim_id=d.claim_id
 WHERE i.sponsor=actor AND NOT EXISTS(SELECT 1 FROM public.id_claim_local_receipts r WHERE r.claim_id=d.claim_id)),
 (SELECT count(*) FROM public.id_claim_intents i JOIN public.id_claim_holds h ON h.claim_id=i.claim_id
 WHERE i.sponsor=actor AND i.expires_at<=statement_timestamp()
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_expirations e WHERE e.claim_id=i.claim_id)
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_conversions x WHERE x.claim_id=i.claim_id)
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_local_dispatch d WHERE d.claim_id=i.claim_id));
END $$;
REVOKE ALL ON FUNCTION claim_worker_backlog(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_worker_backlog(text) TO ipn_app;
