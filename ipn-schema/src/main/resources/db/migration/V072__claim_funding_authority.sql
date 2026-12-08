-- Independent evidence for claim funding, not a balance reservation. No new money grants.
CREATE TABLE id_claim_funding_authorizations(
 claim_id uuid PRIMARY KEY REFERENCES id_claim_intents(claim_id),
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
 UNIQUE(sponsor,request_id)
);
REVOKE ALL ON id_claim_funding_authorizations FROM PUBLIC,ipn_authority,ipn_app,ipn_claim_intake,ipn_gateway;
GRANT SELECT ON id_claim_funding_authorizations TO ipn_recovery_reader;
CREATE TRIGGER claim_funding_evidence_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON id_claim_funding_authorizations
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();

-- Read only exact requested claim and credentials. Shared locks prevent a concurrent revocation
-- or status update from crossing verification and recording. Governance/recovery locks are the core's own.
CREATE FUNCTION claim_funding_context(cid uuid,actor text,kid text,cert text)
RETURNS TABLE(platform text,platform_reference uuid,sponsor text,identity_key_version integer,identity_tag text,
 amount numeric,purpose text,expires_at timestamptz,intent_digest text,ml_dsa bytea,ecdsa bytea,
 valid_from timestamptz,valid_until timestamptz,attestation text,checked_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 PERFORM public.gov_assert_open(actor,actor);
 RETURN QUERY SELECT i.platform,i.platform_reference,i.sponsor,i.identity_key_version,i.identity_tag,
 i.amount,i.purpose,i.expires_at,i.intent_digest,k.ml_dsa,k.ecdsa,
 greatest(k.valid_from,c.valid_from),least(k.valid_until,c.valid_until),a.attestation,clock_timestamp()
 FROM public.id_claim_intents i JOIN public.participants p ON p.id=i.sponsor
 JOIN public.participant_signing_keys k ON k.participant=p.id AND k.key_id=kid
 JOIN public.participant_certificates c ON c.participant=p.id AND c.fingerprint=cert
 JOIN public.participant_key_attestations a ON a.participant=k.participant AND a.key_id=k.key_id
 WHERE i.claim_id=cid AND i.sponsor=actor AND p.status='ACTIVE'
 AND NOT EXISTS(SELECT 1 FROM public.participant_lifecycle l WHERE l.participant=p.id)
 AND i.expires_at>clock_timestamp() AND i.amount<=p.per_transfer
 AND k.revoked_at IS NULL AND c.revoked_at IS NULL
 AND clock_timestamp()>=greatest(k.valid_from,c.valid_from)
 AND clock_timestamp()<least(k.valid_until,c.valid_until)
 FOR SHARE OF p,k,c,i,a;
END $$;
REVOKE ALL ON FUNCTION claim_funding_context(uuid,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_funding_context(uuid,text,text,text) TO ipn_authority;

CREATE FUNCTION claim_funding_record(cid uuid,actor text,rid uuid,kid text,cert text,stamp text,digest text,pq bytea,ec bytea)
RETURNS uuid LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE ctx record; prior public.id_claim_funding_authorizations%ROWTYPE; signed timestamptz;
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 PERFORM pg_advisory_xact_lock(hashtextextended('claim-funding:'||cid::text,720072));
 SELECT * INTO ctx FROM public.claim_funding_context(cid,actor,kid,cert);
 IF NOT FOUND OR ctx.intent_digest IS DISTINCT FROM digest THEN
  RAISE EXCEPTION 'claim funding terms or credentials unavailable' USING ERRCODE='P3501'; END IF;
 IF stamp IS NULL OR stamp !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$' THEN
  RAISE EXCEPTION 'invalid signing time' USING ERRCODE='22023'; END IF;
 signed:=stamp::timestamptz;
 IF signed<ctx.valid_from OR signed>=ctx.valid_until OR signed>ctx.checked_at OR
    signed<ctx.checked_at-interval '30 seconds' THEN
  RAISE EXCEPTION 'expired funding authorization' USING ERRCODE='P3503'; END IF;
 SELECT * INTO prior FROM public.id_claim_funding_authorizations WHERE claim_id=cid;
 IF FOUND THEN
   IF (prior.sponsor,prior.request_id,prior.key_id,prior.cert_fingerprint,prior.signed_at_exact,prior.intent_digest,prior.pq_signature,prior.ec_signature)
       IS DISTINCT FROM (actor,rid,kid,cert,stamp,digest,pq,ec) THEN
    RAISE EXCEPTION 'claim funding authorization conflict' USING ERRCODE='23505'; END IF;
   RETURN cid;
 END IF;
 INSERT INTO public.id_claim_funding_authorizations(claim_id,sponsor,request_id,key_id,cert_fingerprint,signed_at,signed_at_exact,
 intent_digest,pq_signature,ec_signature)
 VALUES(cid,actor,rid,kid,cert,signed,stamp,digest,pq,ec);
 RETURN cid;
END $$;
REVOKE ALL ON FUNCTION claim_funding_record(uuid,text,uuid,text,text,text,text,bytea,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_funding_record(uuid,text,uuid,text,text,text,text,bytea,bytea) TO ipn_authority;
