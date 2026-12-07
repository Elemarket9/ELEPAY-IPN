-- Independent approval of a claim redemption, not a payment. No consumer enrollment.
INSERT INTO ipn_settings(key,value,unit,min_value,max_value,description)
 VALUES ('claim_redemption_max_age_seconds',300,'seconds',10,900,'Maximum age of both independent claim redemption attestations.');

-- Separately provisioned institutional permissions. Ordinary payment signing keys are not automatically
-- trusted to attest ownership. IVSPs are not clearing participants and cannot hold a position.
CREATE TABLE claim_payout_keys(
 receiver text NOT NULL,
 key_id text NOT NULL,
 institution_type text NOT NULL CHECK(institution_type IN ('BANK','EMI')),
 disabled_at timestamptz,
 PRIMARY KEY(receiver,key_id),
 FOREIGN KEY(receiver,key_id) REFERENCES participant_signing_keys(participant,key_id)
);
CREATE TABLE claim_ivsp_keys(
 provider text NOT NULL CHECK(provider ~ '^IVSP-[A-Z0-9-]{1,27}$'),
 key_id text NOT NULL CHECK(key_id ~ '^[A-Za-z0-9_-]{1,64}$'),
 ml_dsa bytea NOT NULL CHECK(octet_length(ml_dsa) BETWEEN 1900 AND 2200),
 ecdsa bytea NOT NULL CHECK(octet_length(ecdsa) BETWEEN 80 AND 160),
 valid_from timestamptz NOT NULL,
 valid_until timestamptz NOT NULL CHECK(valid_until>valid_from),
 attestation text NOT NULL CHECK(length(attestation) BETWEEN 100 AND 16384),
 revoked_at timestamptz,
 PRIMARY KEY(provider,key_id)
);
CREATE UNIQUE INDEX claim_ivsp_pq_unique ON claim_ivsp_keys(sha256(ml_dsa));
CREATE UNIQUE INDEX claim_ivsp_ec_unique ON claim_ivsp_keys(sha256(ecdsa));
CREATE TRIGGER claim_ivsp_key_identity BEFORE UPDATE ON claim_ivsp_keys
 FOR EACH ROW EXECUTE FUNCTION immutable_credential();
CREATE TRIGGER claim_ivsp_no_delete BEFORE DELETE OR TRUNCATE ON claim_ivsp_keys
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();

CREATE FUNCTION claim_payout_key_identity() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF (NEW.receiver,NEW.key_id,NEW.institution_type) IS DISTINCT FROM (OLD.receiver,OLD.key_id,OLD.institution_type)
 OR (OLD.disabled_at IS NOT NULL AND NEW.disabled_at IS DISTINCT FROM OLD.disabled_at)
 THEN RAISE EXCEPTION 'ownership key identity is immutable' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION claim_payout_key_identity() FROM PUBLIC;
CREATE TRIGGER claim_payout_key_identity BEFORE UPDATE ON claim_payout_keys FOR EACH ROW EXECUTE FUNCTION claim_payout_key_identity();
CREATE TRIGGER claim_payout_no_delete BEFORE DELETE OR TRUNCATE ON claim_payout_keys
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();

CREATE TABLE id_claim_redemption_authorizations(
 attempt_id uuid PRIMARY KEY,
 claim_id uuid NOT NULL REFERENCES id_claim_holds(claim_id),
 receiver text NOT NULL,
 account_digest text NOT NULL CHECK(account_digest ~ '^[0-9a-f]{64}$'),
 intent_digest text NOT NULL CHECK(intent_digest ~ '^[0-9a-f]{64}$'),
 provider text NOT NULL,
 provider_key text NOT NULL,
 receiver_key text NOT NULL,
 identity_reference uuid NOT NULL,
 ownership_reference uuid NOT NULL CHECK(ownership_reference<>identity_reference),
 identity_issued text NOT NULL,
 ownership_issued text NOT NULL,
 identity_pq bytea NOT NULL CHECK(octet_length(identity_pq)=3309),
 identity_ec bytea NOT NULL CHECK(octet_length(identity_ec) BETWEEN 8 AND 72),
 ownership_pq bytea NOT NULL CHECK(octet_length(ownership_pq)=3309),
 ownership_ec bytea NOT NULL CHECK(octet_length(ownership_ec) BETWEEN 8 AND 72),
 authorized_at timestamptz NOT NULL,
 usable_until timestamptz NOT NULL CHECK(usable_until>authorized_at),
 FOREIGN KEY(provider,provider_key) REFERENCES claim_ivsp_keys(provider,key_id),
 FOREIGN KEY(receiver,receiver_key) REFERENCES claim_payout_keys(receiver,key_id)
);
CREATE INDEX claim_redemption_by_claim ON id_claim_redemption_authorizations(claim_id,usable_until);
-- Global reference uniqueness across both roles; neither signature can authorize another redemption.
CREATE TABLE id_claim_redemption_references(
 reference uuid PRIMARY KEY,
 attempt_id uuid NOT NULL REFERENCES id_claim_redemption_authorizations(attempt_id),
 role text NOT NULL CHECK(role IN ('IDENTITY_PROVIDER','ACCOUNT_OWNER_INSTITUTION')),
 UNIQUE(attempt_id,role)
);
REVOKE ALL ON claim_payout_keys,claim_ivsp_keys,id_claim_redemption_authorizations,id_claim_redemption_references
 FROM PUBLIC,ipn_app,ipn_gateway,ipn_claim_intake,ipn_authority;
GRANT SELECT ON claim_payout_keys,claim_ivsp_keys,id_claim_redemption_authorizations,id_claim_redemption_references TO ipn_recovery_reader;
CREATE TRIGGER claim_redemption_auth_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON id_claim_redemption_authorizations
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE TRIGGER claim_redemption_refs_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON id_claim_redemption_references
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();

-- Context and record run in the same authority transaction. Serialize with reservation/expiry using the
-- same claim lock, and lock current institutional credentials through commit.
CREATE FUNCTION claim_redemption_context(cid uuid,receiver_id text,rkid text,provider_id text,pkid text)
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
 OR EXISTS(SELECT 1 FROM public.id_claim_expirations e WHERE e.claim_id=cid) THEN RETURN; END IF;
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

CREATE FUNCTION claim_redemption_record(aid uuid,cid uuid,receiver_id text,rkid text,provider_id text,pkid text,
 account_hash text,digest text,iref uuid,oref uuid,istamp text,ostamp text,ipq bytea,iec bytea,opq bytea,oec bytea)
RETURNS timestamptz LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE ctx record; prior public.id_claim_redemption_authorizations%ROWTYPE; it timestamptz; ot timestamptz; until_at timestamptz;
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 SELECT * INTO ctx FROM public.claim_redemption_context(cid,receiver_id,rkid,provider_id,pkid);
 IF NOT FOUND OR ctx.intent_digest IS DISTINCT FROM digest THEN
 RAISE EXCEPTION 'claim or ownership authority unavailable' USING ERRCODE='P3501'; END IF;
 IF istamp IS NULL OR ostamp IS NULL OR istamp !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$'
 OR ostamp !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$'
 THEN RAISE EXCEPTION 'invalid evidence timestamp' USING ERRCODE='22023'; END IF;
 it:=istamp::timestamptz; ot:=ostamp::timestamptz;
 until_at:=least(ctx.expires_at,ctx.receiver_until,ctx.provider_until,it+ctx.max_age_seconds*interval '1 second',ot+ctx.max_age_seconds*interval '1 second');
 IF it<ctx.provider_from OR ot<ctx.receiver_from OR it>ctx.checked_at OR ot>ctx.checked_at OR until_at<=ctx.checked_at
 THEN RAISE EXCEPTION 'redemption evidence expired' USING ERRCODE='P3503'; END IF;
 SELECT * INTO prior FROM public.id_claim_redemption_authorizations WHERE attempt_id=aid;
 IF FOUND THEN
   IF (prior.claim_id,prior.receiver,prior.receiver_key,prior.provider,prior.provider_key,prior.account_digest,prior.intent_digest,
    prior.identity_reference,prior.ownership_reference,prior.identity_issued,prior.ownership_issued,
    prior.identity_pq,prior.identity_ec,prior.ownership_pq,prior.ownership_ec)
    IS DISTINCT FROM (cid,receiver_id,rkid,provider_id,pkid,account_hash,digest,iref,oref,istamp,ostamp,ipq,iec,opq,oec)
    THEN RAISE EXCEPTION 'redemption attempt conflict' USING ERRCODE='23505'; END IF;
   IF prior.usable_until<=ctx.checked_at THEN RAISE EXCEPTION 'redemption evidence expired' USING ERRCODE='P3503'; END IF;
   RETURN prior.usable_until;
 END IF;
 -- Only one live verified attempt per claim, including races between institutions.
 IF EXISTS(SELECT 1 FROM public.id_claim_redemption_authorizations a WHERE a.claim_id=cid AND a.usable_until>ctx.checked_at)
 THEN RAISE EXCEPTION 'claim already has a live redemption authorization' USING ERRCODE='P3407'; END IF;
 IF EXISTS(SELECT 1 FROM public.transfers t WHERE t.id=aid)
 THEN RAISE EXCEPTION 'attempt ID already used as a transfer' USING ERRCODE='23505'; END IF;
 INSERT INTO public.id_claim_redemption_authorizations(attempt_id,claim_id,receiver,account_digest,intent_digest,provider,provider_key,
 receiver_key,identity_reference,ownership_reference,identity_issued,ownership_issued,identity_pq,identity_ec,ownership_pq,ownership_ec,authorized_at,usable_until)
 VALUES(aid,cid,receiver_id,account_hash,digest,provider_id,pkid,rkid,iref,oref,istamp,ostamp,ipq,iec,opq,oec,ctx.checked_at,until_at);
 INSERT INTO public.id_claim_redemption_references VALUES(iref,aid,'IDENTITY_PROVIDER'),(oref,aid,'ACCOUNT_OWNER_INSTITUTION');
 RETURN until_at;
END $$;
REVOKE ALL ON FUNCTION claim_redemption_record(uuid,uuid,text,text,text,text,text,text,uuid,uuid,text,text,bytea,bytea,bytea,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_redemption_record(uuid,uuid,text,text,text,text,text,text,uuid,uuid,text,text,bytea,bytea,bytea,bytea) TO ipn_authority;
