-- No customer registration. Only independently verified, one-use searches of currently redeemable claims.
INSERT INTO ipn_settings(key,value,unit,min_value,max_value,description) VALUES
 ('claim_discovery_max_age_seconds',120,'seconds',10,300,'Maximum age of live biometric match and signed discovery request.'),
 ('claim_discovery_page_size',50,'count',1,100,'Maximum number of claim summaries per verified lookup.');
CREATE INDEX claim_discovery_subject ON id_claim_intents(identity_key_version,identity_tag,claim_id);

CREATE TABLE claim_discovery_keys(
 participant text NOT NULL,key_id text NOT NULL,disabled_at timestamptz,
 PRIMARY KEY(participant,key_id),
 FOREIGN KEY(participant,key_id) REFERENCES participant_signing_keys(participant,key_id)
);
CREATE FUNCTION claim_discovery_key_identity() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF (NEW.participant,NEW.key_id) IS DISTINCT FROM (OLD.participant,OLD.key_id)
 OR (OLD.disabled_at IS NOT NULL AND NEW.disabled_at IS DISTINCT FROM OLD.disabled_at)
 THEN RAISE EXCEPTION 'discovery key identity immutable' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION claim_discovery_key_identity() FROM PUBLIC;
CREATE TRIGGER claim_discovery_key_identity BEFORE UPDATE ON claim_discovery_keys FOR EACH ROW EXECUTE FUNCTION claim_discovery_key_identity();
CREATE TRIGGER claim_discovery_keys_no_delete BEFORE DELETE OR TRUNCATE ON claim_discovery_keys FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();

-- The audit contains protected identity tags and exact signed proof material, not PINs, biometrics or returned results.
CREATE TABLE id_claim_discovery_audit(
 request_id uuid PRIMARY KEY,
 institution text NOT NULL,key_id text NOT NULL,
 provider text NOT NULL,provider_key text NOT NULL,
 identity_key_version integer NOT NULL CHECK(identity_key_version>0),
 identity_tag text NOT NULL CHECK(identity_tag ~ '^[0-9a-f]{64}$'),
 after_claim uuid,
 biometric_at_exact text NOT NULL,issued_at_exact text NOT NULL,
 identity_reference uuid NOT NULL UNIQUE,bank_reference uuid NOT NULL UNIQUE CHECK(bank_reference<>identity_reference),
 identity_pq bytea NOT NULL CHECK(octet_length(identity_pq)=3309),
 identity_ec bytea NOT NULL CHECK(octet_length(identity_ec) BETWEEN 8 AND 72),
 bank_pq bytea NOT NULL CHECK(octet_length(bank_pq)=3309),
 bank_ec bytea NOT NULL CHECK(octet_length(bank_ec) BETWEEN 8 AND 72),
 consumed_at timestamptz NOT NULL,
 FOREIGN KEY(institution,key_id) REFERENCES claim_discovery_keys(participant,key_id),
 FOREIGN KEY(provider,provider_key) REFERENCES claim_ivsp_keys(provider,key_id)
);
CREATE TABLE id_claim_discovery_references(
 reference uuid PRIMARY KEY,request_id uuid NOT NULL REFERENCES id_claim_discovery_audit(request_id),
 role text NOT NULL CHECK(role IN ('IDENTITY_PROVIDER','REQUESTING_INSTITUTION')),
 UNIQUE(request_id,role)
);
CREATE TRIGGER claim_discovery_audit_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON id_claim_discovery_audit FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE TRIGGER claim_discovery_refs_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON id_claim_discovery_references FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
REVOKE ALL ON claim_discovery_keys,id_claim_discovery_audit,id_claim_discovery_references FROM PUBLIC,ipn_app,ipn_gateway,ipn_claim_intake,ipn_authority;
GRANT SELECT ON claim_discovery_keys,id_claim_discovery_audit,id_claim_discovery_references TO ipn_recovery_reader;

-- Resolve public credentials only, before exposing any claim or subject information.
CREATE FUNCTION claim_discovery_context(actor text,kid text,provider_id text,pkid text)
RETURNS TABLE(bank_pq bytea,bank_ec bytea,bank_from timestamptz,bank_until timestamptz,bank_attestation text,
 provider_pq bytea,provider_ec bytea,provider_from timestamptz,provider_until timestamptz,provider_attestation text,
 checked_at timestamptz,max_age_seconds integer,page_limit integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE stamp timestamptz;
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 PERFORM public.gov_assert_open(actor,actor);
 -- Freeze the two page/freshness settings through the authority transaction.
 PERFORM 1 FROM public.ipn_settings WHERE key IN ('claim_discovery_max_age_seconds','claim_discovery_page_size') ORDER BY key FOR SHARE;
 stamp:=clock_timestamp();
 RETURN QUERY SELECT k.ml_dsa,k.ecdsa,k.valid_from,k.valid_until,a.attestation,
 v.ml_dsa,v.ecdsa,v.valid_from,v.valid_until,v.attestation,stamp,public.ipn_setting('claim_discovery_max_age_seconds')::integer,public.ipn_setting('claim_discovery_page_size')::integer
 FROM public.claim_discovery_keys dk
 JOIN public.participants p ON p.id=dk.participant
 JOIN public.participant_signing_keys k ON k.participant=dk.participant AND k.key_id=dk.key_id
 JOIN public.participant_key_attestations a ON a.participant=k.participant AND a.key_id=k.key_id
 JOIN public.claim_ivsp_keys v ON v.provider=provider_id AND v.key_id=pkid
 WHERE dk.participant=actor AND dk.key_id=kid AND p.status='ACTIVE'
 AND NOT EXISTS(SELECT 1 FROM public.participant_lifecycle l WHERE l.participant=p.id)
 AND dk.disabled_at IS NULL AND k.revoked_at IS NULL AND v.revoked_at IS NULL
 AND stamp>=greatest(k.valid_from,v.valid_from) AND stamp<least(k.valid_until,v.valid_until)
 FOR SHARE OF p,dk,k,a,v;
END $$;
REVOKE ALL ON FUNCTION claim_discovery_context(text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_discovery_context(text,text,text,text) TO ipn_authority;

-- Called only by the isolated authority after both signatures have verified against pinned keys.
-- Consume the request and both references even for an empty result. No bearer session or reusable lookup token.
CREATE FUNCTION claim_discovery_read(rid uuid,actor text,kid text,provider_id text,pkid text,kv integer,tag text,after_id uuid,
 biometric_stamp text,issued_stamp text,iref uuid,bref uuid,ipq bytea,iec bytea,bpq bytea,bec bytea)
RETURNS TABLE(claim_id uuid,platform text,amount numeric,purpose text,expires_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE ctx record; bt timestamptz; st timestamptz; page_size integer;
BEGIN
 IF NOT public.authority_role_ok() THEN RAISE EXCEPTION 'independent authority required' USING ERRCODE='42501'; END IF;
 SELECT * INTO ctx FROM public.claim_discovery_context(actor,kid,provider_id,pkid);
 IF NOT FOUND THEN RAISE EXCEPTION 'discovery unavailable' USING ERRCODE='P3501'; END IF;
 IF biometric_stamp IS NULL OR issued_stamp IS NULL OR biometric_stamp !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$'
 OR issued_stamp !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$'
 THEN RAISE EXCEPTION 'invalid discovery time' USING ERRCODE='22023'; END IF;
 bt:=biometric_stamp::timestamptz; st:=issued_stamp::timestamptz;
 IF bt>st OR st>ctx.checked_at OR bt<ctx.checked_at-ctx.max_age_seconds*interval '1 second'
 OR st<ctx.checked_at-interval '30 seconds'
 OR st<greatest(ctx.bank_from,ctx.provider_from) OR st>=least(ctx.bank_until,ctx.provider_until)
 THEN RAISE EXCEPTION 'discovery evidence expired' USING ERRCODE='P3503'; END IF;
 INSERT INTO public.id_claim_discovery_audit VALUES(rid,actor,kid,provider_id,pkid,kv,tag,after_id,biometric_stamp,issued_stamp,
 iref,bref,ipq,iec,bpq,bec,ctx.checked_at);
 INSERT INTO public.id_claim_discovery_references VALUES(iref,rid,'IDENTITY_PROVIDER'),(bref,rid,'REQUESTING_INSTITUTION');
 page_size:=ctx.page_limit;
 RETURN QUERY SELECT i.claim_id,i.platform,i.amount,i.purpose,i.expires_at
 FROM public.id_claim_intents i
 JOIN public.id_claim_holds h ON h.claim_id=i.claim_id AND h.sponsor=i.sponsor AND h.amount=i.amount
 JOIN public.participants p ON p.id=i.sponsor AND p.status='ACTIVE'
 WHERE i.identity_key_version=kv AND i.identity_tag=tag AND i.expires_at>ctx.checked_at
 AND (after_id IS NULL OR i.claim_id>after_id)
 AND NOT EXISTS(SELECT 1 FROM public.participant_lifecycle l WHERE l.participant=i.sponsor)
 AND NOT EXISTS(SELECT 1 FROM public.governance_controls g WHERE g.scope=i.sponsor AND g.paused)
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_expirations e WHERE e.claim_id=i.claim_id)
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_conversions x WHERE x.claim_id=i.claim_id)
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_local_dispatch x WHERE x.claim_id=i.claim_id)
 AND NOT EXISTS(SELECT 1 FROM public.id_claim_redemption_authorizations a WHERE a.claim_id=i.claim_id AND a.usable_until>ctx.checked_at)
 ORDER BY i.claim_id LIMIT page_size+1;
END $$;
REVOKE ALL ON FUNCTION claim_discovery_read(uuid,text,text,text,text,integer,text,uuid,text,text,uuid,uuid,bytea,bytea,bytea,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_discovery_read(uuid,text,text,text,text,integer,text,uuid,text,text,uuid,uuid,bytea,bytea,bytea,bytea) TO ipn_authority;
-- Read size is exposed only to authority, in the credential context below. No general settings privilege.
