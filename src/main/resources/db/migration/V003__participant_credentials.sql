-- Trusted public credentials; private keys never enter this database.
CREATE TABLE participant_certificates (
 fingerprint text PRIMARY KEY CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
 participant text NOT NULL REFERENCES participants(id),
 valid_from timestamptz NOT NULL, valid_until timestamptz NOT NULL,
 revoked_at timestamptz, CHECK (valid_from < valid_until)
);
CREATE TABLE participant_signing_keys (
 participant text NOT NULL REFERENCES participants(id),
 key_id text NOT NULL CHECK (key_id ~ '^[A-Za-z0-9_-]{1,64}$'),
 ml_dsa bytea NOT NULL CHECK (octet_length(ml_dsa) BETWEEN 1900 AND 2200),
 ecdsa bytea NOT NULL CHECK (octet_length(ecdsa) BETWEEN 80 AND 160),
 valid_from timestamptz NOT NULL, valid_until timestamptz NOT NULL,
 revoked_at timestamptz, PRIMARY KEY(participant,key_id),
 CHECK (valid_from < valid_until)
);
-- No shared signing material, even across rotation records.
CREATE UNIQUE INDEX unique_pq_public_key ON participant_signing_keys (sha256(ml_dsa));
CREATE UNIQUE INDEX unique_ec_public_key ON participant_signing_keys (sha256(ecdsa));

CREATE FUNCTION immutable_credential() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF (to_jsonb(NEW)-'revoked_at') IS DISTINCT FROM (to_jsonb(OLD)-'revoked_at')
    OR (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at)
 THEN RAISE EXCEPTION 'credential identity or revocation is immutable' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER immutable_certificate BEFORE UPDATE ON participant_certificates
 FOR EACH ROW EXECUTE FUNCTION immutable_credential();
CREATE TRIGGER immutable_signing_key BEFORE UPDATE ON participant_signing_keys
 FOR EACH ROW EXECUTE FUNCTION immutable_credential();
CREATE TRIGGER no_certificate_delete BEFORE DELETE OR TRUNCATE ON participant_certificates
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE TRIGGER no_signing_key_delete BEFORE DELETE OR TRUNCATE ON participant_signing_keys
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();

CREATE TABLE authenticated_requests (
 participant text NOT NULL REFERENCES participants(id),
 request_id uuid NOT NULL,
 key_id text NOT NULL,
 cert_fingerprint text NOT NULL REFERENCES participant_certificates(fingerprint),
 operation text NOT NULL CHECK (operation ~ '^[a-z0-9.]{1,64}$'),
 message_digest bytea NOT NULL CHECK (octet_length(message_digest)=32),
 signed_at timestamptz NOT NULL,
 accepted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(participant,request_id),
 FOREIGN KEY(participant,key_id) REFERENCES participant_signing_keys(participant,key_id)
);
CREATE TRIGGER no_auth_request_change BEFORE UPDATE OR DELETE OR TRUNCATE ON authenticated_requests
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();

-- Hold shared locks until the claim commits. Revocation and participant status
-- updates therefore serialize with successful authentication.
CREATE FUNCTION locked_ingress_credentials(p_actor text,p_key text,p_cert text)
RETURNS TABLE(ml_dsa bytea,ecdsa bytea,valid_from timestamptz,valid_until timestamptz,checked_at timestamptz)
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT k.ml_dsa,k.ecdsa,k.valid_from,k.valid_until,clock_timestamp()
 FROM public.participants p
 JOIN public.participant_signing_keys k ON k.participant=p.id
 JOIN public.participant_certificates c ON c.participant=p.id
 WHERE p.id=p_actor AND k.key_id=p_key AND c.fingerprint=p_cert
   AND p.status='ACTIVE' AND k.revoked_at IS NULL AND c.revoked_at IS NULL
   AND clock_timestamp()>=c.valid_from AND clock_timestamp()<c.valid_until
   AND clock_timestamp()>=k.valid_from AND clock_timestamp()<k.valid_until
 FOR SHARE OF p,k,c
$$;
REVOKE ALL ON FUNCTION locked_ingress_credentials(text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION locked_ingress_credentials(text,text,text) TO ipn_app;
-- Only the trusted runtime can claim; it cannot alter credentials or erase claims.
GRANT INSERT ON authenticated_requests TO ipn_app;
