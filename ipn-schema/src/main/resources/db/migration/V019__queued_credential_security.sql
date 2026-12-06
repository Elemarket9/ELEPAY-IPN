-- Development-only baseline: preserve exact signed time (PostgreSQL timestamptz rounds to microseconds).
ALTER TABLE authenticated_requests ADD COLUMN signed_at_exact text NOT NULL
 CHECK(length(signed_at_exact) BETWEEN 20 AND 40 AND signed_at_exact::timestamptz=signed_at);
ALTER TABLE authenticated_requests ADD COLUMN verified_at timestamptz NOT NULL
 CHECK(verified_at BETWEEN accepted_at-interval '10 seconds' AND accepted_at+interval '1 second');
REVOKE INSERT ON authenticated_requests FROM ipn_app;
GRANT INSERT(participant,request_id,key_id,cert_fingerprint,operation,message_digest,signed_at,signed_at_exact,verified_at)
 ON authenticated_requests TO ipn_app;

-- Lock status and credential rows until the clearing transaction finishes. Revocation is
-- irreversible; mere expiry after legitimate admission does not invalidate an existing signature.
CREATE FUNCTION native_locked_dispatch(actor text,req uuid)
RETURNS TABLE(operation text,body bytea,signed_exact text,verified_at timestamptz,key_id text,
 ml_dsa bytea,ecdsa bytea,valid_from timestamptz,valid_until timestamptz,
 cert_from timestamptz,cert_until timestamptz,revoked boolean,participant_status text,
 digest bytea,pq_signature bytea,ec_signature bytea)
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT a.operation,i.body,a.signed_at_exact,a.verified_at,a.key_id,k.ml_dsa,k.ecdsa,k.valid_from,k.valid_until,
 c.valid_from,c.valid_until,(k.revoked_at IS NOT NULL OR c.revoked_at IS NOT NULL),
 p.status,a.message_digest,i.pq_signature,i.ec_signature
 FROM public.authenticated_requests a JOIN public.ingress_inbox i USING(participant,request_id)
 JOIN public.participants p ON p.id=a.participant
 JOIN public.participant_signing_keys k ON k.participant=a.participant AND k.key_id=a.key_id
 JOIN public.participant_certificates c ON c.fingerprint=a.cert_fingerprint AND c.participant=a.participant
 WHERE a.participant=actor AND a.request_id=req
 FOR SHARE OF p,k,c
$$;
REVOKE ALL ON FUNCTION native_locked_dispatch(text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION native_locked_dispatch(text,uuid) TO ipn_app;

CREATE FUNCTION native_assert_participants_active(a text,b text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE n integer;
BEGIN
 SELECT count(*) INTO n FROM public.lock_ipn_participants(a,b) WHERE status='ACTIVE';
 IF n<>(CASE WHEN a=b THEN 1 ELSE 2 END)
 THEN RAISE EXCEPTION 'participant quarantined or unavailable' USING ERRCODE='P1901'; END IF;
END $$;
REVOKE ALL ON FUNCTION native_assert_participants_active(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION native_assert_participants_active(text,text) TO ipn_app;
-- Defense in depth for direct SQL transitions; overdue inquiry does not move money.
CREATE FUNCTION native_guard_terminal_status() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NEW.state IS DISTINCT FROM OLD.state AND NEW.state IN ('SETTLED_FINAL','REJECTED')
 THEN PERFORM public.native_assert_participants_active(NEW.sender,NEW.receiver); END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION native_guard_terminal_status() FROM PUBLIC;
CREATE TRIGGER ab_native_terminal_status BEFORE UPDATE OF state ON transfers
 FOR EACH ROW EXECUTE FUNCTION native_guard_terminal_status();
