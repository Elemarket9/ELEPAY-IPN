-- Participant- and gateway-login-bound outbound public keys. No private material.
CREATE TABLE gateway_response_keys(
 participant text NOT NULL REFERENCES participants(id),
 login name NOT NULL REFERENCES gateway_principals(login),
 key_id text NOT NULL CHECK(key_id ~ '^[A-Za-z0-9_-]{1,64}$'),
 ml_dsa bytea NOT NULL CHECK(octet_length(ml_dsa) BETWEEN 1900 AND 2200),
 ecdsa bytea NOT NULL CHECK(octet_length(ecdsa) BETWEEN 80 AND 160),
 valid_from timestamptz NOT NULL, valid_until timestamptz NOT NULL,
 revoked_at timestamptz,
 PRIMARY KEY(participant,key_id),
 CHECK(valid_until>valid_from AND valid_until<=valid_from+interval '90 days')
);
CREATE UNIQUE INDEX response_unique_pq ON gateway_response_keys(sha256(ml_dsa));
CREATE UNIQUE INDEX response_unique_ec ON gateway_response_keys(sha256(ecdsa));
REVOKE ALL ON gateway_response_keys FROM PUBLIC,ipn_gateway,ipn_app;
CREATE TRIGGER response_key_immutable BEFORE UPDATE ON gateway_response_keys
 FOR EACH ROW EXECUTE FUNCTION immutable_credential();
CREATE TRIGGER response_key_no_delete BEFORE DELETE OR TRUNCATE ON gateway_response_keys
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();

-- Reject reuse across ingress and egress as well as participants.
CREATE FUNCTION guard_response_key_material() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE lock_id bigint;
BEGIN
 FOR lock_id IN SELECT DISTINCT hashtextextended(encode(d,'hex'),230023) FROM
   unnest(ARRAY[sha256(NEW.ml_dsa),sha256(NEW.ecdsa)]) AS x(d) ORDER BY 1 LOOP
   PERFORM pg_advisory_xact_lock(lock_id);
 END LOOP;
 IF TG_TABLE_NAME='gateway_response_keys' THEN
   IF NOT EXISTS(SELECT 1 FROM public.gateway_principals g WHERE g.login=NEW.login
     AND g.participant=NEW.participant AND g.disabled_at IS NULL)
   THEN RAISE EXCEPTION 'response key binding mismatch' USING ERRCODE='23514'; END IF;
   IF EXISTS(SELECT 1 FROM public.participant_signing_keys k
       WHERE sha256(k.ml_dsa)=sha256(NEW.ml_dsa) OR sha256(k.ecdsa)=sha256(NEW.ecdsa))
   THEN RAISE EXCEPTION 'ingress key reuse' USING ERRCODE='23505'; END IF;
 ELSE
   IF EXISTS(SELECT 1 FROM public.gateway_response_keys k
       WHERE sha256(k.ml_dsa)=sha256(NEW.ml_dsa) OR sha256(k.ecdsa)=sha256(NEW.ecdsa))
   THEN RAISE EXCEPTION 'response key reuse' USING ERRCODE='23505'; END IF;
 END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION guard_response_key_material() FROM PUBLIC;
CREATE TRIGGER response_key_material BEFORE INSERT ON gateway_response_keys
 FOR EACH ROW EXECUTE FUNCTION guard_response_key_material();
CREATE TRIGGER ingress_key_material BEFORE INSERT ON participant_signing_keys
 FOR EACH ROW EXECUTE FUNCTION guard_response_key_material();

CREATE FUNCTION gateway_response_key(actor text,kid text)
RETURNS TABLE(ml_dsa bytea,ecdsa bytea,valid_from timestamptz,valid_until timestamptz,checked_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM public.gateway_lock_actor(actor);
 RETURN QUERY SELECT k.ml_dsa,k.ecdsa,k.valid_from,k.valid_until,clock_timestamp()
 FROM public.gateway_response_keys k JOIN public.participants p ON p.id=k.participant
 WHERE k.participant=actor AND k.key_id=kid AND k.login=session_user AND p.status='ACTIVE'
 AND k.revoked_at IS NULL AND clock_timestamp()>=k.valid_from AND clock_timestamp()<k.valid_until
 FOR SHARE OF k,p;
END $$;
REVOKE ALL ON FUNCTION gateway_response_key(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION gateway_response_key(text,text) TO ipn_gateway;

CREATE FUNCTION gov_revoke_response_keys(actor text,why text) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE changed integer;
BEGIN
 IF NOT pg_has_role(session_user,'ipn_emergency','MEMBER') THEN
 RAISE EXCEPTION 'emergency authority required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 IF actor IS NULL OR why IS NULL OR length(btrim(why)) NOT BETWEEN 1 AND 500 OR length(why)>500
 OR NOT EXISTS(SELECT 1 FROM public.participants WHERE id=actor)
 THEN RAISE EXCEPTION 'invalid incident' USING ERRCODE='22023'; END IF;
 UPDATE public.gateway_response_keys SET revoked_at=clock_timestamp()
 WHERE participant=actor AND revoked_at IS NULL;
 GET DIAGNOSTICS changed=ROW_COUNT;
 INSERT INTO public.governance_audit(action,actor,target,reason)
 VALUES('REVOKE_RESPONSE_KEYS',session_user,actor,why);
 RETURN changed;
END $$;
REVOKE ALL ON FUNCTION gov_revoke_response_keys(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION gov_revoke_response_keys(text,text) TO ipn_emergency;
