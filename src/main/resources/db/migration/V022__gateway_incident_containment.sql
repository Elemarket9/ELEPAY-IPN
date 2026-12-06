-- Permanent, audited containment for a compromised gateway database identity.
ALTER TABLE gateway_principals ADD COLUMN disabled_at timestamptz;
ALTER TABLE gateway_principals DROP CONSTRAINT gateway_principals_participant_key;
CREATE UNIQUE INDEX gateway_one_active_login ON gateway_principals(participant) WHERE disabled_at IS NULL;
CREATE TRIGGER gateway_binding_no_delete BEFORE DELETE OR TRUNCATE ON gateway_principals
 FOR EACH STATEMENT EXECUTE FUNCTION deny_journal_mutation();
CREATE FUNCTION gateway_binding_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.login IS DISTINCT FROM OLD.login OR NEW.participant IS DISTINCT FROM OLD.participant
 OR OLD.disabled_at IS NOT NULL OR NEW.disabled_at IS NULL
 THEN RAISE EXCEPTION 'gateway binding is immutable' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER gateway_binding_guard BEFORE UPDATE ON gateway_principals
 FOR EACH ROW EXECUTE FUNCTION gateway_binding_immutable();

CREATE OR REPLACE FUNCTION gateway_bound_actor() RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT g.participant FROM public.gateway_principals g
 JOIN pg_catalog.pg_roles r ON r.rolname=g.login
 WHERE g.login=session_user AND g.disabled_at IS NULL AND r.rolcanlogin
 AND r.rolconnlimit BETWEEN 1 AND 32
 AND NOT(r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls)
 AND pg_has_role(session_user,'ipn_gateway','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_app','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_maker','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_checker','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_emergency','MEMBER')
$$;

-- A credential check/admission locks the active binding until transaction commit.
-- A disabled login cannot claim messages even through an existing SQL connection.
CREATE FUNCTION gateway_lock_actor(actor text) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF session_user='ipn_app' THEN RETURN; END IF;
 PERFORM 1 FROM public.gateway_principals g
 WHERE g.login=session_user AND g.participant=actor AND g.disabled_at IS NULL FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION 'gateway participant unavailable' USING ERRCODE='42501'; END IF;
 PERFORM public.gateway_assert_actor(actor);
END $$;
REVOKE ALL ON FUNCTION gateway_lock_actor(text) FROM PUBLIC;
CREATE OR REPLACE FUNCTION gateway_credentials(actor text,kid text,cert text)
RETURNS TABLE(ml_dsa bytea,ecdsa bytea,valid_from timestamptz,valid_until timestamptz,checked_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM public.gateway_lock_actor(actor);
 RETURN QUERY SELECT * FROM public.locked_ingress_credentials(actor,kid,cert);
END $$;

CREATE OR REPLACE FUNCTION gateway_claim(actor text,req uuid,kid text,cert text,op text,digest bytea,
 signed_exact text,verified timestamptz,payload bytea,pq bytea,ec bytea) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM public.gateway_lock_actor(actor);
 IF NOT EXISTS(SELECT 1 FROM public.locked_ingress_credentials(actor,kid,cert)) THEN RETURN false; END IF;
 IF verified NOT BETWEEN clock_timestamp()-interval '10 seconds' AND clock_timestamp()+interval '1 second'
 OR abs(extract(epoch FROM (signed_exact::timestamptz-verified)))>30 THEN RETURN false; END IF;
 INSERT INTO public.authenticated_requests(participant,request_id,key_id,cert_fingerprint,operation,message_digest,signed_at,signed_at_exact,verified_at)
 VALUES(actor,req,kid,cert,op,digest,signed_exact::timestamptz,signed_exact,verified) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RETURN false; END IF;
 INSERT INTO public.ingress_inbox(participant,request_id,body,pq_signature,ec_signature)
 VALUES(actor,req,payload,pq,ec);
 RETURN true;
END $$;


CREATE FUNCTION gov_disable_gateway(target_scope text,why text) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE changed integer;
BEGIN
 IF NOT pg_has_role(session_user,'ipn_emergency','MEMBER') THEN
  RAISE EXCEPTION 'emergency authority required' USING ERRCODE='42501'; END IF;
 PERFORM public.gov_read_committed();
 IF target_scope IS NULL OR why IS NULL OR length(btrim(why)) NOT BETWEEN 1 AND 500
 OR length(why)>500 OR NOT EXISTS(SELECT 1 FROM public.participants WHERE id=target_scope)
 THEN RAISE EXCEPTION 'invalid incident' USING ERRCODE='22023'; END IF;
 UPDATE public.gateway_principals SET disabled_at=clock_timestamp()
 WHERE participant=target_scope AND disabled_at IS NULL;
 GET DIAGNOSTICS changed=ROW_COUNT;
 INSERT INTO public.governance_audit(action,actor,target,reason)
 VALUES('DISABLE_GATEWAY',session_user,target_scope,why);
 RETURN changed;
END $$;
REVOKE ALL ON FUNCTION gov_disable_gateway(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION gov_disable_gateway(text,text) TO ipn_emergency;
