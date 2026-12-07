-- Service-role separation is checked on every existing session that uses these privileged entry points.
-- These are trust boundaries, not optional operator settings. No new table or money grants.
CREATE FUNCTION ipn_exclusive_service_role(expected text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname=expected
   AND pg_has_role(session_user,r.oid,'MEMBER'))
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_roles r
   WHERE r.rolname IN ('ipn_app','ipn_gateway','ipn_authority','ipn_finality','ipn_emergency',
    'ipn_maker','ipn_checker','ipn_security_monitor','ipn_security_auditor','ipn_risk_worker',
    'ipn_risk_reader','ipn_recovery_reader','ipn_witness')
   AND r.rolname<>expected AND pg_has_role(session_user,r.oid,'MEMBER'))
$$;
REVOKE ALL ON FUNCTION ipn_exclusive_service_role(text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION gateway_bound_actor() RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT g.participant FROM public.gateway_principals g
 JOIN pg_catalog.pg_roles r ON r.rolname=g.login
 WHERE g.login=session_user AND g.disabled_at IS NULL AND r.rolcanlogin
 AND r.rolconnlimit BETWEEN 1 AND 32
 AND NOT(r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls)
 AND public.ipn_exclusive_service_role('ipn_gateway')
 AND NOT pg_has_role(session_user,'ipn_app','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_maker','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_checker','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_emergency','MEMBER')
$$;

CREATE OR REPLACE FUNCTION authority_role_ok() RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=session_user AND rolcanlogin AND rolconnlimit BETWEEN 1 AND 8
 AND NOT(rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls))
 AND public.ipn_exclusive_service_role('ipn_authority')
 AND NOT pg_has_role(session_user,'ipn_app','MEMBER') AND NOT pg_has_role(session_user,'ipn_gateway','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_maker','MEMBER') AND NOT pg_has_role(session_user,'ipn_checker','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_emergency','MEMBER') AND NOT pg_has_role(session_user,'ipn_finality','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_security_monitor','MEMBER') AND NOT pg_has_role(session_user,'ipn_security_auditor','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_recovery_reader','MEMBER') AND NOT pg_has_role(session_user,'ipn_risk_worker','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_risk_reader','MEMBER')
$$;

CREATE OR REPLACE FUNCTION finality_bound_key(kid text)
RETURNS TABLE(ml_dsa bytea,ecdsa bytea)
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT k.ml_dsa,k.ecdsa FROM public.core_finality_keys k JOIN pg_catalog.pg_roles r ON r.rolname=k.login
 WHERE k.key_id=kid AND k.login=session_user AND r.rolcanlogin AND r.rolconnlimit BETWEEN 1 AND 8
 AND NOT(r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls)
 AND public.ipn_exclusive_service_role('ipn_finality')
 AND NOT pg_has_role(session_user,'ipn_app','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_gateway','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_emergency','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_maker','MEMBER')
 AND NOT pg_has_role(session_user,'ipn_checker','MEMBER')
 AND k.revoked_at IS NULL AND clock_timestamp()>=k.valid_from AND clock_timestamp()<k.valid_until
 FOR SHARE OF k
$$;

CREATE OR REPLACE FUNCTION witness_authorized() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname=session_user AND r.rolcanlogin
   AND r.rolconnlimit BETWEEN 1 AND 8 AND NOT(r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls))
   AND public.ipn_exclusive_service_role('ipn_witness')
   AND NOT pg_has_role(session_user,'ipn_app','MEMBER') AND NOT pg_has_role(session_user,'ipn_gateway','MEMBER')
$$;
