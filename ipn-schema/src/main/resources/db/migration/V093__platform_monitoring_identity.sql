-- Separate read-only platform principal; existing scoped status functions remain authoritative.
CREATE ROLE ipn_claim_platform_reader NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA public TO ipn_claim_platform_reader;
GRANT EXECUTE ON FUNCTION ipn_network_id() TO ipn_claim_platform_reader;
CREATE OR REPLACE FUNCTION ipn_exclusive_service_role(expected text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname=expected
   AND pg_has_role(session_user,r.oid,'MEMBER'))
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_roles r
   WHERE r.rolname IN ('ipn_app','ipn_gateway','ipn_authority','ipn_finality','ipn_emergency',
    'ipn_maker','ipn_checker','ipn_security_monitor','ipn_security_auditor','ipn_risk_worker',
    'ipn_risk_reader','ipn_recovery_reader','ipn_witness','ipn_claim_intake','ipn_claim_webhook',
    'ipn_claim_platform_reader','ipn_telemetry_reader')
   AND r.rolname<>expected AND pg_has_role(session_user,r.oid,'MEMBER'))
$$;
REVOKE ALL ON FUNCTION ipn_exclusive_service_role(text) FROM PUBLIC;

CREATE FUNCTION claim_platform_reader_ok() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT EXISTS(SELECT 1 FROM pg_roles u WHERE u.rolname=session_user AND u.rolcanlogin AND u.rolconnlimit BETWEEN 1 AND 8
 AND NOT(u.rolsuper OR u.rolcreaterole OR u.rolcreatedb OR u.rolreplication OR u.rolbypassrls)
 AND pg_has_role(u.oid,'ipn_claim_platform_reader','MEMBER')
 AND NOT EXISTS(SELECT 1 FROM pg_roles g WHERE g.oid<>u.oid AND g.rolname<>'ipn_claim_platform_reader'
  AND pg_has_role(u.oid,g.oid,'MEMBER')))
 AND NOT has_schema_privilege(session_user,'public','CREATE')
 AND NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
  WHERE n.nspname='public' AND c.relkind IN ('r','p','v','m','f')
  AND (pg_has_role(session_user,c.relowner,'MEMBER')
   OR has_table_privilege(session_user,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES')
   OR has_any_column_privilege(session_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES')))
$$;
REVOKE ALL ON FUNCTION claim_platform_reader_ok() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_platform_reader_ok() TO ipn_claim_platform_reader;

CREATE OR REPLACE FUNCTION claim_platform_auth(cert text)
RETURNS TABLE(platform text,sponsor text,allow_domestic boolean,allow_foreign boolean)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT(public.claim_intake_role_ok() OR public.claim_platform_reader_ok()) THEN
  RAISE EXCEPTION 'exclusive platform role required' USING ERRCODE='42501';
 END IF;
 RETURN QUERY SELECT p.platform,p.sponsor,p.allow_domestic,p.allow_foreign FROM public.claim_platform_principals p
 WHERE p.login=session_user AND p.certificate=cert AND p.disabled_at IS NULL
 AND clock_timestamp()>=p.valid_from AND clock_timestamp()<p.valid_until FOR SHARE OF p;
END $$;
REVOKE ALL ON FUNCTION claim_platform_auth(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_platform_auth(text) TO ipn_claim_intake,ipn_claim_platform_reader;
GRANT EXECUTE ON FUNCTION claim_platform_status(text,uuid),claim_platform_batch_status(text,uuid),
 claim_platform_fx_status(text,uuid),claim_platform_webhook_status(text,uuid) TO ipn_claim_platform_reader;
