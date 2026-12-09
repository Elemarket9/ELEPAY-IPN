-- Deployment acceptance audit. Read-only, run by the independent deployment reviewer.
-- A pass does NOT prove MFA, dual-control broker enforcement or network isolation.
-- Intentionally fails on the disposable superuser-owned CI database.
\set ON_ERROR_STOP on
BEGIN READ ONLY;
DO $audit$
DECLARE unsafe text;
BEGIN
 SELECT string_agg(DISTINCT r.rolname,', ') INTO unsafe
 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace JOIN pg_roles r ON r.oid=c.relowner
 WHERE n.nspname='public' AND c.relkind IN ('r','p','v','m','S','f')
 AND (r.rolcanlogin OR r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolbypassrls OR r.rolreplication);
 IF unsafe IS NOT NULL THEN RAISE EXCEPTION 'unsafe public object owner(s): %',unsafe; END IF;
 SELECT string_agg(DISTINCT r.rolname,', ') INTO unsafe
 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace JOIN pg_roles r ON r.oid=p.proowner
 WHERE n.nspname='public' AND p.prosecdef AND (r.rolcanlogin OR r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolbypassrls OR r.rolreplication);
 IF unsafe IS NOT NULL THEN RAISE EXCEPTION 'unsafe SECURITY DEFINER owner(s): %',unsafe; END IF;
 -- Explicit membership graph, not superusers' implicit pg_has_role membership.
 WITH RECURSIVE groups AS (
  SELECT oid FROM pg_roles WHERE rolname IN ('ipn_app','ipn_gateway','ipn_authority','ipn_finality',
    'ipn_security_monitor','ipn_security_auditor','ipn_risk_worker','ipn_risk_reader','ipn_recovery_reader',
    'ipn_witness','ipn_claim_intake','ipn_claim_platform_reader','ipn_claim_webhook','ipn_telemetry_reader')
 ), memberships(login,grp) AS (
  SELECT oid,oid FROM groups
  UNION SELECT m.member,x.grp FROM memberships x JOIN pg_auth_members m ON m.roleid=x.login
 )
 SELECT string_agg(DISTINCT r.rolname,', ') INTO unsafe
 FROM pg_roles r WHERE r.rolcanlogin AND EXISTS(SELECT 1 FROM memberships m WHERE m.login=r.oid)
 AND (r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolbypassrls OR r.rolreplication
 OR EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND pg_has_role(r.oid,c.relowner,'MEMBER'))
 OR EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public' AND p.prosecdef AND pg_has_role(r.oid,p.proowner,'MEMBER'))
 OR has_schema_privilege(r.oid,'public','CREATE'));
 IF unsafe IS NOT NULL THEN RAISE EXCEPTION 'runtime inherits ownership or administrative privileges: %',unsafe; END IF;
 WITH RECURSIVE groups AS (
  SELECT oid FROM pg_roles WHERE rolname IN ('ipn_app','ipn_gateway','ipn_authority','ipn_finality',
    'ipn_maker','ipn_checker','ipn_emergency','ipn_security_monitor','ipn_security_auditor',
    'ipn_risk_worker','ipn_risk_reader','ipn_recovery_reader','ipn_witness',
    'ipn_claim_intake','ipn_claim_platform_reader','ipn_claim_webhook','ipn_telemetry_reader')
 ), memberships(login,grp) AS (
  SELECT oid,oid FROM groups
  UNION SELECT m.member,x.grp FROM memberships x JOIN pg_auth_members m ON m.roleid=x.login
 )
 SELECT string_agg(r.rolname,', ') INTO unsafe FROM pg_roles r WHERE r.rolcanlogin AND
 (SELECT count(DISTINCT m.grp) FROM memberships m WHERE m.login=r.oid)>1;
 IF unsafe IS NOT NULL THEN RAISE EXCEPTION 'overlapping service or governance roles: %',unsafe; END IF;
 IF has_function_privilege('ipn_claim_webhook','public.ipn_reserve(text,text,uuid,numeric,text,uuid)','EXECUTE')
 OR has_function_privilege('ipn_claim_webhook','public.ipn_decide(text,uuid,boolean)','EXECUTE')
 OR has_function_privilege('ipn_claim_intake','public.ipn_reserve(text,text,uuid,numeric,text,uuid)','EXECUTE')
 OR has_function_privilege('ipn_claim_intake','public.ipn_decide(text,uuid,boolean)','EXECUTE')
 OR has_function_privilege('ipn_claim_platform_reader','public.ipn_reserve(text,text,uuid,numeric,text,uuid)','EXECUTE')
 OR has_function_privilege('ipn_claim_platform_reader','public.ipn_decide(text,uuid,boolean)','EXECUTE')
 OR has_function_privilege('ipn_telemetry_reader','public.ipn_reserve(text,text,uuid,numeric,text,uuid)','EXECUTE')
 OR has_function_privilege('ipn_telemetry_reader','public.ipn_decide(text,uuid,boolean)','EXECUTE')
 OR has_function_privilege('ipn_app','public.authority_record(text,uuid,text,jsonb)','EXECUTE')
 OR has_function_privilege('ipn_gateway','public.authority_record(text,uuid,text,jsonb)','EXECUTE')
 OR has_function_privilege('ipn_authority','public.ipn_decide(text,uuid,boolean)','EXECUTE')
 OR has_function_privilege('ipn_authority','public.ipn_reserve(text,text,uuid,numeric,text,uuid)','EXECUTE')
 THEN RAISE EXCEPTION 'financial authority role overlap'; END IF;
END
$audit$;
ROLLBACK;
\echo PASS: database role separation checks (external MFA, broker and network checks still required)
