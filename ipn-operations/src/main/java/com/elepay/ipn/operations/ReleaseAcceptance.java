package com.elepay.ipn.operations;

import com.elepay.ipn.kernel.Database;
import com.elepay.ipn.kernel.RuntimeMode;
import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.kernel.SigningDomain;
import java.sql.Connection;
import java.sql.SQLException;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.List;
import javax.sql.DataSource;

/** Read-only technical preflight, not certification. Run offline, against a fenced production candidate. */
public final class ReleaseAcceptance {
    private ReleaseAcceptance(){}
    public record Check(String control,boolean passed){}
    public static List<Check> inspect(DataSource db)throws SQLException,GeneralSecurityException{
        try(var c=db.getConnection()){
            c.setReadOnly(true);c.setTransactionIsolation(Connection.TRANSACTION_REPEATABLE_READ);c.setAutoCommit(false);
            Settings.applyTransactionTimeouts(c,Settings.Key.DB_LOCK_TIMEOUT_MS,Settings.Key.RECOVERY_STATEMENT_TIMEOUT_MS);
            try(var p=c.prepareStatement("SELECT recovery_reader_authorized()");var r=p.executeQuery()){
                if(!r.next()||!r.getBoolean(1))throw new GeneralSecurityException("exclusive offline recovery reader required");
            }
            SigningDomain.current().requireDatabase(c);
            // Explicit membership graph, not superusers' implicit pg_has_role membership. Cluster administrators
            // remain a separate external privileged-access boundary and are not treated as service accounts.
            var checks=new ArrayList<Check>();
            try(var p=c.prepareStatement("""
                WITH RECURSIVE groups AS (
                  SELECT oid FROM pg_roles WHERE rolname IN ('ipn_app','ipn_gateway','ipn_authority','ipn_finality',
                    'ipn_maker','ipn_checker','ipn_emergency','ipn_security_monitor','ipn_security_auditor',
                    'ipn_risk_worker','ipn_risk_reader','ipn_recovery_reader','ipn_witness',
                    'ipn_claim_intake','ipn_claim_platform_reader','ipn_claim_webhook','ipn_telemetry_reader')
                ), memberships(login,grp) AS (
                  SELECT oid,oid FROM groups
                  UNION SELECT m.member,x.grp FROM memberships x JOIN pg_auth_members m ON m.roleid=x.login
                ), owners AS (
                  SELECT t.relowner AS oid FROM pg_class t JOIN pg_namespace n ON n.oid=t.relnamespace
                  WHERE n.nspname='public' AND t.relkind IN ('r','p','v','m','S','f')
                  UNION SELECT p.proowner FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
                  WHERE n.nspname='public' AND p.prosecdef
                ), service_logins AS (
                  SELECT r.* FROM pg_roles r WHERE r.rolcanlogin AND EXISTS(SELECT 1 FROM memberships m WHERE m.login=r.oid)
                )
                SELECT 'production_network' AS control, public.ipn_network_id() IS NOT NULL AS passed
                UNION ALL SELECT 'primary', NOT pg_is_in_recovery()
                UNION ALL SELECT 'recovery_fence', coalesce((SELECT recovering AND paused FROM recovery_status()),false)
                UNION ALL SELECT 'server_fsync', current_setting('fsync')='on'
                UNION ALL SELECT 'full_page_writes', current_setting('full_page_writes')='on'
                UNION ALL SELECT 'synchronous_commit_session', current_setting('synchronous_commit') IN ('on','remote_apply')
                UNION ALL SELECT 'synchronous_standby_configured', btrim(current_setting('synchronous_standby_names'))<>''
                UNION ALL SELECT 'wal_level', current_setting('wal_level') IN ('replica','logical')
                UNION ALL SELECT 'non_login_object_owners', NOT EXISTS(
                   SELECT 1 FROM owners o JOIN pg_roles r ON r.oid=o.oid
                   WHERE r.rolcanlogin OR r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls)
                UNION ALL SELECT 'exclusive_service_logins', NOT EXISTS(
                   SELECT 1 FROM service_logins r WHERE (SELECT count(*) FROM memberships m WHERE m.login=r.oid)>1)
                UNION ALL SELECT 'restricted_service_logins', NOT EXISTS(
                   SELECT 1 FROM service_logins r WHERE r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication
                    OR r.rolbypassrls OR has_schema_privilege(r.oid,'public','CREATE')
                    OR EXISTS(SELECT 1 FROM owners o WHERE pg_has_role(r.oid,o.oid,'MEMBER')))
                UNION ALL SELECT 'no_public_security_definer_execute', NOT EXISTS(
                   SELECT 1 FROM pg_proc f JOIN pg_namespace n ON n.oid=f.pronamespace
                   CROSS JOIN LATERAL aclexplode(coalesce(f.proacl,acldefault('f',f.proowner))) a
                   WHERE n.nspname='public' AND f.prosecdef AND a.grantee=0 AND a.privilege_type='EXECUTE')
                UNION ALL SELECT 'no_public_schema_create', NOT EXISTS(
                   SELECT 1 FROM pg_namespace n CROSS JOIN LATERAL aclexplode(coalesce(n.nspacl,acldefault('n',n.nspowner))) a
                   WHERE n.nspname='public' AND a.grantee=0 AND a.privilege_type='CREATE')
                UNION ALL SELECT 'financial_role_separation',
                   NOT has_function_privilege('ipn_app','public.authority_record(text,uuid,text,jsonb)','EXECUTE')
                   AND NOT has_function_privilege('ipn_gateway','public.authority_record(text,uuid,text,jsonb)','EXECUTE')
                   AND NOT has_function_privilege('ipn_authority','public.ipn_reserve(text,text,uuid,numeric,text,uuid)','EXECUTE')
                   AND NOT has_function_privilege('ipn_authority','public.ipn_decide(text,uuid,boolean)','EXECUTE')
                   AND NOT has_function_privilege('ipn_claim_intake','public.ipn_reserve(text,text,uuid,numeric,text,uuid)','EXECUTE')
                   AND NOT has_function_privilege('ipn_claim_intake','public.ipn_decide(text,uuid,boolean)','EXECUTE')
                   AND NOT has_function_privilege('ipn_claim_webhook','public.ipn_reserve(text,text,uuid,numeric,text,uuid)','EXECUTE')
                   AND NOT has_function_privilege('ipn_claim_webhook','public.ipn_decide(text,uuid,boolean)','EXECUTE')
                   AND NOT has_function_privilege('ipn_claim_platform_reader','public.ipn_reserve(text,text,uuid,numeric,text,uuid)','EXECUTE')
                   AND NOT has_function_privilege('ipn_claim_platform_reader','public.ipn_decide(text,uuid,boolean)','EXECUTE')
                   AND NOT has_function_privilege('ipn_telemetry_reader','public.ipn_reserve(text,text,uuid,numeric,text,uuid)','EXECUTE')
                   AND NOT has_function_privilege('ipn_telemetry_reader','public.ipn_decide(text,uuid,boolean)','EXECUTE')
                ORDER BY control
                """);var r=p.executeQuery()){
                while(r.next())checks.add(new Check(r.getString(1),Boolean.TRUE.equals(r.getObject(2))));
            }
            if(checks.isEmpty())throw new GeneralSecurityException("missing release checks");
            c.commit();return List.copyOf(checks);
        }
    }
    public static void main(String[] args)throws Exception{
        Settings.requireMode(RuntimeMode.PRODUCTION);
        RuntimeMode.requireProductionReady(System.getenv());
        Settings.validate();
        if(args.length!=1||!args[0].matches("[0-9a-f]{64}"))throw new IllegalArgumentException("Usage: release-preflight-production EXPECTED_EXTERNAL_CHECKPOINT");
        var db=Database.dataSource("IPN_RECOVERY_DB");
        var checks=inspect(db);
        for(var check:checks)System.out.println((check.passed()?"PASS ":"FAIL ")+check.control());
        if(checks.stream().anyMatch(c->!c.passed()))throw new GeneralSecurityException("technical release preflight failed");
        var checkpoint=RecoveryCheckpoint.capture(db);
        if(!checkpoint.digest().equals(args[0]))throw new GeneralSecurityException("external checkpoint mismatch");
        System.out.println("PASS logical checkpoint and ledger reconciliation");
        System.out.println("TECHNICAL PREFLIGHT ONLY: independent security, HSM, bank, failover and regulatory acceptance remain required");
    }
}
