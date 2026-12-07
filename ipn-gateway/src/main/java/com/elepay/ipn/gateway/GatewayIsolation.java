package com.elepay.ipn.gateway;
import java.sql.SQLException;
import javax.sql.DataSource;

/** Refuse startup with an owner, clearing, unbound or overprivileged login. */
public final class GatewayIsolation {
    private GatewayIsolation(){}
    public static void check(DataSource db,String actor)throws SQLException{check(db,actor,1);}
    /** concurrency: the gateway's worker count. Each worker holds at most one connection at a time, so the
     * login's connection limit must cover them all, or load turns into connection refusals that trip the
     * gateway's own circuit breaker. */
    public static void check(DataSource db,String actor,int concurrency)throws SQLException{
        try(var c=db.getConnection();var p=c.prepareStatement("""
            SELECT public.gateway_bound_actor()=?
              AND session_user=current_user
              AND NOT has_function_privilege(session_user,'public.ipn_reserve(text,text,uuid,numeric,text,uuid)','EXECUTE')
              AND NOT has_function_privilege(session_user,'public.ipn_decide(text,uuid,boolean)','EXECUTE')
              AND NOT has_function_privilege(session_user,'public.authority_record(text,uuid,text,jsonb)','EXECUTE')
              AND (SELECT rolconnlimit FROM pg_catalog.pg_roles WHERE rolname=session_user)>=?
              AND NOT has_schema_privilege(session_user,'public','CREATE')
              AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_class t JOIN pg_catalog.pg_namespace n ON n.oid=t.relnamespace
                WHERE n.nspname='public' AND t.relkind IN ('r','p','v','m','f')
                AND (has_table_privilege(session_user,t.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES')
                  OR has_any_column_privilege(session_user,t.oid,'SELECT,INSERT,UPDATE,REFERENCES')))
              AND NOT has_function_privilege(session_user,'public.native_locked_dispatch(text,uuid)','EXECUTE')
              AND NOT has_function_privilege(session_user,'public.claim_native_dispatch(text)','EXECUTE')
            """)){
            com.elepay.ipn.kernel.SigningDomain.current().requireDatabase(c);
            p.setQueryTimeout(com.elepay.ipn.kernel.Settings.queryTimeoutSeconds());p.setString(1,actor);p.setInt(2,concurrency);try(var r=p.executeQuery()){
                if(!r.next()||!r.getBoolean(1))throw new IllegalStateException("Use a dedicated participant gateway login with a connection limit of at least "+concurrency);
            }
        }
    }
}
