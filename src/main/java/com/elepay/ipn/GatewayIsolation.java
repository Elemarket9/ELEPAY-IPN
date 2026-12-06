package com.elepay.ipn;
import java.sql.SQLException;
import javax.sql.DataSource;

/** Refuse startup with an owner, clearing, unbound or overprivileged login. */
final class GatewayIsolation {
    private GatewayIsolation(){}
    static void check(DataSource db,String actor)throws SQLException{
        try(var c=db.getConnection();var p=c.prepareStatement("""
            SELECT public.gateway_bound_actor()=? AND current_database() ~ '^elepay_ipn_[a-z0-9_]+$'
              AND NOT has_schema_privilege(session_user,'public','CREATE')
              AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_class t JOIN pg_catalog.pg_namespace n ON n.oid=t.relnamespace
                WHERE n.nspname='public' AND t.relkind IN ('r','p','v','m','f')
                AND (has_table_privilege(session_user,t.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES')
                  OR has_any_column_privilege(session_user,t.oid,'SELECT,INSERT,UPDATE,REFERENCES')))
              AND NOT has_function_privilege(session_user,'public.native_locked_dispatch(text,uuid)','EXECUTE')
              AND NOT has_function_privilege(session_user,'public.claim_native_dispatch(text)','EXECUTE')
            """)){
            p.setString(1,actor);try(var r=p.executeQuery()){
                if(!r.next()||!r.getBoolean(1))throw new IllegalStateException("Use a dedicated participant gateway login");
            }
        }
    }
}
