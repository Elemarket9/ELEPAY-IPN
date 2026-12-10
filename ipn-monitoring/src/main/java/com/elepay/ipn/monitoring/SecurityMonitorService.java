package com.elepay.ipn.monitoring;

import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.kernel.Database;

import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import javax.sql.DataSource;

/** Separate monitor process. Automatic authority is limited to a participant-scoped pause. */
public final class SecurityMonitorService {
    private SecurityMonitorService(){}
    public static void main(String[] args)throws Exception{
        com.elepay.ipn.kernel.Settings.requireMode(com.elepay.ipn.kernel.RuntimeMode.DEVELOPMENT);
        run(args);
    }
    public static void productionMain(String[] args)throws Exception{
        com.elepay.ipn.kernel.Settings.requireMode(com.elepay.ipn.kernel.RuntimeMode.PRODUCTION);
        com.elepay.ipn.kernel.RuntimeMode.requireProductionReady(System.getenv());
        run(args);
    }
    private static void run(String[] args)throws Exception{
        if(args.length!=0)throw new IllegalArgumentException("takes no arguments");
        try(var db=Database.pooled("IPN_SECURITY_DB","security-monitor",Settings.getInt(Settings.Key.POOL_SECURITY_MONITOR))){
        checkReady(db);
        var stop=new CountDownLatch(1);
        var lastPassNanos=new java.util.concurrent.atomic.AtomicLong(System.nanoTime());
        Runtime.getRuntime().addShutdownHook(new Thread(stop::countDown));
        try(var health=com.elepay.ipn.kernel.HealthServer.startIfConfigured("security-monitor",java.util.Map.of(
            "database",com.elepay.ipn.kernel.HealthServer.database(db),
            "privileges",()->checkReady(db),
            "worker",()->{
                long maxAgeMs=Math.max(Settings.get(Settings.Key.SECURITY_MONITOR_POLL_MS)*3L,Settings.get(Settings.Key.DB_STATEMENT_TIMEOUT_MS));
                if(System.nanoTime()-lastPassNanos.get()>maxAgeMs*1_000_000L)throw new IllegalStateException("security monitor worker stalled");
            }),()->Database.poolMetrics(db));
            var worker=Executors.newSingleThreadScheduledExecutor()){
            if(health!=null)System.out.println("Health endpoint active on port "+health.port());
            worker.scheduleWithFixedDelay(()->{
                try{
                    for(String actor:members(db)){
                        try{
                            String action=evaluate(db,actor);
                            if(!"NONE".equals(action))System.err.println("IPN security incident: "+actor+" "+action);
                        }catch(SQLException|RuntimeException failure){System.err.println("Security evaluation deferred: "+actor+" "+com.elepay.ipn.kernel.AuditLog.failureCode(failure));}
                    }
                    lastPassNanos.set(System.nanoTime());
                }catch(SQLException|RuntimeException failure){System.err.println("Security monitor unavailable: "+com.elepay.ipn.kernel.AuditLog.failureCode(failure));}
            },0,Settings.get(Settings.Key.SECURITY_MONITOR_POLL_MS),TimeUnit.MILLISECONDS);
            try{stop.await();}finally{worker.shutdownNow();}
        }
        }
    }
    public static void checkReady(DataSource db)throws SQLException{
        try(var c=db.getConnection();var p=c.prepareStatement("""
            SELECT security_monitor_authorized() AND NOT has_schema_privilege(session_user,'public','CREATE')
            AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_class t JOIN pg_catalog.pg_namespace n ON n.oid=t.relnamespace
            WHERE n.nspname='public' AND t.relkind IN ('r','p','v','m','f')
            AND (has_table_privilege(session_user,t.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES')
              OR has_any_column_privilege(session_user,t.oid,'SELECT,INSERT,UPDATE,REFERENCES')))
            """)){
            p.setQueryTimeout(Settings.queryTimeoutSeconds());
            try(var r=p.executeQuery()){
                if(!r.next()||!r.getBoolean(1))throw new IllegalStateException("restricted security monitor required");
            }
        }
    }
    public static List<String> members(DataSource db)throws SQLException{
        try(var c=db.getConnection();var p=c.prepareStatement("SELECT * FROM security_members()")){
            p.setQueryTimeout(com.elepay.ipn.kernel.Settings.queryTimeoutSeconds());try(var r=p.executeQuery()){
                var list=new ArrayList<String>();while(r.next())list.add(r.getString(1));return List.copyOf(list);
            }
        }
    }
    public static String evaluate(DataSource db,String actor)throws SQLException{
        try(var c=db.getConnection()){
            c.setAutoCommit(false);
            try{
                Settings.applyTransactionTimeouts(c,Settings.Key.MONITOR_LOCK_TIMEOUT_MS,Settings.Key.DB_STATEMENT_TIMEOUT_MS);
                try(var p=c.prepareStatement("SELECT security_evaluate(?)")){
                    p.setString(1,actor);try(var r=p.executeQuery()){r.next();String result=r.getString(1);c.commit();return result;}
                }
            }catch(SQLException|RuntimeException|Error failure){
                try{c.rollback();}catch(SQLException rollback){failure.addSuppressed(rollback);}throw failure;
            }
        }
    }
}
