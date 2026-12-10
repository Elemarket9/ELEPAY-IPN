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

/** Shadow-only risk intelligence. This service has no financial or governance authority. */
public final class FinancialRiskService {
    private FinancialRiskService(){}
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
        try(var db=Database.pooled("IPN_RISK_DB","risk",Settings.getInt(Settings.Key.POOL_RISK))){
        checkReady(db);
        var stop=new CountDownLatch(1);
        var lastPassNanos=new java.util.concurrent.atomic.AtomicLong(System.nanoTime());
        Runtime.getRuntime().addShutdownHook(new Thread(stop::countDown));
        try(var health=com.elepay.ipn.kernel.HealthServer.startIfConfigured("risk",java.util.Map.of(
            "database",com.elepay.ipn.kernel.HealthServer.database(db),
            "privileges",()->checkReady(db),
            "worker",()->{
                long maxAgeMs=Math.max(Settings.get(Settings.Key.RISK_POLL_MS)*3L,Settings.get(Settings.Key.DB_STATEMENT_TIMEOUT_MS));
                if(System.nanoTime()-lastPassNanos.get()>maxAgeMs*1_000_000L)throw new IllegalStateException("risk worker stalled");
            }),()->Database.poolMetrics(db));
            var worker=Executors.newSingleThreadScheduledExecutor()){
            if(health!=null)System.out.println("Health endpoint active on port "+health.port());
            worker.scheduleWithFixedDelay(()->{
                try{
                    for(String actor:members(db)){
                        try{
                            int liquidity=observeLiquidity(db,actor);
                            if(liquidity>0)System.err.println("IPN liquidity review: "+actor+" signals="+liquidity);
                            for(int i=0;i<Settings.getInt(Settings.Key.RISK_BATCH);i++){
                                int score=evaluate(db,actor);
                                if(score<0)break;
                                if(score>=Settings.getInt(Settings.Key.RISK_LOG_SCORE))System.err.println("IPN risk review: "+actor+" score="+score);
                            }
                        }catch(SQLException|RuntimeException failure){System.err.println("Risk evaluation deferred: "+actor+" "+com.elepay.ipn.kernel.AuditLog.failureCode(failure));}
                    }
                    if(observeNetwork(db))System.err.println("IPN cross-member cryptographic correlation review");
                    lastPassNanos.set(System.nanoTime());
                }catch(SQLException|RuntimeException failure){System.err.println("Risk service unavailable: "+com.elepay.ipn.kernel.AuditLog.failureCode(failure));}
            },0,Settings.get(Settings.Key.RISK_POLL_MS),TimeUnit.MILLISECONDS);
            try{stop.await();}finally{worker.shutdownNow();}
        }
        }
    }
    public static void checkReady(DataSource db)throws SQLException{
        try(var c=db.getConnection();var p=c.prepareStatement("""
            SELECT risk_authorized(true) AND NOT has_schema_privilege(session_user,'public','CREATE')
            AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_class t JOIN pg_catalog.pg_namespace n ON n.oid=t.relnamespace
            WHERE n.nspname='public' AND t.relkind IN ('r','p','v','m','f')
            AND (has_table_privilege(session_user,t.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES')
              OR has_any_column_privilege(session_user,t.oid,'SELECT,INSERT,UPDATE,REFERENCES')))
            """)){
            p.setQueryTimeout(Settings.queryTimeoutSeconds());
            try(var r=p.executeQuery()){
                if(!r.next()||!r.getBoolean(1))throw new IllegalStateException("restricted risk worker required");
            }
        }
    }
    static List<String> members(DataSource db)throws SQLException{
        try(var c=db.getConnection();var p=c.prepareStatement("SELECT * FROM risk_members()")){
            p.setQueryTimeout(com.elepay.ipn.kernel.Settings.queryTimeoutSeconds());try(var r=p.executeQuery()){
                var list=new ArrayList<String>();while(r.next())list.add(r.getString(1));return List.copyOf(list);
            }
        }
    }
    public static int observeLiquidity(DataSource db,String actor)throws SQLException{
        try(var c=db.getConnection();var p=c.prepareStatement("SELECT risk_liquidity_observe(?)")){
            p.setQueryTimeout(com.elepay.ipn.kernel.Settings.queryTimeoutSeconds());p.setString(1,actor);try(var r=p.executeQuery()){r.next();return r.getInt(1);}
        }
    }
    public static boolean observeNetwork(DataSource db)throws SQLException{
        try(var c=db.getConnection();var p=c.prepareStatement("SELECT risk_network_observe()")){
            p.setQueryTimeout(com.elepay.ipn.kernel.Settings.queryTimeoutSeconds());try(var r=p.executeQuery()){r.next();return r.getBoolean(1);}
        }
    }
    public static int evaluate(DataSource db,String actor)throws SQLException{
        try(var c=db.getConnection()){
            c.setAutoCommit(false);
            try{
                Settings.applyTransactionTimeouts(c,Settings.Key.MONITOR_LOCK_TIMEOUT_MS,Settings.Key.DB_STATEMENT_TIMEOUT_MS);
                try(var p=c.prepareStatement("SELECT risk_evaluate(?)")){
                    p.setString(1,actor);try(var r=p.executeQuery()){r.next();int score=r.getInt(1);c.commit();return score;}
                }
            }catch(SQLException|RuntimeException|Error failure){
                try{c.rollback();}catch(SQLException rollback){failure.addSuppressed(rollback);}throw failure;
            }
        }
    }
}
