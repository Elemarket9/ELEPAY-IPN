package com.elepay.ipn.clearing;

import com.elepay.ipn.kernel.*;
import com.elepay.ipn.ledger.ClaimReservations;
import com.elepay.ipn.ledger.RuntimeIsolation;
import java.sql.SQLException;
import java.sql.Types;
import java.util.*;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import javax.sql.DataSource;

/** All completion state is durable in existing immutable receipts. In-memory page cursors only improve fairness. */
public final class ClaimRecoveryWorker{
    private enum Action{RESERVE,BEGIN_LOCAL,EXPIRE,FINISH_LOCAL}
    private final DataSource db;
    private final ClaimReservations reservations;
    private final String actor;
    private final int limit;
    private final Map<Action,UUID> cursors=new EnumMap<>(Action.class);
    public record Pass(int examined,int completed,int deferred){}
    /** noncreditHeld: same-bank attempts closed with verified non-credit evidence whose funds are still reserved (V088). */
    public record Backlog(long staleFunding,long unknownLocalCredit,long expiredUnreleased,long noncreditHeld){}
    public ClaimRecoveryWorker(DataSource db,String actor,int limit)throws SQLException{
        this.db=Objects.requireNonNull(db);ParticipantProtocol.validateActor(actor);
        if(limit<1||limit>Settings.Key.CLEARING_PAYMENT_BATCH.max())throw new IllegalArgumentException("claim recovery page");
        this.actor=actor;this.limit=limit;this.reservations=new ClaimReservations(db);
        RuntimeIsolation.check(db);
    }
    public Pass runOnce()throws SQLException{
        WorkerRecovery.check(db);
        int examined=0,completed=0,deferred=0;
        // Give local credit completion, local dispatch, and expiry their own pages rather than starving them behind intake.
        for(var action:List.of(Action.FINISH_LOCAL,Action.BEGIN_LOCAL,Action.EXPIRE,Action.RESERVE)){
            var candidates=page(action,cursors.get(action));
            for(UUID id:candidates){
                examined++;
                try{
                    switch(action){
                        case RESERVE->reservations.reserve(id);
                        case BEGIN_LOCAL->reservations.beginLocal(id);
                        case EXPIRE->reservations.expire(id);
                        case FINISH_LOCAL->reservations.finishLocal(id);
                    }
                    completed++;
                }catch(SQLException e){
                    // Never suppress infrastructure, privilege, or unexpected database errors.
                    String state=e.getSQLState();
                    if(state==null||!Set.of("P3403","P3404","P3405","P3407","P3501","P3503","P1001").contains(state))throw e;
                    deferred++;
                }
                cursors.put(action,id);
            }
            if(candidates.size()<limit)cursors.remove(action);
        }
        return new Pass(examined,completed,deferred);
    }
    private List<UUID> page(Action action,UUID after)throws SQLException{
        try(var c=db.getConnection()){
            SigningDomain.current().requireDatabase(c);
            String sql=action==Action.BEGIN_LOCAL
                ?"SELECT attempt_id FROM public.claim_worker_local_begin_candidates(?,?,?)"
                :"SELECT claim_id FROM public.claim_worker_candidates(?,?,?,?)";
            try(var p=c.prepareStatement(sql)){
                int idx=1;
                p.setString(idx++,actor);
                if(action!=Action.BEGIN_LOCAL)p.setString(idx++,action.name());
                if(after==null)p.setNull(idx++,Types.OTHER);else p.setObject(idx++,after);
                p.setInt(idx,limit);p.setQueryTimeout(Settings.queryTimeoutSeconds());
                var result=new ArrayList<UUID>();
                try(var r=p.executeQuery()){while(r.next())result.add(r.getObject(1,UUID.class));}
                return List.copyOf(result);
            }
        }
    }
    public Backlog backlog()throws SQLException{
        try(var c=db.getConnection()){
            SigningDomain.current().requireDatabase(c);
            try(var p=c.prepareStatement("SELECT * FROM public.claim_worker_backlog(?)")){
                p.setString(1,actor);p.setQueryTimeout(Settings.queryTimeoutSeconds());
                try(var r=p.executeQuery()){
                    if(!r.next())throw new SQLException("missing claim backlog");
                    return new Backlog(r.getLong(1),r.getLong(2),r.getLong(3),r.getLong(4));
                }
            }
        }
    }
    static void runLoop(ClaimRecoveryWorker worker,int pollMs,long sampleIntervalNanos,CountDownLatch stop){
        Backlog last=null;
        long lastSample=0;
        while(stop.getCount()>0&&!Thread.currentThread().isInterrupted()){
            try{
                var pass=worker.runOnce();
                if(pass.examined()>0)System.out.println("Claim recovery pass: "+pass);
                long now=System.nanoTime();
                if(last==null||now-lastSample>=sampleIntervalNanos){
                    var backlog=worker.backlog();
                    if(!backlog.equals(last))System.out.println("Claim recovery backlog: "+backlog);
                    last=backlog;lastSample=now;
                }
            }catch(SQLException|RuntimeException failure){
                System.err.println("Claim recovery unavailable: "+AuditLog.failureCode(failure));
                // The next pass rechecks journal and recovery fences. No money operation is retried blindly.
            }
            try{
                if(stop.await(pollMs,TimeUnit.MILLISECONDS))break;
            }catch(InterruptedException interrupted){
                Thread.currentThread().interrupt();
                break;
            }
        }
    }
    public static void main(String[] args)throws Exception{
        Settings.requireMode(RuntimeMode.PRODUCTION);RuntimeMode.requireProductionReady(System.getenv());Settings.validate();
        if(args.length!=1)throw new IllegalArgumentException("claim-clearing-production PARTICIPANT");
        if(System.getenv().keySet().stream().anyMatch(k->k.endsWith("_DB_URL")&&!k.equals("IPN_DB_URL"))||
            System.getenv().containsKey("IPN_OWNER_URL"))throw new IllegalStateException("isolated clearing host required");
        var worker=new ClaimRecoveryWorker(Database.dataSource("IPN_DB"),args[0],Settings.getInt(Settings.Key.CLEARING_PAYMENT_BATCH));
        int poll=Settings.getInt(Settings.Key.CLEARING_SWEEP_MS);
        long sampleInterval=java.time.Duration.ofSeconds(Settings.getInt(Settings.Key.CLEARING_METRICS_WINDOW_SECONDS)).toNanos();
        var stop=new CountDownLatch(1);
        var done=new CountDownLatch(1);
        Runtime.getRuntime().addShutdownHook(new Thread(()->{
            stop.countDown();
            try{done.await(Settings.get(Settings.Key.HTTP_SHUTDOWN_DRAIN_SECONDS),TimeUnit.SECONDS);}
            catch(InterruptedException ignored){Thread.currentThread().interrupt();}
        },"claim-recovery-shutdown"));
        try{
            runLoop(worker,poll,sampleInterval,stop);
        }finally{
            done.countDown();
        }
    }
}
