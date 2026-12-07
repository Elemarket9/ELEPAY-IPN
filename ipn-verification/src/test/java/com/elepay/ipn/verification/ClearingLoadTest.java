package com.elepay.ipn.verification;

import com.elepay.ipn.kernel.Database;
import com.elepay.ipn.ledger.JdbcClearingStore;
import java.math.BigDecimal;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.sql.DataSource;

/**
 * Clearing-core load test (manual; scripts/run-load-test.sh). Each round first prepares signed, admitted
 * and independently authorized payments and receiver acceptances, untimed, then times only the clearing
 * work: reserve, then settle, per payment, from N concurrent workers. Rounds keep every mandate inside
 * its 120-second window.
 *
 * What it measures: the database-enforced clearing path on one PostgreSQL instance and one host.
 * What it does not: network gateways, TLS, the authority's own throughput, multi-site replication.
 */
public final class ClearingLoadTest {
    record Payment(String sender,String receiver,UUID id,String amount){}
    private static final int SAMPLE_MS=10;
    private static final List<Integer> lockSamples=Collections.synchronizedList(new ArrayList<>());
    private static final java.util.concurrent.ConcurrentHashMap<String,Integer> lockKinds=new java.util.concurrent.ConcurrentHashMap<>();

    // Do not dump JDBC messages or detail: they can include SQL values. SQLSTATE is enough to classify a failure.
    private static String failureKind(Exception failure){
        for(Throwable cause=failure;cause!=null;cause=cause.getCause()){
            if(cause instanceof SQLException sql&&sql.getSQLState()!=null)
                return failure.getClass().getSimpleName()+"[SQLSTATE="+sql.getSQLState()+"]";
        }
        return failure.getClass().getSimpleName();
    }

    public static void main(String[] args)throws Exception{
        int banks=arg(args,0,8),rounds=arg(args,1,5),perRound=arg(args,2,600),workers=arg(args,3,16),preparers=arg(args,4,8);
        com.elepay.ipn.kernel.Settings.requireMode(com.elepay.ipn.kernel.RuntimeMode.DEVELOPMENT);
        if(banks<2||banks>26||rounds<1||perRound<1||workers<1||preparers<1)throw new IllegalArgumentException("invalid load profile");
        int expected=Math.multiplyExact(rounds,perRound);
        // Hot-participant profile: this percentage of payments involve LOAD-A or LOAD-B (as sender or receiver).
        int hotPercent=arg(args,5,0);
        if(hotPercent<0||hotPercent>100)throw new IllegalArgumentException("hot percent must be 0..100");
        System.out.println("profile: "+banks+" banks, "+workers+" workers, hot share "+hotPercent+"%, stripes "+arg(args,6,1));
        var owner=Database.dataSource("IPN_OWNER");
        javax.sql.DataSource runtime=System.getenv("IPN_LOAD_UNPOOLED")!=null?Database.dataSource("IPN_DB"):Database.pooled("IPN_DB","load",workers+2);
        List<String> ids=new ArrayList<>();
        for(int i=0;i<banks;i++)ids.add("LOAD-"+(char)('A'+i));
        try(var c=owner.getConnection();var s=c.createStatement()){
            s.execute("INSERT INTO participants(id,daily_limit,per_transfer) SELECT x,1000000000,10000 FROM unnest(ARRAY['"+String.join("','",ids)+"']) x");
            s.execute("INSERT INTO positions(participant,opening,available) SELECT id,100000000,100000000 FROM participants WHERE id LIKE 'LOAD-%'");
            // Striped positions (V047): stripes per load participant, default 1.
            int stripes=arg(args,6,1);
            if(stripes>1)try(var set=c.prepareStatement("SELECT ipn_set_position_stripes(?,?)")){
                for(String id:ids){set.setString(1,id);set.setInt(2,stripes);set.execute();}
            }
        }
        var ledger=new JdbcClearingStore(runtime);
        BigDecimal total0=sum(owner);
        List<Long> latencies=Collections.synchronizedList(new ArrayList<>());
        AtomicInteger failures=new AtomicInteger();var failureKinds=new ConcurrentLinkedQueue<String>();
        long clearingNanos=0,prepNanos=0;int settled=0;
        var fixtures=new ArrayList<TestMandates>();for(int i=0;i<preparers;i++)fixtures.add(new TestMandates(owner));
        // Provision once, before concurrent preparation. Each fixture has separate keys but shares the
        // single active gateway identity. Do not race CREATE ROLE / gateway_principals.
        for(String id:ids)fixtures.getFirst().gatewayLogin(id);
        for(var fixture:fixtures){
            for(String id:ids)fixture.signer(id);
            // All fixtures use the same authority login. Concurrent CREATE ROLE can raise 23505, not duplicate_object.
            fixture.prepareAuthority();
        }
        for(int round=1;round<=rounds;round++){
            // Prepare (untimed for the clearing figure): signed debit + signed receiver acceptance, both verified.
            var batch=new ConcurrentLinkedQueue<Payment>();
            var prep=Executors.newFixedThreadPool(preparers);AtomicInteger next=new AtomicInteger();
            long p0=System.nanoTime();
            for(int t=0;t<preparers;t++){var fx=fixtures.get(t);prep.submit(()->{
                var r=ThreadLocalRandom.current();
                while(next.getAndIncrement()<perRound){
                    String s=ids.get(r.nextInt(banks)),d;do{d=ids.get(r.nextInt(banks));}while(d.equals(s));
                    if(r.nextInt(100)<hotPercent){       // one side is a hot participant
                        String hot=ids.get(r.nextInt(2)),other;do{other=ids.get(r.nextInt(banks));}while(other.equals(hot));
                        if(r.nextBoolean()){s=hot;d=other;}else{s=other;d=hot;}
                    }
                    var p=new Payment(s,d,UUID.randomUUID(),r.nextInt(1,900)+"."+String.format("%02d",r.nextInt(100)));
                    try{if(fx.authorize(p.sender(),p.receiver(),p.id(),p.amount())
                            &&fx.authorizeDecision(p.receiver(),p.id(),JdbcClearingStore.Decision.ACCEPT))batch.add(p);}
                    catch(Exception e){failureKinds.add("prepare:"+failureKind(e));}
                }
                return null;
            });}
            prep.shutdown();if(!prep.awaitTermination(10,TimeUnit.MINUTES)){prep.shutdownNow();throw new IllegalStateException("preparation timed out");}
            long prepRound=System.nanoTime()-p0;prepNanos+=prepRound;
            // Timed clearing: reserve then settle each payment.
            var work=Executors.newFixedThreadPool(workers);AtomicInteger done=new AtomicInteger();
            int size=batch.size();
            if(size!=perRound){work.shutdownNow();throw new AssertionError("incomplete preparation: "+size+"/"+perRound+" "+failureKinds.stream().distinct().limit(5).toList());}
            var sampling=new java.util.concurrent.atomic.AtomicBoolean(true);
            var sampler=Thread.ofPlatform().daemon().start(()->{   // backends waiting on a row or advisory lock
                try(var c=owner.getConnection();var q=c.prepareStatement("""
                        SELECT l.locktype||' '||coalesce(l.relation::regclass::text,'')||' '||l.mode||' | '||left(regexp_replace(a.query,'\\s+',' ','g'),48)
                        FROM pg_locks l JOIN pg_stat_activity a ON a.pid=l.pid WHERE NOT l.granted""")){
                    while(sampling.get()){
                        int n=0;try(var r=q.executeQuery()){while(r.next()){n++;lockKinds.merge(r.getString(1),1,Integer::sum);}}
                        lockSamples.add(n);Thread.sleep(SAMPLE_MS);
                    }
                }catch(Exception e){/* sampling is best effort */}
            });
            long c0=System.nanoTime();
            for(int t=0;t<workers;t++)work.submit(()->{
                Payment p;
                while((p=batch.poll())!=null){
                    long t0=System.nanoTime();
                    try{
                        ledger.reserve(p.sender(),p.receiver(),p.id(),p.amount());
                        if(ledger.decide(p.receiver(),p.id(),JdbcClearingStore.Decision.ACCEPT).state()!=JdbcClearingStore.State.SETTLED_FINAL)
                            throw new IllegalStateException("not settled");
                        latencies.add(System.nanoTime()-t0);done.incrementAndGet();
                    }catch(Exception e){failures.incrementAndGet();failureKinds.add("clear:"+e.getClass().getSimpleName()+":"+e.getMessage());}
                }
                return null;
            });
            work.shutdown();boolean completed=work.awaitTermination(10,TimeUnit.MINUTES);
            if(!completed)work.shutdownNow();
            sampling.set(false);sampler.interrupt();sampler.join();
            if(!completed)throw new AssertionError("clearing timed out");
            long clearRound=System.nanoTime()-c0;clearingNanos+=clearRound;settled+=done.get();
            System.out.printf("round %d: prepared %d in %.1fs; settled %d in %.2fs (%.0f payments/s)%n",
                round,size,prepRound/1e9,done.get(),clearRound/1e9,done.get()/(clearRound/1e9));
        }
        var sorted=new ArrayList<>(latencies);Collections.sort(sorted);
        System.out.println("---");
        System.out.printf("clearing throughput: %.0f settled payments/s (reserve + settle), %d workers, %d banks%n",settled/(clearingNanos/1e9),workers,banks);
        System.out.printf("clearing latency per payment: p50 %.1f ms, p95 %.1f ms, p99 %.1f ms, max %.1f ms%n",
            pct(sorted,50),pct(sorted,95),pct(sorted,99),sorted.isEmpty()?0:sorted.getLast()/1e6);
        System.out.printf("preparation (signing, admission, independent authority; test harness): %.0f payments/s%n",settled/(prepNanos/1e9));
        System.out.printf("lock waits: on average %.2f backends waiting on locks, peak %d (sampled every %d ms); hot share %d%%%n",
            lockSamples.stream().mapToInt(Integer::intValue).average().orElse(0),lockSamples.stream().mapToInt(Integer::intValue).max().orElse(0),SAMPLE_MS,hotPercent);
        lockKinds.entrySet().stream().sorted((x,y)->y.getValue()-x.getValue()).limit(6)
            .forEach(e->System.out.printf("  waiting %6d samples: %s%n",e.getValue(),e.getKey()));
        System.out.println("failures: "+failures.get()+" "+failureKinds.stream().distinct().limit(5).toList());
        BigDecimal total1=sum(owner);
        boolean conserved=total0.compareTo(total1)==0,reconciled=ledger.reconcile();
        System.out.println("conservation: "+(conserved?"OK":"BROKEN "+total0+" -> "+total1)+"; reconcile: "+reconciled);
        if(settled!=expected||failures.get()!=0||!conserved||!reconciled)throw new AssertionError("load acceptance failed: "+settled+"/"+expected);
        if(runtime instanceof AutoCloseable closeable)closeable.close();
    }
    private static int arg(String[] a,int i,int d){return a.length>i?Integer.parseInt(a[i]):d;}
    private static double pct(List<Long> s,int p){return s.isEmpty()?0:s.get(Math.min(s.size()-1,(int)Math.ceil(p/100.0*s.size())-1))/1e6;}
    private static BigDecimal sum(DataSource ds)throws SQLException{
        try(var c=ds.getConnection();var s=c.createStatement();var r=s.executeQuery("SELECT sum(available+reserved) FROM positions WHERE participant LIKE 'LOAD-%'")){r.next();return r.getBigDecimal(1);}
    }
}
