package com.elepay.ipn.verification;

import com.elepay.ipn.kernel.ClearingException;
import com.elepay.ipn.kernel.Database;
import com.elepay.ipn.kernel.Money;
import com.elepay.ipn.ledger.JdbcClearingStore;

import java.math.BigDecimal;
import java.sql.SQLException;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import org.postgresql.ds.PGSimpleDataSource;
import static com.elepay.ipn.ledger.JdbcClearingStore.Decision.ACCEPT;
import static com.elepay.ipn.ledger.JdbcClearingStore.Decision.REJECT;
import static com.elepay.ipn.ledger.JdbcClearingStore.State.*;

public final class PostgresChecks {
    private final PGSimpleDataSource admin = Database.dataSource("IPN_OWNER");
    private final TestMandates mandates=new TestMandates(admin);
    private final PGSimpleDataSource runtime = Database.dataSource("IPN_DB");
    private final JdbcClearingStore store = new JdbcClearingStore(runtime);
    private int passed;

    public static void main(String[] args) throws Exception {
        new PostgresChecks().run();
    }

    private void run() throws Exception {
        run("development data cannot be relabelled production",()->{
            try(var c=admin.getConnection();var p=c.prepareStatement("INSERT INTO ipn_network_identity(network_id) VALUES(?)")){
                p.setString(1,"test-forbidden-relabel");
                try{p.executeUpdate();throw new AssertionError("populated network relabelled");}
                catch(SQLException denied){verify("23514".equals(denied.getSQLState()),"populated network rejected");}
            }
        });
        run("exact GHS precision without rounding",this::money);
        run("idempotent reservations and tenant-scoped inquiry",this::isolation);
        run("terminal outcome conflicts and one journal entry",this::finality);
        run("expired deadlines keep funding reserved",this::deadline);
        run("definitive late acceptance posts held funds",this::lateAccept);
        run("scoped deadline sweep and concurrent late acceptance",this::scopedDeadline);
        run("operator overdue sweep is per sending bank",this::sweepBySender);
        run("audit log lines and health endpoint",this::operability);
        run("no NOTIFY inside a writing transaction",this::noNotifyInCommit);
        run("concurrent duplicate reserves once",this::duplicate);
        run("concurrent prefund cannot overdraw",this::prefund);
        run("concurrent accept/reject commits only one outcome",this::decisions);
        run("concurrent reciprocal transfers preserve writer ordering",this::reciprocal);
        run("contiguous participant event cursors and no foreign events",this::cursor);
        run("event write failure rolls back finality and journal",this::rollback);
        run("database rejects terminal transition without journal evidence",this::enforceJournal);
        run("insufficient funds leaves no event or sequence increment",this::failedReserve);
        run("runtime cannot mutate journal, event stream, registry or opening balances",this::permissions);
        run("payload digest binds idempotent replay",this::payloadBinding);
        run("concurrent daily cap and replay accounting",this::dailyCap);
        run("quota rollback and independent reconciliation",this::quotaAudit);
        run("transfer identity is immutable",this::immutableTransfer);
        run("striped hot participant: 64 threads, no deadlock, exact conservation, rebalance and resize",this::stripedHotParticipant);
        run("journal, funds and outbox reconcile",() -> verify(store.reconcile(),"reconciliation"));
        System.out.println("PASS: "+passed+" Java/PostgreSQL checks");
    }

    private void money() {
        verify(Money.parse("1.2345").equals(new BigDecimal("1.2345")),"exact");
        for (String bad : List.of("0","1.12345","-2","1e1","10000000000000000"," 2"))
            expected("invalid_amount",() -> Money.parse(bad));
    }

    private void isolation() throws Exception {
        UUID id = UUID.randomUUID();
        verify(mandates.reserve(store,"BANK-A","BANK-B",id,"3.1234").state()==AWAITING,"reserve");
        verify(mandates.reserve(store,"BANK-A","BANK-B",id,"3.1234").state()==AWAITING,"safe retry");
        expected("idempotency_conflict",() -> mandates.reserve(store,"BANK-A","BANK-B",id,"3.1235"));
        expected("transfer_not_found",() -> store.inquiry("BANK-C",id));
        expected("transfer_not_found",() -> mandates.decide(store,"BANK-A",id,ACCEPT));
        mandates.decide(store,"BANK-B",id,REJECT);
    }

    private void finality() throws Exception {
        UUID id = reserve("BANK-A","BANK-B","2.0010");
        verify(mandates.decide(store,"BANK-B",id,ACCEPT).state()==SETTLED_FINAL,"settled");
        verify(mandates.decide(store,"BANK-B",id,ACCEPT).state()==SETTLED_FINAL,"safe retry");
        expected("decision_conflict",() -> mandates.decide(store,"BANK-B",id,REJECT));
        verify(queryCount("SELECT count(*) FROM journal WHERE transfer=?",id)==1,"journal uniqueness");
    }

    private void deadline() throws Exception {
        UUID id = reserve("BANK-A","BANK-B","10.1234");
        overdue(id);
        verify(store.markOverdue(100)>=1,"sweep");
        verify(store.inquiry("BANK-A",id).state()==PENDING_INQUIRY,"inquiry");
        verify(reserved("BANK-A").equals(new BigDecimal("10.1234")),"funds still held");
        verify(mandates.decide(store,"BANK-B",id,REJECT).state()==REJECTED,"release on rejection");
        verify(reserved("BANK-A").signum()==0,"funds released");
    }

    private void lateAccept() throws Exception {
        UUID id = reserve("BANK-A","BANK-B","4.1234");
        overdue(id);
        store.markOverdue(100);
        verify(mandates.decide(store,"BANK-B",id,ACCEPT).state()==SETTLED_FINAL,"late acceptance settled");
    }

    private void scopedDeadline() throws Exception {
        UUID late=reserve("BANK-A","BANK-B","3.0010");
        UUID foreign=reserve("BANK-C","BANK-B","4.0010");
        overdue(late);
        overdue(foreign);
        var start=new java.util.concurrent.CountDownLatch(1);
        try(var pool=Executors.newFixedThreadPool(3)){
            var first=pool.submit(()->{start.await();return store.markOverdue("BANK-A",10);});
            var second=pool.submit(()->{start.await();return store.markOverdue("BANK-A",10);});
            var decision=pool.submit(()->{start.await();return mandates.decide(store,"BANK-B",late,ACCEPT);});
            start.countDown();
            int expired=first.get()+second.get();
            verify(expired<=1,"only one expiry may commit");
            verify(decision.get().state()==SETTLED_FINAL,"late acceptance is authoritative");
            verify(queryCount("SELECT count(*) FROM journal WHERE transfer=?",late)==1,"late acceptance posts once");
            execute(runtime,"SELECT project_all_participant_events(NULL)");
            verify(queryCount("SELECT count(*) FROM participant_event WHERE transfer=? AND kind='INQUIRY_REQUIRED'",late)==2L*expired,
                "expiry emits both events atomically, at most once each");
        }
        verify(store.inquiry("BANK-C",foreign).state()==AWAITING,"worker leaves other senders untouched");
        verify(reserved("BANK-C").equals(new BigDecimal("4.0010")),"other sender's hold is intact");
        verify(store.markOverdue("BANK-C",10)==1,"other sender's worker can expire its transfer");
        verify(mandates.decide(store,"BANK-B",foreign,REJECT).state()==REJECTED,"definitive rejection releases its hold");
    }

    /** Operator sweep goes bank by bank: a large backlog at one sender does not starve another's overdue work. */
    private void sweepBySender() throws Exception {
        var backlog=new java.util.ArrayList<UUID>();
        for(int i=0;i<5;i++){UUID id=reserve("BANK-A","BANK-B","1.00"+i);overdue(id);backlog.add(id);}
        UUID single=reserve("BANK-C","BANK-B","2.0001");overdue(single);
        var result=store.sweepOverdueBySender(2,1);      // one pass, two per bank
        verify(result.failed().isEmpty(),"no sender failed");
        verify(store.inquiry("BANK-C",single).state()==PENDING_INQUIRY,"the small sender's overdue transfer moved in the same pass");
        long moved=backlog.stream().filter(id->{try{return store.inquiry("BANK-A",id).state()==PENDING_INQUIRY;}catch(Exception e){return false;}}).count();
        verify(moved==2,"the backlogged sender got exactly its batch ("+moved+")");
        var rest=store.sweepOverdueBySender(2,10);
        long all=backlog.stream().filter(id->{try{return store.inquiry("BANK-A",id).state()==PENDING_INQUIRY;}catch(Exception e){return false;}}).count();
        verify(all==5&&rest.failed().isEmpty(),"further passes drain the backlog");
        for(UUID id:backlog)mandates.decide(store,"BANK-B",id,REJECT);
        mandates.decide(store,"BANK-B",single,REJECT);
    }

    /** AuditLog: one JSON line per event, short codes only (free text is redacted). Health: 200 when every check
     *  passes, 503 naming the failed check without its error text. */
    private void operability() throws Exception {
        var buffer=new java.io.ByteArrayOutputStream();
        com.elepay.ipn.kernel.AuditLog.to(new java.io.PrintStream(buffer,true,java.nio.charset.StandardCharsets.UTF_8));
        UUID req=UUID.randomUUID(),uetr=UUID.randomUUID();
        com.elepay.ipn.kernel.AuditLog.event("clearing.message","BANK-A",req,uetr,"PDNG",System.nanoTime(),null);
        com.elepay.ipn.kernel.AuditLog.event("gateway.request","BANK-A",null,null,"Kofi Boateng ACCT001",System.nanoTime(),"pacs.008");
        com.elepay.ipn.kernel.AuditLog.to(System.out);
        var lines=buffer.toString(java.nio.charset.StandardCharsets.UTF_8).strip().split("\n");
        verify(lines.length==2&&lines[0].matches("\\{\"ts\":\"[^\"]+\",\"event\":\"clearing\\.message\",\"actor\":\"BANK-A\",\"request\":\""+req+"\",\"uetr\":\""+uetr+"\",\"outcome\":\"PDNG\",\"latency_ms\":[0-9.]+\\}"),
            "audit line shape: "+lines[0]);
        verify(lines[1].contains("\"outcome\":\"redacted\"")&&!lines[1].contains("Kofi")&&!lines[1].contains("ACCT001"),"free text never reaches the audit log: "+lines[1]);
        java.util.Map<String,com.elepay.ipn.kernel.HealthServer.Check> good=new java.util.LinkedHashMap<>();
        good.put("database",com.elepay.ipn.kernel.HealthServer.database(runtime));
        good.put("privileges",()->com.elepay.ipn.ledger.RuntimeIsolation.check(runtime));
        try(var up=new com.elepay.ipn.kernel.HealthServer("clearing",new java.net.InetSocketAddress(java.net.InetAddress.getLoopbackAddress(),0),good)){
            var r=get(up.port());
            verify(r.statusCode()==200&&r.body().equals("{\"role\":\"clearing\",\"checks\":{\"database\":\"UP\",\"privileges\":\"UP\"},\"status\":\"UP\"}"),"healthy: "+r.body());
        }
        var bad=new java.util.LinkedHashMap<>(good);
        bad.put("privileges",()->com.elepay.ipn.ledger.RuntimeIsolation.check(admin));   // the owner has forbidden privileges
        try(var down=new com.elepay.ipn.kernel.HealthServer("clearing",new java.net.InetSocketAddress(java.net.InetAddress.getLoopbackAddress(),0),bad)){
            var r=get(down.port());
            verify(r.statusCode()==503&&r.body().contains("\"privileges\":\"DOWN\"")&&r.body().contains("\"status\":\"DOWN\"")&&!r.body().contains("Exception"),"unhealthy: "+r.body());
        }
    }
    private static java.net.http.HttpResponse<String> get(int port)throws Exception{
        try(var client=java.net.http.HttpClient.newHttpClient()){
            return client.send(java.net.http.HttpRequest.newBuilder(java.net.URI.create("http://127.0.0.1:"+port+"/health"))
                .timeout(java.time.Duration.ofSeconds(5)).GET().build(),java.net.http.HttpResponse.BodyHandlers.ofString());
        }
    }

    /** V063: PostgreSQL serializes commits that NOTIFY, so only the after-commit wake functions may call pg_notify,
     *  and none of them may run as a trigger (inside the writing transaction). */
    private void noNotifyInCommit() throws Exception {
        var found=new java.util.TreeSet<String>();
        try(var c=admin.getConnection();var st=c.createStatement();var r=st.executeQuery(
                "SELECT p.proname,p.prorettype='trigger'::regtype FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace "
               +"WHERE n.nspname='public' AND p.prosrc ~* 'pg_notify|\\mNOTIFY\\M'")){
            while(r.next())found.add(r.getString(1)+(r.getBoolean(2)?" (trigger)":""));
        }
        verify(found.equals(java.util.Set.of("authority_wake","clearing_wake_cop","gateway_wake","liquidity_wake")),"only after-commit wake functions notify: "+found);
    }

    private void duplicate() throws Exception {
        UUID id=UUID.randomUUID();
        try(var pool=Executors.newFixedThreadPool(8)) {
            List<Callable<JdbcClearingStore.Transfer>> calls=java.util.stream.IntStream.range(0,8)
                .mapToObj(i -> (Callable<JdbcClearingStore.Transfer>)() -> mandates.reserve(store,"BANK-A","BANK-B",id,"5")).toList();
            for(var f:pool.invokeAll(calls)) verify(f.get().id().equals(id),"dedupe");
        }
        verify(reserved("BANK-A").equals(new BigDecimal("5.0000")),"only one hold");
        mandates.decide(store,"BANK-B",id,REJECT);
    }

    private void prefund() throws Exception {
        try(var pool=Executors.newFixedThreadPool(4)) {
            var jobs=java.util.stream.IntStream.range(0,4).mapToObj(i -> (Callable<UUID>) () -> {
                try { return reserve("BANK-C","BANK-B","600"); }
                catch(ClearingException e) {
                    verify(e.code().equals("insufficient_prefund"),"wrong failure");
                    return null;
                }
            }).toList();
            int count=0;
            for(var job:pool.invokeAll(jobs)) {
                UUID id=job.get();
                if(id!=null) { count++; mandates.decide(store,"BANK-B",id,REJECT); }
            }
            verify(count==1,"one funded transfer");
        }
    }

    private void decisions() throws Exception {
        UUID id=reserve("BANK-A","BANK-B","8");
        try(var pool=Executors.newFixedThreadPool(2)) {
            int wins=0;
            var jobs=List.<Callable<Boolean>>of(() -> decision(id,ACCEPT),() -> decision(id,REJECT));
            for(var f:pool.invokeAll(jobs)) if(f.get()) wins++;
            verify(wins==1,"one terminal result");
        }
    }

    private boolean decision(UUID id,JdbcClearingStore.Decision decision) throws SQLException {
        try { mandates.decide(store,"BANK-B",id,decision); return true; }
        catch(ClearingException x) {
            verify("decision_conflict".equals(x.code()),"wrong conflict");
            return false;
        }
    }

    private void reciprocal() throws Exception {
        var a=reserve("BANK-A","BANK-B","2");
        var b=reserve("BANK-B","BANK-A","2");
        try(var pool=Executors.newFixedThreadPool(2)){
            for(var f:pool.invokeAll(List.<Callable<JdbcClearingStore.Transfer>>of(
                    ()->mandates.decide(store,"BANK-B",a,ACCEPT),()->mandates.decide(store,"BANK-A",b,ACCEPT)))) {
                verify(f.get().state()==SETTLED_FINAL,"reciprocal settlement");
            }
        }
    }

    private void cursor() throws Exception {
        long before=store.events("BANK-A",0,100).stream().mapToLong(JdbcClearingStore.Event::sequence).max().orElse(0);
        long foreign=store.events("BANK-C",0,100).stream().mapToLong(JdbcClearingStore.Event::sequence).max().orElse(0);
        UUID id=reserve("BANK-A","BANK-B","4");
        mandates.decide(store,"BANK-B",id,ACCEPT);
        var first=store.events("BANK-A",before,1).getFirst();
        var next=store.events("BANK-A",first.sequence(),1).getFirst();
        verify(first.kind().equals("TRANSFER_RESERVED") && first.sequence()>before,"first");
        verify(next.transferId().equals(id) && next.kind().equals("TRANSFER_SETTLED") && next.sequence()>first.sequence(),"second");
        verify(store.events("BANK-C",foreign,100).isEmpty(),"isolated event view");
    }

    private void rollback() throws Exception {
        UUID id=reserve("BANK-A","BANK-B","1.1200");
        execute(admin,"""
            CREATE FUNCTION fail_final_event() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN IF NEW.kind='TRANSFER_SETTLED' THEN RAISE EXCEPTION 'fixture event-store failure';
            END IF; RETURN NEW; END; $$;
            CREATE TRIGGER fixture_final_event BEFORE INSERT ON participant_event_outbox
            FOR EACH ROW EXECUTE FUNCTION fail_final_event();
            """);
        try {
            databaseError("P0001",() -> mandates.decide(store,"BANK-B",id,ACCEPT));
            verify(store.inquiry("BANK-A",id).state()==AWAITING,"no false finality");
            verify(queryCount("SELECT count(*) FROM journal WHERE transfer=?",id)==0,"journal rolled back");
            verify(reserved("BANK-A").equals(new BigDecimal("1.1200")),"reservation retained");
            verify(store.reconcile(),"reconciliation before retry");
        } finally {
            execute(admin,"DROP TRIGGER fixture_final_event ON participant_event_outbox; DROP FUNCTION fail_final_event()");
        }
        verify(mandates.decide(store,"BANK-B",id,ACCEPT).state()==SETTLED_FINAL,"retry");
    }

    private void enforceJournal() throws Exception {
        UUID id=reserve("BANK-A","BANK-B","1.10");
        // V034: the runtime has no direct transfer writes at all.
        databaseError("42501",() -> execute(runtime,"UPDATE transfers SET state='SETTLED_FINAL',decided_at=now() WHERE id='"+id+"'"));
        // Even the owner's direct write is refused by the database without matching journal evidence.
        databaseError("23514",() -> {
            try(var c=admin.getConnection(); var p=c.prepareStatement(
                  "UPDATE transfers SET state='SETTLED_FINAL',decided_at=now() WHERE id=?")) {
                p.setObject(1,id);
                p.executeUpdate();
            }
        });
        verify(store.inquiry("BANK-B",id).state()==AWAITING,"DB prevented finality");
        mandates.decide(store,"BANK-B",id,REJECT);
    }

    private void failedReserve() throws Exception {
        UUID id=UUID.randomUUID();
        long before=store.events("BANK-C",0,100).size();
        expected("insufficient_prefund",() -> mandates.reserve(store,"BANK-C","BANK-A",id,"1000.0001"));
        verify(store.events("BANK-C",0,100).size()==before,"no outbox event");
        expected("transfer_not_found",() -> store.inquiry("BANK-C",id));
    }

    private void permissions() throws Exception {
        for(String sql : List.of("DELETE FROM journal","DELETE FROM participant_event",
                "UPDATE participant_event_cursor SET last_sequence=100000","UPDATE participants SET status='ACTIVE'",
                "UPDATE positions SET opening=0")) {
            databaseError("42501",() -> execute(runtime,sql));
        }
    }

    private void payloadBinding() throws Exception {
        UUID id=UUID.randomUUID();
        String digest="a".repeat(64);
        mandates.reserve(store,"BANK-A","BANK-B",id,"1",digest);
        verify(mandates.reserve(store,"BANK-A","BANK-B",id,"1.0000",digest).id().equals(id),"same digest");
        expected("idempotency_conflict",() -> mandates.reserve(store,"BANK-A","BANK-B",id,"1","b".repeat(64)));
        expected("invalid_payload_hash",() -> mandates.reserve(store,"BANK-A","BANK-B",id,"1","bad"));
        expected("transfer_not_found",() -> mandates.reserve(store,"BANK-C","BANK-B",id,"1",digest));
        mandates.decide(store,"BANK-B",id,REJECT);
        verify(mandates.reserve(store,"BANK-A","BANK-B",id,"1",digest).state()==REJECTED,"durable replay");
    }

    private void dailyCap() throws Exception {
        BigDecimal before=usage("BANK-C");
        execute(admin,"UPDATE participants SET daily_limit="+before.add(new BigDecimal("20")).toPlainString()+" WHERE id='BANK-C'");
        try {
            try(var pool=Executors.newFixedThreadPool(4)) {
                var jobs=java.util.stream.IntStream.range(0,4).mapToObj(i -> (Callable<UUID>) () -> {
                    try { return reserve("BANK-C","BANK-B","10"); }
                    catch(ClearingException e) { verify(e.code().equals("daily_limit"),e.code()); return null; }
                }).toList();
                var accepted=new java.util.ArrayList<UUID>();
                for(var f:pool.invokeAll(jobs)) { UUID id=f.get(); if(id!=null) accepted.add(id); }
                verify(accepted.size()==2,"cap admits exactly two");
                for(UUID id:accepted) {
                    mandates.decide(store,"BANK-B",id,REJECT);
                    verify(mandates.reserve(store,"BANK-C","BANK-B",id,"10").state()==REJECTED,"replay at cap");
                }
            }
            expected("daily_limit",() -> reserve("BANK-C","BANK-B","0.0001"));
            verify(usage("BANK-C").compareTo(before.add(new BigDecimal("20")))==0,"gross quota, no duplicate or rejection refund");
        } finally {
            execute(admin,"UPDATE participants SET daily_limit=100000 WHERE id='BANK-C'");
        }
    }

    private BigDecimal usage(String actor) throws SQLException {
        try(var c=runtime.getConnection(); var p=c.prepareStatement("""
                SELECT coalesce(sum(admitted),0) FROM participant_daily_usage
                WHERE participant=? AND business_day=(now() AT TIME ZONE 'Africa/Accra')::date
                """)) {
            p.setString(1,actor);
            try(var r=p.executeQuery()) { r.next(); return r.getBigDecimal(1); }
        }
    }

    private void quotaAudit() throws Exception {
        BigDecimal before=usage("BANK-C");
        expected("insufficient_prefund",() -> reserve("BANK-C","BANK-A","1000.0001"));
        verify(usage("BANK-C").compareTo(before)==0,"failed reservation rolls back usage");
        databaseError("42501",() -> execute(runtime,"UPDATE participant_daily_usage SET admitted=1"));
        execute(admin,"UPDATE participant_daily_usage SET admitted=admitted+1 WHERE participant='BANK-C'");
        try { verify(!store.reconcile(),"usage tampering detected"); }
        finally { execute(admin,"UPDATE participant_daily_usage SET admitted=admitted-1 WHERE participant='BANK-C'"); }
        verify(store.reconcile(),"quota restored");
    }

    private void immutableTransfer() throws Exception {
        UUID id=reserve("BANK-A","BANK-B","1");
        databaseError("23514",() -> execute(admin,"UPDATE transfers SET payload_hash=repeat('b',64) WHERE id='"+id+"'"));
        mandates.decide(store,"BANK-B",id,REJECT);
    }

    private UUID reserve(String sender,String receiver,String amount) throws SQLException {
        UUID id=UUID.randomUUID();
        mandates.reserve(store,sender,receiver,id,amount);
        return id;
    }

    private void overdue(UUID id) throws SQLException {
        try(var c=admin.getConnection(); var p=c.prepareStatement(
                "UPDATE transfers SET deadline=clock_timestamp()-interval '1 second' WHERE id=?")) {
            p.setObject(1,id);
            p.executeUpdate();
        }
    }

    private long queryCount(String sql,UUID id) throws SQLException {
        try(var c=runtime.getConnection(); var p=c.prepareStatement(sql)) {
            p.setObject(1,id);
            try(var r=p.executeQuery()) { r.next(); return r.getLong(1); }
        }
    }

    private BigDecimal reserved(String actor) throws SQLException {
        try(var c=runtime.getConnection(); var p=c.prepareStatement("SELECT reserved FROM positions WHERE participant=?")) {
            p.setString(1,actor);
            try(var r=p.executeQuery()) { r.next(); return r.getBigDecimal(1); }
        }
    }

    private static void execute(PGSimpleDataSource ds,String sql) throws SQLException {
        try(var c=ds.getConnection(); var s=c.createStatement()) { s.execute(sql); }
    }

    private void run(String label,Check work) throws Exception {
        work.run();
        passed++;
        System.out.println("PASS: "+label);
    }

    /**
     * V047: one hot participant with 16 stripes and little liquidity, hammered by 64 threads that reserve, then
     * settle or reject, in both directions at once. Liquidity runs out (rebalance and refusal paths), stripes are
     * contended (SKIP LOCKED, waiting and all-stripe paths), and every decision locks two participants' stripes.
     */
    private void stripedHotParticipant() throws Exception {
        String hot="HOT-A";List<String> others=List.of("HOT-B","HOT-C","HOT-D");
        execute(admin,"INSERT INTO participants(id,daily_limit,per_transfer) VALUES ('HOT-A',100000000,10000),('HOT-B',100000000,10000),('HOT-C',100000000,10000),('HOT-D',100000000,10000)");
        execute(admin,"INSERT INTO positions(participant,opening,available) VALUES ('HOT-A',600,600),('HOT-B',50000,50000),('HOT-C',50000,50000),('HOT-D',50000,50000)");
        execute(admin,"SELECT ipn_set_position_stripes('HOT-A',16)");execute(admin,"SELECT ipn_set_position_stripes('HOT-B',8)");
        verify(stripeCount("HOT-A")==16&&total("HOT-A").compareTo(new BigDecimal("600"))==0,"resize to 16 conserves funds");
        BigDecimal before=total("HOT-%");
        record Pay(String sender,String receiver,UUID id,String amount,boolean accept){}
        var prepared=new java.util.ArrayList<Pay>();var r=new java.util.Random(47);
        for(int i=0;i<480;i++){
            String other=others.get(r.nextInt(others.size()));boolean out=r.nextInt(100)<80;
            var p=new Pay(out?hot:other,out?other:hot,UUID.randomUUID(),(1+r.nextInt(40))+"."+String.format("%02d",r.nextInt(100)),r.nextInt(4)!=0);
            if(mandates.authorize(p.sender(),p.receiver(),p.id(),p.amount())
                    &&mandates.authorizeDecision(p.receiver(),p.id(),p.accept()?ACCEPT:REJECT))prepared.add(p);
        }
        var refused=new java.util.concurrent.atomic.AtomicInteger();var settled=new java.util.concurrent.atomic.AtomicInteger();
        var retried=new java.util.concurrent.atomic.AtomicInteger();long started=System.nanoTime();
        var failures=new java.util.concurrent.ConcurrentLinkedQueue<String>();var queue=new java.util.concurrent.ConcurrentLinkedQueue<>(prepared);
        try(var pool=Executors.newFixedThreadPool(64)){
            var jobs=new java.util.ArrayList<java.util.concurrent.Future<?>>();
            for(int t=0;t<64;t++)jobs.add(pool.submit(()->{
                Pay p;
                while((p=queue.poll())!=null){
                    // A lock or statement timeout is the overload answer (the gateway returns 503 and the bank
                    // retries the same id); a deadlock, or any other error, fails the check.
                    for(int attempt=0;;attempt++){
                        try{
                            store.reserve(p.sender(),p.receiver(),p.id(),p.amount());
                            var done=store.decide(p.receiver(),p.id(),p.accept()?ACCEPT:REJECT);
                            if(done.state()==SETTLED_FINAL)settled.incrementAndGet();
                            break;
                        }catch(ClearingException e){
                            if("insufficient_prefund".equals(e.code()))refused.incrementAndGet();else failures.add(e.code());
                            break;
                        }catch(java.sql.SQLException e){
                            if(("55P03".equals(e.getSQLState())||"57014".equals(e.getSQLState()))&&attempt<20){retried.incrementAndGet();continue;}
                            failures.add(e.getSQLState()+" "+e.getMessage());break;
                        }
                    }
                }
                return null;
            }));
            for(var j:jobs)j.get();
        }
        System.out.printf("  striped hot participant: %d payments on 64 threads in %d ms, %d settled, %d refused for liquidity, %d timeouts retried%n",
            prepared.size(),(System.nanoTime()-started)/1_000_000,settled.get(),refused.get(),retried.get());
        verify(failures.isEmpty(),"no deadlocks or other failures: "+failures.stream().distinct().limit(3).toList());
        verify(settled.get()>100&&refused.get()>0,"traffic settled ("+settled.get()+") and liquidity ran out on the hot participant ("+refused.get()+" refused)");
        verify(total("HOT-%").compareTo(before)==0,"exact conservation across the four participants");
        verify(count("SELECT count(*) FROM position_stripes WHERE participant LIKE 'HOT-%' AND reserved<>0")==0,"nothing left reserved on any stripe");
        verify(count("SELECT count(*) FROM position_stripes WHERE participant='HOT-A' AND available>0")>1,"funds spread across the hot participant's stripes");
        verify(store.reconcile(),"per-participant and per-stripe reconciliation");
        // V048: settlements spread over journal shards; every shard's chain is contiguous and the root counts them all.
        verify(count("SELECT count(DISTINCT shard) FROM journal")>1,"settlements spread across journal shards");
        verify(count("SELECT count(*) FROM journal")==count("SELECT seq FROM chain_head WHERE singleton"),"journal root counts every entry");
        verify(count("SELECT count(*) FROM (SELECT shard FROM journal GROUP BY shard HAVING max(shard_seq)<>count(*)) g")==0,"each shard chain is contiguous");
        verify(count("SELECT count(*) FROM journal j JOIN journal_heads h USING(shard) WHERE j.shard_seq=h.seq AND j.entry_hash<>h.hash")==0,"each shard head is its last entry");
        // Resizing with a live reservation on a stripe being removed is refused; with none it conserves funds.
        UUID pending=UUID.randomUUID();
        verify(mandates.reserve(store,"HOT-B","HOT-C",pending,"1.00").state()==AWAITING,"pending reservation");
        long stripe=count("SELECT stripe FROM transfers WHERE id='"+pending+"'");
        if(stripe>0)databaseError("55000",()->execute(admin,"SELECT ipn_set_position_stripes('HOT-B',1)"));
        mandates.decide(store,"HOT-C",pending,REJECT);
        execute(admin,"SELECT ipn_set_position_stripes('HOT-A',4)");
        verify(stripeCount("HOT-A")==4&&total("HOT-%").compareTo(before)==0,"shrink to 4 stripes conserves funds");
        verify(store.reconcile(),"reconciles after resize");
    }
    private long count(String sql)throws Exception{try(var c=admin.getConnection();var st=c.createStatement();var rs=st.executeQuery(sql)){rs.next();return rs.getLong(1);}}
    private long stripeCount(String p)throws Exception{return count("SELECT count(*) FROM position_stripes WHERE participant='"+p+"'");}
    private BigDecimal total(String like)throws Exception{
        try(var c=admin.getConnection();var st=c.prepareStatement("SELECT coalesce(sum(available+reserved),0) FROM position_stripes WHERE participant LIKE ?")){
            st.setString(1,like);try(var rs=st.executeQuery()){rs.next();return rs.getBigDecimal(1);}
        }
    }
    private static void verify(boolean ok,String message) {
        if(!ok) throw new AssertionError(message);
    }

    private static void expected(String code,Check work) {
        try { work.run(); throw new AssertionError("Expected "+code); }
        catch(ClearingException e) { verify(e.code().equals(code),e.code()); }
        catch(Exception e) { throw new AssertionError(e); }
    }

    private static void databaseError(String state,Check work) {
        try { work.run(); throw new AssertionError("Expected SQLSTATE "+state); }
        catch(SQLException e) { verify(state.equals(e.getSQLState()),e.toString()); }
        catch(Exception e) { throw new AssertionError(e); }
    }

    @FunctionalInterface private interface Check { void run() throws Exception; }
}
