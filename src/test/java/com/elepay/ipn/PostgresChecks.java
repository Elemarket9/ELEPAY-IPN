package com.elepay.ipn;

import java.math.BigDecimal;
import java.sql.SQLException;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import org.postgresql.ds.PGSimpleDataSource;
import static com.elepay.ipn.JdbcClearingStore.Decision.ACCEPT;
import static com.elepay.ipn.JdbcClearingStore.Decision.REJECT;
import static com.elepay.ipn.JdbcClearingStore.State.*;

public final class PostgresChecks {
    private final PGSimpleDataSource admin = Main.dataSource("IPN_OWNER");
    private final PGSimpleDataSource runtime = Main.dataSource("IPN_DB");
    private final JdbcClearingStore store = new JdbcClearingStore(runtime);

    private final TestMandates mandates=new TestMandates(admin,Main.dataSource("IPN_GATEWAY"));
    /** Signs the canonical instruction as the sender (through the gateway), then reserves through the clearing API. */
    private JdbcClearingStore.Transfer signedReserve(JdbcClearingStore l,String s,String r,UUID id,String amount) throws SQLException {
        try { mandates.authorize(s,r,id,amount); } catch (Exception ignored) { /* the clearing API reports the refusal */ }
        return l.reserve(s,r,id,amount);
    }
    private JdbcClearingStore.Transfer signedReserve(JdbcClearingStore l,String s,String r,UUID id,String amount,String hash) throws SQLException {
        try { mandates.authorize(s,r,id,amount); } catch (Exception ignored) { /* the clearing API reports the refusal */ }
        return l.reserve(s,r,id,amount,hash);
    }
    private int passed;

    public static void main(String[] args) throws Exception {
        new PostgresChecks().run();
    }

    private void run() throws Exception {
        run("exact GHS precision without rounding",this::money);
        run("idempotent reservations and tenant-scoped inquiry",this::isolation);
        run("terminal outcome conflicts and one journal entry",this::finality);
        run("expired deadlines keep funding reserved",this::deadline);
        run("definitive late acceptance posts held funds",this::lateAccept);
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
        verify(signedReserve(store,"BANK-A","BANK-B",id,"3.1234").state()==AWAITING,"reserve");
        verify(signedReserve(store,"BANK-A","BANK-B",id,"3.1234").state()==AWAITING,"safe retry");
        expected("idempotency_conflict",() -> signedReserve(store,"BANK-A","BANK-B",id,"3.1235"));
        expected("transfer_not_found",() -> store.inquiry("BANK-C",id));
        expected("transfer_not_found",() -> store.decide("BANK-A",id,ACCEPT));
        store.decide("BANK-B",id,REJECT);
    }

    private void finality() throws Exception {
        UUID id = reserve("BANK-A","BANK-B","2.0010");
        verify(store.decide("BANK-B",id,ACCEPT).state()==SETTLED_FINAL,"settled");
        verify(store.decide("BANK-B",id,ACCEPT).state()==SETTLED_FINAL,"safe retry");
        expected("decision_conflict",() -> store.decide("BANK-B",id,REJECT));
        verify(queryCount("SELECT count(*) FROM journal WHERE transfer=?",id)==1,"journal uniqueness");
    }

    private void deadline() throws Exception {
        UUID id = reserve("BANK-A","BANK-B","10.1234");
        overdue(id);
        verify(store.markOverdue(100)>=1,"sweep");
        verify(store.inquiry("BANK-A",id).state()==PENDING_INQUIRY,"inquiry");
        verify(reserved("BANK-A").equals(new BigDecimal("10.1234")),"funds still held");
        verify(store.decide("BANK-B",id,REJECT).state()==REJECTED,"release on rejection");
        verify(reserved("BANK-A").signum()==0,"funds released");
    }

    private void lateAccept() throws Exception {
        UUID id = reserve("BANK-A","BANK-B","4.1234");
        overdue(id);
        store.markOverdue(100);
        verify(store.decide("BANK-B",id,ACCEPT).state()==SETTLED_FINAL,"late acceptance settled");
    }

    private void duplicate() throws Exception {
        UUID id=UUID.randomUUID();
        try(var pool=Executors.newFixedThreadPool(8)) {
            List<Callable<JdbcClearingStore.Transfer>> calls=java.util.stream.IntStream.range(0,8)
                .mapToObj(i -> (Callable<JdbcClearingStore.Transfer>)() -> signedReserve(store,"BANK-A","BANK-B",id,"5")).toList();
            for(var f:pool.invokeAll(calls)) verify(f.get().id().equals(id),"dedupe");
        }
        verify(reserved("BANK-A").equals(new BigDecimal("5.0000")),"only one hold");
        store.decide("BANK-B",id,REJECT);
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
                if(id!=null) { count++; store.decide("BANK-B",id,REJECT); }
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
        try { store.decide("BANK-B",id,decision); return true; }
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
                    ()->store.decide("BANK-B",a,ACCEPT),()->store.decide("BANK-A",b,ACCEPT)))) {
                verify(f.get().state()==SETTLED_FINAL,"reciprocal settlement");
            }
        }
    }

    private void cursor() throws Exception {
        long before=store.events("BANK-A",0,100).stream().mapToLong(JdbcClearingStore.Event::sequence).max().orElse(0);
        long foreign=store.events("BANK-C",0,100).stream().mapToLong(JdbcClearingStore.Event::sequence).max().orElse(0);
        UUID id=reserve("BANK-A","BANK-B","4");
        store.decide("BANK-B",id,ACCEPT);
        var first=store.events("BANK-A",before,1).getFirst();
        var next=store.events("BANK-A",first.sequence(),1).getFirst();
        verify(first.kind().equals("TRANSFER_RESERVED") && first.sequence()==before+1,"first");
        verify(next.transferId().equals(id) && next.kind().equals("TRANSFER_SETTLED") && next.sequence()==before+2,"second");
        verify(store.events("BANK-C",foreign,100).isEmpty(),"isolated event view");
    }

    private void rollback() throws Exception {
        UUID id=reserve("BANK-A","BANK-B","1.1200");
        execute(admin,"""
            CREATE FUNCTION fail_final_event() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN IF NEW.kind='TRANSFER_SETTLED' THEN RAISE EXCEPTION 'fixture event-store failure';
            END IF; RETURN NEW; END; $$;
            CREATE TRIGGER fixture_final_event BEFORE INSERT ON participant_event
            FOR EACH ROW EXECUTE FUNCTION fail_final_event();
            """);
        try {
            databaseError("P0001",() -> store.decide("BANK-B",id,ACCEPT));
            verify(store.inquiry("BANK-A",id).state()==AWAITING,"no false finality");
            verify(queryCount("SELECT count(*) FROM journal WHERE transfer=?",id)==0,"journal rolled back");
            verify(reserved("BANK-A").equals(new BigDecimal("1.1200")),"reservation retained");
            verify(store.reconcile(),"reconciliation before retry");
        } finally {
            execute(admin,"DROP TRIGGER fixture_final_event ON participant_event; DROP FUNCTION fail_final_event()");
        }
        verify(store.decide("BANK-B",id,ACCEPT).state()==SETTLED_FINAL,"retry");
    }

    private void enforceJournal() throws Exception {
        UUID id=reserve("BANK-A","BANK-B","1.10");
        // V016: the runtime has no direct transfer writes at all.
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
        store.decide("BANK-B",id,REJECT);
    }

    private void failedReserve() throws Exception {
        UUID id=UUID.randomUUID();
        long before=store.events("BANK-C",0,100).size();
        expected("insufficient_prefund",() -> signedReserve(store,"BANK-C","BANK-A",id,"1000.0001"));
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
        signedReserve(store,"BANK-A","BANK-B",id,"1",digest);
        verify(signedReserve(store,"BANK-A","BANK-B",id,"1.0000",digest).id().equals(id),"same digest");
        expected("idempotency_conflict",() -> signedReserve(store,"BANK-A","BANK-B",id,"1","b".repeat(64)));
        expected("invalid_payload_hash",() -> signedReserve(store,"BANK-A","BANK-B",id,"1","bad"));
        expected("transfer_not_found",() -> signedReserve(store,"BANK-C","BANK-B",id,"1",digest));
        store.decide("BANK-B",id,REJECT);
        verify(signedReserve(store,"BANK-A","BANK-B",id,"1",digest).state()==REJECTED,"durable replay");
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
                    store.decide("BANK-B",id,REJECT);
                    verify(signedReserve(store,"BANK-C","BANK-B",id,"10").state()==REJECTED,"replay at cap");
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
        store.decide("BANK-B",id,REJECT);
    }

    private UUID reserve(String sender,String receiver,String amount) throws SQLException {
        UUID id=UUID.randomUUID();
        signedReserve(store,sender,receiver,id,amount);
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
