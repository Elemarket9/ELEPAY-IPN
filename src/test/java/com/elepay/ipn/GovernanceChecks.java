package com.elepay.ipn;

import java.sql.Connection;
import java.sql.SQLException;
import java.time.OffsetDateTime;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.postgresql.ds.PGSimpleDataSource;

public final class GovernanceChecks {
    private final PGSimpleDataSource owner=Main.dataSource("IPN_OWNER");
    private final PGSimpleDataSource runtime=Main.dataSource("IPN_DB");
    private final JdbcClearingStore ledger=new JdbcClearingStore(runtime);

    private final TestMandates mandates=new TestMandates(owner,Main.dataSource("IPN_GATEWAY"));
    /** Signs the canonical instruction as the sender (through the gateway), then reserves through the clearing API. */
    private JdbcClearingStore.Transfer signedReserve(JdbcClearingStore l,String s,String r,UUID id,String amount) throws SQLException {
        try { mandates.authorize(s,r,id,amount); } catch (Exception ignored) { /* the clearing API reports the refusal */ }
        return l.reserve(s,r,id,amount);
    }
    private JdbcClearingStore.Transfer signedReserve(JdbcClearingStore l,String s,String r,UUID id,String amount,String hash) throws SQLException {
        try { mandates.authorize(s,r,id,amount); } catch (Exception ignored) { /* the clearing API reports the refusal */ }
        return l.reserve(s,r,id,amount,hash);
    }
    private GovernanceChecks(){}
    public static void main(String[] args)throws Exception{new GovernanceChecks().run();}
    private void run()throws Exception{
        try(var c=owner.getConnection();var s=c.createStatement()){
            s.execute("CREATE ROLE test_gov_maker LOGIN NOSUPERUSER IN ROLE ipn_maker");
            s.execute("CREATE ROLE test_gov_checker LOGIN NOSUPERUSER IN ROLE ipn_checker");
            s.execute("CREATE ROLE test_gov_emergency LOGIN NOSUPERUSER IN ROLE ipn_emergency");
            s.execute("CREATE ROLE test_gov_dual LOGIN NOSUPERUSER IN ROLE ipn_maker,ipn_checker");
        }
        try(var maker=session("test_gov_maker");var checker=session("test_gov_checker");var emergency=session("test_gov_emergency");
            var dual=session("test_gov_dual");var app=runtime.getConnection()){
            UUID pending=UUID.randomUUID();signedReserve(ledger,"BANK-A","BANK-B",pending,"1.00");
            expect("42501",()->Governance.pause(app,"*","forbidden"));
            expect("42501",()->Governance.pause(maker,"*","forbidden"));
            Governance.pause(emergency,"BANK-A","participant incident");
            expect("P1401",()->signedReserve(ledger,"BANK-A","BANK-B",UUID.randomUUID(),"1.00"));
            expect("P1401",()->signedReserve(ledger,"BANK-B","BANK-A",UUID.randomUUID(),"1.00"));
            expect("P1401",()->ledger.decide("BANK-B",pending,JdbcClearingStore.Decision.ACCEPT));
            expect("P1401",()->ledger.decide("BANK-B",pending,JdbcClearingStore.Decision.REJECT));
            check(ledger.inquiry("BANK-A",pending).state()==JdbcClearingStore.State.AWAITING,"held funds retained");
            UUID unrelated=UUID.randomUUID();signedReserve(ledger,"BANK-B","BANK-C",unrelated,"1.00");
            ledger.decide("BANK-C",unrelated,JdbcClearingStore.Decision.REJECT);
            check(ledger.reconcile(),"reconcile while paused");
            // V016: the runtime has no direct position writes; the pause trigger still gates even the owner.
            expect("42501",()->{try(var s=app.createStatement()){s.executeUpdate("UPDATE positions SET available=available WHERE participant='BANK-A'");}});
            expect("P1401",()->{try(var o=owner.getConnection();var s=o.createStatement()){s.executeUpdate("UPDATE positions SET available=available WHERE participant='BANK-A'");}});
            var stale=Governance.resume(maker,UUID.randomUUID(),"BANK-A","initial recovery");
            Governance.pause(emergency,"BANK-A","new incident");
            expect("P1403",()->Governance.approve(checker,stale.id(),stale.digest()));
            var proposal=Governance.resume(maker,UUID.randomUUID(),"BANK-A","approved recovery");
            var review=Governance.review(checker,proposal.id());
            check(review.maker().equals("test_gov_maker")&&review.target().equals("BANK-A")&&review.digest().equals(proposal.digest()),"review exact action");
            expect("42501",()->Governance.approve(maker,proposal.id(),proposal.digest()));
            expect("42501",()->Governance.approve(dual,proposal.id(),proposal.digest()));
            expect("42501",()->Governance.resume(dual,UUID.randomUUID(),"BANK-A","dual role"));
            expect("P1403",()->Governance.approve(checker,proposal.id(),"0".repeat(64)));
            Governance.approve(checker,proposal.id(),review.digest());
            expect("P1403",()->Governance.approve(checker,proposal.id(),review.digest()));
            ledger.decide("BANK-B",pending,JdbcClearingStore.Decision.ACCEPT);
            try(var active=runtime.getConnection();var pool=Executors.newVirtualThreadPerTaskExecutor()){
                active.setAutoCommit(false);
                try(var s=active.createStatement()){s.execute("SELECT gov_assert_open('BANK-A','BANK-B')");}
                var entered=new CountDownLatch(1);
                var future=pool.submit(()->{entered.countDown();return Governance.pause(emergency,"*","global incident");});
                check(entered.await(2,TimeUnit.SECONDS),"pause invoked");
                Thread.sleep(150);
                check(!future.isDone(),"freeze waits for active transaction");
                active.commit();future.get(5,TimeUnit.SECONDS);
            }
            expect("P1401",()->signedReserve(ledger,"BANK-B","BANK-C",UUID.randomUUID(),"1.00"));
            check(ledger.reconcile(),"global freeze reconciliation");
            var all=Governance.resume(maker,UUID.randomUUID(),"*","global recovery");
            Governance.approve(checker,all.id(),Governance.review(checker,all.id()).digest());
            var from=OffsetDateTime.now().minusMinutes(1);var until=from.plusHours(1);
            var key=Governance.provisionMac(maker,UUID.randomUUID(),"BANK-C","gov-test","test-hsm-reference",from,until,"key rotation");
            check(Governance.review(checker,key.id()).handle().equals("test-hsm-reference"),"key exact reference");
            check(!keyAvailable(app,"gov-test"),"proposal alone not active");
            Governance.approve(checker,key.id(),key.digest());
            check(keyAvailable(app,"gov-test"),"approved key active");
            var revoke=Governance.revokeMac(maker,UUID.randomUUID(),"BANK-C","gov-test","test-hsm-reference","key retired");
            Governance.approve(checker,revoke.id(),revoke.digest());
            check(!keyAvailable(app,"gov-test"),"approved revoke effective");
            expect("42501",()->{try(var s=app.createStatement()){s.executeUpdate("UPDATE governance_controls SET paused=false");}});
            expect("42501",()->{try(var s=maker.createStatement()){s.executeUpdate("DELETE FROM governance_audit");}});
            check(ledger.reconcile(),"governance leaves ledger reconciled");
        }
        System.out.println("PASS: maker-checker exact action, stale revision, role separation, one-shot approval, participant/global freeze, retained holds, concurrent drain and MAC provisioning/revocation");
    }
    private Connection session(String role)throws SQLException{
        var c=owner.getConnection();
        try(var s=c.createStatement()){s.execute("SET SESSION AUTHORIZATION "+role);s.execute("SET lock_timeout='5s'");}
        catch(SQLException e){c.close();throw e;}
        return c;
    }
    private static boolean keyAvailable(Connection c,String key)throws SQLException{
        try(var p=c.prepareStatement("SELECT handle FROM locked_iso8583_mac_key('BANK-C',?,clock_timestamp())")){
            p.setString(1,key);try(var r=p.executeQuery()){return r.next();}
        }
    }
    private static void check(boolean value,String message){if(!value)throw new AssertionError(message);}
    private static void expect(String state,Action a)throws Exception{
        try{a.run();throw new AssertionError("expected "+state);}
        catch(SQLException e){check(state.equals(e.getSQLState()),e.toString());}
    }
    @FunctionalInterface private interface Action{void run()throws Exception;}
}
