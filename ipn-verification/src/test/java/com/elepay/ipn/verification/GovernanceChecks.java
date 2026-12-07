package com.elepay.ipn.verification;

import com.elepay.ipn.kernel.Database;
import com.elepay.ipn.ledger.JdbcClearingStore;
import com.elepay.ipn.operations.Governance;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.postgresql.ds.PGSimpleDataSource;

public final class GovernanceChecks {
    private final PGSimpleDataSource owner=Database.dataSource("IPN_OWNER");
    private final TestMandates mandates=new TestMandates(owner);
    private final PGSimpleDataSource runtime=Database.dataSource("IPN_DB");
    private final JdbcClearingStore ledger=new JdbcClearingStore(runtime);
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
            UUID pending=UUID.randomUUID();mandates.reserve(ledger,"BANK-A","BANK-B",pending,"1.00");
            expect("42501",()->Governance.pause(app,"*","forbidden"));
            expect("42501",()->Governance.pause(maker,"*","forbidden"));
            // An unrelated in-flight B/C transaction must not delay a scoped A pause.
            try(var active=runtime.getConnection();var pool=Executors.newVirtualThreadPerTaskExecutor()){
                active.setAutoCommit(false);
                try(var s=active.createStatement()){s.execute("SELECT gov_assert_open('BANK-B','BANK-C')");}
                var pause=pool.submit(()->Governance.pause(emergency,"BANK-A","participant incident"));
                pause.get(3,TimeUnit.SECONDS);
                active.commit();
            }
            expect("P1401",()->mandates.reserve(ledger,"BANK-A","BANK-B",UUID.randomUUID(),"1.00"));
            expect("P1401",()->mandates.reserve(ledger,"BANK-B","BANK-A",UUID.randomUUID(),"1.00"));
            expect("P1401",()->mandates.decide(ledger,"BANK-B",pending,JdbcClearingStore.Decision.ACCEPT));
            expect("P1401",()->mandates.decide(ledger,"BANK-B",pending,JdbcClearingStore.Decision.REJECT));
            check(ledger.inquiry("BANK-A",pending).state()==JdbcClearingStore.State.AWAITING,"held funds retained");
            UUID unrelated=UUID.randomUUID();mandates.reserve(ledger,"BANK-B","BANK-C",unrelated,"1.00");
            mandates.decide(ledger,"BANK-C",unrelated,JdbcClearingStore.Decision.REJECT);
            check(ledger.reconcile(),"reconcile while paused");
            // V034: the runtime has no direct position writes; the pause trigger still gates even the owner.
            expect("42501",()->{try(var s=app.createStatement()){s.executeUpdate("UPDATE positions SET available=available WHERE participant='BANK-A'");}});
            expect("P1401",()->{try(var o=owner.getConnection();var s=o.createStatement()){s.executeUpdate("UPDATE positions SET available=available WHERE participant='BANK-A'");}});
            // Existing sessions must lose authority as soon as an incompatible role is granted.
            try(var o=owner.getConnection();var s=o.createStatement()){
                s.execute("GRANT ipn_risk_reader TO test_gov_emergency");
                try{expect("42501",()->Governance.pause(emergency,"BANK-B","mixed role forbidden"));}
                finally{s.execute("REVOKE ipn_risk_reader FROM test_gov_emergency");}
                s.execute("GRANT ipn_authority TO test_gov_maker");
                try{expect("42501",()->Governance.resume(maker,UUID.randomUUID(),"BANK-A","mixed role forbidden"));}
                finally{s.execute("REVOKE ipn_authority FROM test_gov_maker");}
                s.execute("UPDATE ipn_settings SET value=90 WHERE key='governance_approval_seconds'");
                try{
                    var timed=Governance.resume(maker,UUID.randomUUID(),"BANK-A","configured expiry");
                    try(var p=o.prepareStatement("SELECT extract(epoch FROM expires_at-created_at) FROM governance_proposals WHERE id=?")){
                        p.setObject(1,timed.id());try(var r=p.executeQuery()){check(r.next()&&r.getBigDecimal(1).compareTo(new java.math.BigDecimal("90"))==0,"configured approval expiry");}
                    }
                    s.execute("GRANT ipn_witness TO test_gov_checker");
                    try{
                        expect("42501",()->Governance.review(checker,timed.id()));
                        expect("42501",()->Governance.approve(checker,timed.id(),timed.digest()));
                    }finally{s.execute("REVOKE ipn_witness FROM test_gov_checker");}
                    s.execute("GRANT ipn_risk_reader TO test_gov_maker");
                    try{expect("42501",()->Governance.approve(checker,timed.id(),timed.digest()));}
                    finally{s.execute("REVOKE ipn_risk_reader FROM test_gov_maker");}
                }finally{s.execute("UPDATE ipn_settings SET value=900 WHERE key='governance_approval_seconds'");}
            }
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
            mandates.decide(ledger,"BANK-B",pending,JdbcClearingStore.Decision.ACCEPT);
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
            expect("P1401",()->mandates.reserve(ledger,"BANK-B","BANK-C",UUID.randomUUID(),"1.00"));
            check(ledger.reconcile(),"global freeze reconciliation");
            var all=Governance.resume(maker,UUID.randomUUID(),"*","global recovery");
            Governance.approve(checker,all.id(),Governance.review(checker,all.id()).digest());
            expect("42501",()->{try(var s=app.createStatement()){s.executeUpdate("UPDATE governance_controls SET paused=false");}});
            expect("42501",()->{try(var s=maker.createStatement()){s.executeUpdate("DELETE FROM governance_audit");}});
            expect("42501",()->Governance.revokeParticipantCredentials(app,"BANK-C","forbidden"));
            expect("42501",()->Governance.revokeParticipantCredentials(maker,"BANK-C","forbidden"));
            Governance.pause(emergency,"BANK-C","credential incident");
            check(Governance.revokeParticipantCredentials(emergency,"BANK-C","compromised credentials")>=2,"credential incident revokes keys and certificates");
            check(Governance.revokeParticipantCredentials(emergency,"BANK-C","repeat incident")==0,"irreversible repeat safe");
            try(var c=owner.getConnection();var s=c.createStatement();var r=s.executeQuery("""
                SELECT NOT EXISTS(SELECT 1 FROM participant_signing_keys WHERE participant='BANK-C' AND revoked_at IS NULL)
                AND NOT EXISTS(SELECT 1 FROM participant_certificates WHERE participant='BANK-C' AND revoked_at IS NULL)
                AND EXISTS(SELECT 1 FROM participant_signing_keys WHERE participant='BANK-B' AND revoked_at IS NULL)
                """)){r.next();check(r.getBoolean(1),"only target credentials revoked");}
            UUID healthy=UUID.randomUUID();mandates.reserve(ledger,"BANK-A","BANK-B",healthy,"1.00");
            mandates.decide(ledger,"BANK-B",healthy,JdbcClearingStore.Decision.REJECT);
            check(ledger.reconcile(),"governance leaves ledger reconciled");
            expect("42501",()->Governance.disableGateway(app,"BANK-A","forbidden"));
            expect("42501",()->Governance.disableGateway(maker,"BANK-A","forbidden"));
            try(var gateA=session("test_gateway_a");var gateB=session("test_gateway_b")){
                check(gatewayActor(gateA).equals("BANK-A"),"active gateway A");
                Governance.pause(emergency,"BANK-A","gateway breach");
                expect("42501",()->Governance.revokeResponseKeys(app,"BANK-A","forbidden"));
                expect("42501",()->Governance.revokeResponseKeys(maker,"BANK-A","forbidden"));
                check(Governance.revokeResponseKeys(emergency,"BANK-A","response key compromise")==1,"active rotated key revoked");
                check(Governance.revokeResponseKeys(emergency,"BANK-A","repeat")==0,"response revocation idempotent");
                try(var s=gateB.createStatement();var r=s.executeQuery("SELECT * FROM gateway_response_key('BANK-B','switch-test')")){check(r.next(),"unaffected response key");}
                check(Governance.disableGateway(emergency,"BANK-A","gateway credential compromise")==1,"target gateway disabled");
                check(Governance.disableGateway(emergency,"BANK-A","repeat")==0,"disable idempotent");
                check(gatewayActor(gateA)==null,"existing SQL session loses binding");
                expect("42501",()->{try(var s=gateA.createStatement()){s.execute("SELECT * FROM gateway_liquidity('BANK-A')");}});
                check("BANK-B".equals(gatewayActor(gateB)),"other gateway unaffected");
                expect("23514",()->{try(var c=owner.getConnection();var s=c.createStatement()){
                    s.executeUpdate("UPDATE gateway_principals SET disabled_at=NULL WHERE login='test_gateway_a'");}});
            }
        }
        System.out.println("PASS: maker-checker exact action, stale revision, role separation, one-shot approval, participant/global freeze, retained holds, concurrent drain, scoped freeze isolation, credential revocation and gateway disable");
    }
    private static String gatewayActor(Connection c)throws SQLException{
        try(var s=c.createStatement();var r=s.executeQuery("SELECT gateway_bound_actor()")){r.next();return r.getString(1);}
    }
    private Connection session(String role)throws SQLException{
        var c=owner.getConnection();
        try(var s=c.createStatement()){s.execute("SET SESSION AUTHORIZATION "+role);s.execute("SET lock_timeout='5s'");}
        catch(SQLException e){c.close();throw e;}
        return c;
    }
    private static void check(boolean value,String message){if(!value)throw new AssertionError(message);}
    private static void expect(String state,Action a)throws Exception{
        try{a.run();throw new AssertionError("expected "+state);}
        catch(SQLException e){check(state.equals(e.getSQLState()),e.toString());}
    }
    @FunctionalInterface private interface Action{void run()throws Exception;}
}
