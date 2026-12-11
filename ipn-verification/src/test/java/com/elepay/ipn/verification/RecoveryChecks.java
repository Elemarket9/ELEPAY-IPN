package com.elepay.ipn.verification;

import com.elepay.ipn.kernel.Database;
import com.elepay.ipn.ledger.JdbcClearingStore;
import com.elepay.ipn.operations.Governance;
import com.elepay.ipn.operations.RecoveryCheckpoint;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.UUID;
import org.postgresql.ds.PGSimpleDataSource;

/** Real recovery fence and operator identities; backup/restore is exercised separately by CI. */
public final class RecoveryChecks {
    private final PGSimpleDataSource owner=Database.dataSource("IPN_OWNER");
    private final TestMandates mandates=new TestMandates(owner);
    private final PGSimpleDataSource core=Database.dataSource("IPN_DB");
    private final JdbcClearingStore ledger=new JdbcClearingStore(core);
    public static void main(String[] args)throws Exception{new RecoveryChecks().run();}
    private void run()throws Exception{
        execute("CREATE ROLE test_recovery_reader LOGIN IN ROLE ipn_recovery_reader CONNECTION LIMIT 2 PASSWORD 'disposable-recovery-reader'");
        execute("CREATE ROLE test_recovery_emergency LOGIN IN ROLE ipn_emergency; CREATE ROLE test_recovery_maker LOGIN IN ROLE ipn_maker; CREATE ROLE test_recovery_checker LOGIN IN ROLE ipn_checker");
        var reader=new PGSimpleDataSource();reader.setURL(owner.getURL());reader.setUser("test_recovery_reader");
        reader.setPassword("disposable-recovery-reader");reader.setConnectTimeout(5);reader.setSocketTimeout(130);
        var checks=com.elepay.ipn.operations.ReleaseAcceptance.inspect(reader);
        check(checks.stream().anyMatch(x->x.control().equals("production_network")&&!x.passed()),"development network cannot pass release preflight");
        check(checks.stream().anyMatch(x->x.control().equals("non_login_object_owners")&&!x.passed()),"CI owner cannot pass production deployment preflight");
        check(checks.stream().anyMatch(x->x.control().equals("financial_role_separation")&&x.passed()),"financial authority separation verified");
        var initial=RecoveryCheckpoint.capture(reader);
        check(initial.equals(RecoveryCheckpoint.capture(reader)),"stable checkpoint");
        var fastInitial=RecoveryCheckpoint.captureShardAnchor(reader);
        check(fastInitial.equals(RecoveryCheckpoint.captureShardAnchor(reader))&&fastInitial.shards()==64,"stable fast shard checkpoint");
        try{RecoveryCheckpoint.capture(core);throw new AssertionError("core accepted as recovery reader");}
        catch(java.security.GeneralSecurityException expected){/* denied */}
        try{RecoveryCheckpoint.captureShardAnchor(core);throw new AssertionError("core accepted as fast recovery reader");}
        catch(java.security.GeneralSecurityException expected){/* denied */}
        try(var c=reader.getConnection();var s=c.createStatement()){
            expect("42501",()->s.execute("UPDATE positions SET available=0"));
            expect("42501",()->s.execute("SELECT recovery_begin('forbidden')"));
            expect("42501",()->s.execute("SELECT claim_native_dispatch('RISK-B')"));
        }
        // Terminate a real backend after an uncommitted reservation. A fresh connection
        // must see no partial posting and may safely retry the same transfer identifier.
        UUID interrupted=UUID.randomUUID();
        try(var dead=core.getConnection()){
            dead.setAutoCommit(false);
            int pid;
            try(var st=dead.createStatement();var rows=st.executeQuery("SELECT pg_backend_pid()")){rows.next();pid=rows.getInt(1);}
            mandates.authorize("RISK-B","RISK-C",interrupted,"1.00");
            new JdbcClearingStore(core).boundTo(dead).reserve("RISK-B","RISK-C",interrupted,"1.00");
            try(var admin=owner.getConnection();var p=admin.prepareStatement("SELECT pg_terminate_backend(?,5000)")){
                p.setInt(1,pid);try(var rows=p.executeQuery()){rows.next();check(rows.getBoolean(1),"backend terminated");}
            }
            try{dead.commit();throw new AssertionError("dead backend committed");}
            catch(SQLException expected){/* connection terminated before commit */}
        }
        check(ledger.reconcile(),"terminated transaction rolled back");
        var retried=mandates.reserve(ledger,"RISK-B","RISK-C",interrupted,"1.00");
        check(retried.state()==JdbcClearingStore.State.AWAITING,"retry after crash");
        mandates.decide(ledger,"RISK-C",interrupted,JdbcClearingStore.Decision.ACCEPT);
        check(mandates.reserve(ledger,"RISK-B","RISK-C",interrupted,"1.00").state()==JdbcClearingStore.State.SETTLED_FINAL,"lost acknowledgement replay");
        check(ledger.reconcile(),"one settlement after retry");
        UUID held=UUID.randomUUID();
        mandates.reserve(ledger,"RISK-B","RISK-C",held,"1.00");
        check(!initial.digest().equals(RecoveryCheckpoint.capture(reader).digest()),"reservation changes checkpoint");
        try(var emergency=session("test_recovery_emergency");var maker=session("test_recovery_maker");var checker=session("test_recovery_checker");var app=core.getConnection()){
            expect("42501",()->call(app,"SELECT recovery_begin('forbidden')"));
            long epoch=Governance.beginRecovery(emergency,"synthetic recovery drill");
            var status=Governance.recoveryStatus(maker);
            check(status.epoch()==epoch&&status.recovering()&&status.paused(),"recovery status shows active fence");
            expect("42501",()->Governance.recoveryStatus(app));
            try(var read=reader.getConnection()){
                check(Governance.recoveryStatus(read).equals(status),"independent reader sees identical recovery state");
            }
            execute("GRANT ipn_witness TO test_recovery_reader");
            try{
                try{RecoveryCheckpoint.capture(reader);throw new AssertionError("mixed recovery reader accepted");}
                catch(java.security.GeneralSecurityException denied){/* expected */}
            }finally{execute("REVOKE ipn_witness FROM test_recovery_reader");}
            var frozen=RecoveryCheckpoint.capture(reader);
            expect("P3001",()->mandates.decide(ledger,"RISK-C",held,JdbcClearingStore.Decision.ACCEPT));
            expect("P3001",()->mandates.decide(ledger,"RISK-C",held,JdbcClearingStore.Decision.REJECT));
            expect("P3001",()->mandates.reserve(ledger,"RISK-C","RISK-B",UUID.randomUUID(),"1.00"));
            check(ledger.inquiry("RISK-B",held).state()==JdbcClearingStore.State.AWAITING,"reservation preserved");
            var premature=Governance.resume(maker,UUID.randomUUID(),"*","premature resume");
            expect("P3001",()->Governance.approve(checker,premature.id(),premature.digest()));
            expect("42501",()->review(checker,epoch,frozen.digest()));
            expect("42501",()->approve(maker,epoch,frozen.digest()));
            review(maker,epoch,frozen.digest());
            expect("P3001",()->approve(checker,epoch,"a".repeat(64)));
            Governance.approveRecovery(checker,epoch,frozen.digest());
            var approved=Governance.recoveryStatus(checker);
            check(approved.epoch()==epoch&&!approved.recovering()&&approved.paused(),"approval clears only recovery latch");
            expect("P1403",()->Governance.approve(checker,premature.id(),premature.digest()));
            expect("P1401",()->mandates.decide(ledger,"RISK-C",held,JdbcClearingStore.Decision.ACCEPT));
            var proper=Governance.resume(maker,UUID.randomUUID(),"*","independent recovery verified");
            Governance.approve(checker,proper.id(),proper.digest());
            check(!Governance.recoveryStatus(checker).paused(),"fresh independent resume clears global pause");
            mandates.decide(ledger,"RISK-C",held,JdbcClearingStore.Decision.ACCEPT);
            expect("P3001",()->approve(checker,epoch,frozen.digest()));
        }
        check(ledger.reconcile(),"recovery preserves money");
        check(!initial.digest().equals(RecoveryCheckpoint.capture(reader).digest()),"post-recovery checkpoint changed");
        System.out.println("PASS: recovery fence, pending funds preserved, independent review, stale approval denial, logical checkpoint, backend-loss replay and reconciliation");
    }
    private static long begin(Connection c)throws SQLException{
        try(var s=c.createStatement();var r=s.executeQuery("SELECT recovery_begin('synthetic recovery drill')")){
            r.next();return r.getLong(1);
        }
    }
    private static void review(Connection c,long epoch,String anchor)throws SQLException{
        try(var p=c.prepareStatement("SELECT recovery_propose(?,?)")){p.setLong(1,epoch);p.setString(2,anchor);p.execute();}
    }
    private static void approve(Connection c,long epoch,String anchor)throws SQLException{
        try(var p=c.prepareStatement("SELECT recovery_approve(?,?)")){p.setLong(1,epoch);p.setString(2,anchor);p.execute();}
    }
    private static void call(Connection c,String q)throws SQLException{try(var s=c.createStatement()){s.execute(q);}}
    private Connection session(String role)throws SQLException{
        var c=owner.getConnection();try(var s=c.createStatement()){s.execute("SET SESSION AUTHORIZATION "+role);}return c;
    }
    private void execute(String q)throws SQLException{try(var c=owner.getConnection()){call(c,q);}}
    private static void check(boolean b,String msg){if(!b)throw new AssertionError(msg);}
    @FunctionalInterface private interface Action{void run()throws SQLException;}
    private static void expect(String state,Action action)throws SQLException{
        try{action.run();throw new AssertionError("expected "+state);}
        catch(SQLException denied){check(state.equals(denied.getSQLState()),denied.toString());}
    }
}
