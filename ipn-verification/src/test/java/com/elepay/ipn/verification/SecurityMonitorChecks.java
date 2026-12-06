package com.elepay.ipn.verification;

import com.elepay.ipn.clearing.VerifiedCopDispatch;
import com.elepay.ipn.kernel.Database;
import com.elepay.ipn.ledger.JdbcClearingStore;
import com.elepay.ipn.monitoring.SecurityAuditExport;
import com.elepay.ipn.monitoring.SecurityMonitorService;
import com.elepay.ipn.operations.Governance;

import java.sql.SQLException;
import java.time.Instant;
import java.util.UUID;
import java.util.List;
import java.security.MessageDigest;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import org.postgresql.ds.PGSimpleDataSource;

/** Disposable PostgreSQL identities; exercise actual forged gateway evidence, not synthetic alarms. */
public final class SecurityMonitorChecks {
    private final PGSimpleDataSource owner=Database.dataSource("IPN_OWNER");
    private final TestMandates mandates=new TestMandates(owner);
    private final PGSimpleDataSource core=Database.dataSource("IPN_DB");
    private final JdbcClearingStore ledger=new JdbcClearingStore(core);
    public static void main(String[] args)throws Exception{new SecurityMonitorChecks().run();}
    private void run()throws Exception{
        execute("CREATE ROLE test_security_monitor LOGIN IN ROLE ipn_security_monitor CONNECTION LIMIT 2 PASSWORD 'disposable-monitor-password'");
        execute("CREATE ROLE test_security_maker LOGIN IN ROLE ipn_maker; CREATE ROLE test_security_checker LOGIN IN ROLE ipn_checker");
        var monitor=login("test_security_monitor","disposable-monitor-password");
        var gateway=login("test_gateway_a","disposable-gateway-test-password");
        SecurityMonitorService.checkReady(monitor);
        check(SecurityMonitorService.members(monitor).containsAll(List.of("BANK-A","BANK-B","BANK-C")),"monitor member list");
        try{SecurityMonitorService.checkReady(gateway);throw new AssertionError("gateway monitor startup");}
        catch(SQLException|IllegalStateException expected){/* denied */}
        try(var c=gateway.getConnection();var s=c.createStatement()){
            for(String sql:List.of("SELECT security_evaluate('BANK-B')","SELECT * FROM security_events",
                "SELECT security_record('BANK-B',gen_random_uuid(),'SIGNATURE_INVALID')","SELECT * FROM security_incidents"))
                expect("42501",()->s.execute(sql));
        }
        try(var c=monitor.getConnection();var s=c.createStatement()){
            for(String sql:List.of("SELECT * FROM journal","UPDATE positions SET available=0",
                "SELECT gov_pause('*','forbidden')","SELECT gov_disable_gateway('BANK-B','forbidden')",
                "SELECT gov_revoke_participant_credentials('BANK-B','forbidden')",
                "SELECT security_record('BANK-B',gen_random_uuid(),'SIGNATURE_INVALID')",
                "UPDATE security_policy SET auto_pause=true","SELECT * FROM ingress_inbox"))
                expect("42501",()->s.execute(sql));
            expect("22023",()->s.execute("SELECT security_evaluate('*')"));
        }
        // Use high window for CI and explicit opt-in. Alert-only is the default.
        execute("INSERT INTO security_policy VALUES('BANK-A',false,2,10000,600)");
        String cert;
        try(var c=owner.getConnection();var s=c.createStatement();var r=s.executeQuery("""
            SELECT fingerprint FROM participant_certificates WHERE participant='BANK-A'
            AND revoked_at IS NULL AND valid_from<clock_timestamp() AND valid_until>clock_timestamp()
            ORDER BY valid_from DESC LIMIT 1
            """)){check(r.next(),"active fixture certificate");cert=r.getString(1);}
        var worker=new VerifiedCopDispatch(core);
        UUID f1=forge(gateway,cert,worker),f2=forge(gateway,cert,worker);
        check("ALERT".equals(SecurityMonitorService.evaluate(monitor,"BANK-A")),"alert only");
        check("NONE".equals(SecurityMonitorService.evaluate(monitor,"BANK-A")),"deduplicated incident");
        check(!paused("BANK-A"),"alert does not freeze");
        execute("UPDATE security_policy SET auto_pause=true WHERE participant='BANK-A'");
        UUID held=UUID.randomUUID();
        mandates.reserve(ledger,"BANK-A","BANK-B",held,"1.00");
        UUID f3=forge(gateway,cert,worker),f4=forge(gateway,cert,worker);
        check(!f1.equals(f2)&&!f3.equals(f4),"distinct evidence");
        check("SCOPED_PAUSE".equals(SecurityMonitorService.evaluate(monitor,"BANK-A")),"automatic scoped pause");
        check(paused("BANK-A")&&!paused("BANK-B")&&!paused("BANK-C")&&!paused("*"),"only attacked institution frozen");
        expect("P1401",()->mandates.decide(ledger,"BANK-B",held,JdbcClearingStore.Decision.ACCEPT));
        expect("P1401",()->mandates.decide(ledger,"BANK-B",held,JdbcClearingStore.Decision.REJECT));
        check(ledger.inquiry("BANK-A",held).state()==JdbcClearingStore.State.AWAITING,"holds preserved");
        UUID healthy=UUID.randomUUID();
        mandates.reserve(ledger,"BANK-B","BANK-C",healthy,"1.00");
        mandates.decide(ledger,"BANK-C",healthy,JdbcClearingStore.Decision.ACCEPT);
        check("NONE".equals(SecurityMonitorService.evaluate(monitor,"BANK-A")),"pause idempotent");
        try(var c=monitor.getConnection();var p=c.prepareStatement("SELECT * FROM security_incident_feed('BANK-A',0)")){
            try(var r=p.executeQuery()){
                check(r.next()&&"ALERT".equals(r.getString("action")),"alert persisted");
                check(r.next()&&"SCOPED_PAUSE".equals(r.getString("action"))&&r.getBytes("anchor_hash").length==32,"pause anchor");
                check(!r.next(),"one incident per evidence batch");
            }
        }
        verifyChain();
        execute("CREATE ROLE test_security_auditor LOGIN IN ROLE ipn_security_auditor CONNECTION LIMIT 2 PASSWORD 'disposable-auditor-password'");
        var auditor=login("test_security_auditor","disposable-auditor-password");
        var page=SecurityAuditExport.read(auditor,"BANK-A",0,"0".repeat(64));
        check(page.events().size()>=4&&page.headSequence()==page.events().getLast().sequence(),"independent audit page");
        var last=page.events().getLast();
        check(SecurityAuditExport.read(auditor,"BANK-A",last.sequence(),last.hash()).events().isEmpty(),"external checkpoint resumes");
        try{SecurityAuditExport.read(auditor,"BANK-A",last.sequence(),"a".repeat(64));throw new AssertionError("mismatched external anchor");}
        catch(java.security.GeneralSecurityException expected){/* denied */}
        try(var c=auditor.getConnection();var s=c.createStatement()){
            expect("42501",()->s.execute("SELECT security_evaluate('BANK-A')"));
            expect("42501",()->s.execute("SELECT * FROM security_events"));
            expect("42501",()->s.execute("SELECT * FROM journal"));
            try(var rows=s.executeQuery("SELECT * FROM security_incident_feed('BANK-A',0)")){check(rows.next(),"auditor can retrieve incident");}
        }
        try(var c=gateway.getConnection();var s=c.createStatement()){
            expect("42501",()->s.execute("SELECT * FROM security_audit_events('BANK-A',0)"));
        }
        // Recovery is still two-person governance, not a security monitor action.
        try(var maker=session("test_security_maker");var checker=session("test_security_checker")){
            var proposal=Governance.resume(maker,UUID.randomUUID(),"BANK-A","verified synthetic recovery");
            Governance.approve(checker,proposal.id(),Governance.review(checker,proposal.id()).digest());
        }
        mandates.decide(ledger,"BANK-B",held,JdbcClearingStore.Decision.REJECT);
        check(ledger.reconcile(),"security containment preserves ledger integrity");
        System.out.println("PASS: trusted cryptographic telemetry, hash chain, alert-only default, scoped automatic pause, healthy bank settlement, role denial and dual-control recovery");
    }
    private UUID forge(PGSimpleDataSource gateway,String cert,VerifiedCopDispatch worker)throws Exception{
        UUID id=UUID.randomUUID();
        try(var c=gateway.getConnection();var p=c.prepareStatement("""
            SELECT gateway_claim('BANK-A',?,'tls-test',?,'ipn.cop.request',decode(repeat('00',32),'hex'),
             ?,clock_timestamp(),convert_to('BANK-B|1234567899','UTF8'),decode(repeat('00',3309),'hex'),decode(repeat('00',8),'hex'))
            """)){
            p.setObject(1,id);p.setString(2,cert);p.setString(3,Instant.now().toString());
            try(var r=p.executeQuery()){r.next();check(r.getBoolean(1),"forged evidence only queued");}
        }
        for(int i=0;i<100&&worker.runOnce("BANK-A");i++){/* drain bounded queue */}
        try(var c=owner.getConnection();var p=c.prepareStatement("""
            SELECT count(*) FROM security_events WHERE participant='BANK-A' AND request_id=? AND signal='DIGEST_MISMATCH'
            """)){
            p.setObject(1,id);try(var r=p.executeQuery()){r.next();check(r.getInt(1)==1,"independent hard signal once");}
        }
        return id;
    }
    private void verifyChain()throws Exception{
        byte[] prev=new byte[32];long sequence=0;
        try(var c=owner.getConnection();var s=c.createStatement();var r=s.executeQuery("""
            SELECT sequence,request_id,signal,previous_hash,event_hash,
            to_char(observed_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') stamp
            FROM security_events WHERE participant='BANK-A' ORDER BY sequence
            """)){
            while(r.next()){
                check(++sequence==r.getLong("sequence")&&MessageDigest.isEqual(prev,r.getBytes("previous_hash")),"chain continuity");
                var digest=MessageDigest.getInstance("SHA-256");digest.update(prev);
                prev=digest.digest(String.join("\n","ELEPAY-IPN-SECURITY-EVENT-V1","BANK-A",Long.toString(sequence),
                    r.getString("request_id"),r.getString("signal"),r.getString("stamp")).getBytes(StandardCharsets.UTF_8));
                check(MessageDigest.isEqual(prev,r.getBytes("event_hash")),"event digest");
            }
        }
        try(var c=owner.getConnection();var s=c.createStatement();var r=s.executeQuery("SELECT sequence,hash FROM security_stream_head WHERE participant='BANK-A'")){
            check(r.next()&&sequence==r.getLong(1)&&MessageDigest.isEqual(prev,r.getBytes(2)),"head "+HexFormat.of().formatHex(prev));
        }
    }
    private boolean paused(String actor)throws SQLException{
        try(var c=owner.getConnection();var p=c.prepareStatement("SELECT EXISTS(SELECT 1 FROM governance_controls WHERE scope=? AND paused)")){
            p.setString(1,actor);try(var r=p.executeQuery()){r.next();return r.getBoolean(1);}
        }
    }
    private java.sql.Connection session(String role)throws SQLException{
        var c=owner.getConnection();try(var s=c.createStatement()){s.execute("SET SESSION AUTHORIZATION "+role);}return c;
    }
    private PGSimpleDataSource login(String user,String password){
        var db=new PGSimpleDataSource();db.setURL(owner.getURL());db.setUser(user);db.setPassword(password);
        db.setConnectTimeout(5);db.setSocketTimeout(10);return db;
    }
    private void execute(String sql)throws SQLException{try(var c=owner.getConnection();var s=c.createStatement()){s.execute(sql);}}
    private static void check(boolean b,String msg){if(!b)throw new AssertionError(msg);}
    @FunctionalInterface private interface Action{void run()throws SQLException;}
    private static void expect(String state,Action action)throws SQLException{
        try{action.run();throw new AssertionError("expected "+state);}
        catch(SQLException denied){check(state.equals(denied.getSQLState()),denied.toString());}
    }
}
