package com.elepay.ipn.verification;

import com.elepay.ipn.kernel.Database;
import com.elepay.ipn.ledger.JdbcClearingStore;
import com.elepay.ipn.monitoring.FinancialRiskService;

import java.sql.SQLException;
import java.util.UUID;
import java.util.List;
import java.util.Set;
import java.util.HashSet;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.postgresql.ds.PGSimpleDataSource;

/** Synthetic institutions and actual committed ledger events; no production labels or customer data. */
public final class FinancialRiskChecks {
    private final PGSimpleDataSource owner=Database.dataSource("IPN_OWNER");
    private final TestMandates mandates=new TestMandates(owner);
    private final PGSimpleDataSource core=Database.dataSource("IPN_DB");
    private final JdbcClearingStore ledger=new JdbcClearingStore(core);
    public static void main(String[] args)throws Exception{new FinancialRiskChecks().run();}
    private void run()throws Exception{
        execute("CREATE ROLE test_risk_worker LOGIN IN ROLE ipn_risk_worker CONNECTION LIMIT 4 PASSWORD 'disposable-risk-worker'");
        execute("CREATE ROLE test_risk_reader LOGIN IN ROLE ipn_risk_reader CONNECTION LIMIT 2 PASSWORD 'disposable-risk-reader'");
        var worker=login("test_risk_worker","disposable-risk-worker");
        var reader=login("test_risk_reader","disposable-risk-reader");
        var gateway=login("test_gateway_b","disposable-gateway-test-password");
        execute("INSERT INTO participants(id) VALUES('RISK-A'),('RISK-B'),('RISK-C')");
        execute("INSERT INTO positions(participant,opening,available) SELECT id,1000,1000 FROM participants WHERE id LIKE 'RISK-%'");
        execute("INSERT INTO risk_policy_v1 VALUES('RISK-A',100,2,2,2,950,10)");
        FinancialRiskService.checkReady(worker);
        try{FinancialRiskService.checkReady(reader);throw new AssertionError("reader worker boot");}catch(SQLException|IllegalStateException expected){/* denied */}
        for(var db:List.of(worker,reader,gateway,core)){
            try(var c=db.getConnection();var s=c.createStatement()){
                for(String q:List.of("SELECT * FROM risk_assessments_v1","UPDATE risk_policy_v1 SET burst_count=2","DELETE FROM risk_cursor_v1"))expectDenied(()->s.execute(q));
            }
        }
        try(var c=worker.getConnection();var s=c.createStatement()){
            for(String q:List.of("SELECT * FROM journal","UPDATE positions SET available=0","SELECT gov_pause('RISK-B','risk')",
                "SELECT security_evaluate('RISK-B')","SELECT * FROM risk_feed('RISK-A',0)","SELECT * FROM ingress_inbox"))expectDenied(()->s.execute(q));
        }
        try(var c=reader.getConnection();var s=c.createStatement()){
            expectDenied(()->s.execute("SELECT risk_evaluate('RISK-A')"));
        }
        try(var c=gateway.getConnection();var s=c.createStatement()){
            expectDenied(()->s.execute("SELECT * FROM risk_feed('RISK-A',0)"));
            expectDenied(()->s.execute("SELECT risk_evaluate('RISK-A')"));
        }
        // A legitimate reciprocal and three-member pattern, not a claim of criminal conduct.
        settle("RISK-B","RISK-A","1.00");
        settle("RISK-B","RISK-C","1.00");
        settle("RISK-C","RISK-A","1.00");
        UUID first=UUID.randomUUID(),second=UUID.randomUUID(),third=UUID.randomUUID();
        mandates.reserve(ledger,"RISK-A","RISK-B",first,"150.00");
        mandates.reserve(ledger,"RISK-A","RISK-B",second,"150.00");
        mandates.reserve(ledger,"RISK-A","RISK-C",third,"10.00");
        try(var pool=Executors.newVirtualThreadPerTaskExecutor()){
            var f=pool.submit(()->FinancialRiskService.evaluate(worker,"RISK-A"));
            var g=pool.submit(()->FinancialRiskService.evaluate(worker,"RISK-A"));
            check(f.get(10,TimeUnit.SECONDS)>=0&&g.get(10,TimeUnit.SECONDS)>=0,"concurrent evaluations");
        }
        check(FinancialRiskService.evaluate(worker,"RISK-A")>=0,"third risk assessment");
        check(FinancialRiskService.evaluate(worker,"RISK-A")==-1,"exactly once");
        Set<UUID> ids=new HashSet<>();
        try(var c=reader.getConnection();var s=c.createStatement();var r=s.executeQuery("SELECT * FROM risk_feed('RISK-A',0)")){
            while(r.next()){
                UUID id=r.getObject("transfer",UUID.class);check(ids.add(id),"duplicate assessment");
                Set<String> why=Set.of((String[])r.getArray("reasons").getArray());
                check(r.getInt("score")<=100&&r.getInt("score")>=0,"score bounds");
                if(id.equals(first))check(why.containsAll(Set.of("LARGE_AMOUNT","RECIPROCAL_FLOW","THREE_MEMBER_CYCLE","LOW_LIQUIDITY","RESERVATION_PRESSURE")),"first reasons "+why);
                if(id.equals(second))check(why.containsAll(Set.of("VELOCITY_BURST","REPEATED_CORRIDOR")),"repeated flow "+why);
                if(id.equals(third))check(why.contains("COUNTERPARTY_FANOUT"),"fanout");
                check(r.getString("features").contains("RULES_V1")&&r.getString("policy").contains("large_amount"),"explainable feature/policy record");
            }
        }
        check(ids.equals(Set.of(first,second,third)),"exact committed outbound coverage");
        // Synthetic prior observation of a healthy balance; actual reservations create the change.
        execute("INSERT INTO risk_liquidity_samples VALUES('RISK-A',floor(extract(epoch FROM clock_timestamp())/60)::bigint-1,clock_timestamp()-interval '1 minute',1000,0,NULL,NULL,ARRAY[]::text[])");
        check(FinancialRiskService.observeLiquidity(worker,"RISK-A")>=2,"current liquidity pressure");
        try(var c=reader.getConnection();var s=c.createStatement();var r=s.executeQuery("SELECT * FROM risk_liquidity_feed('RISK-A',0) ORDER BY minute_bucket DESC LIMIT 1")){
            check(r.next()&&Set.of((String[])r.getArray("signals").getArray()).containsAll(Set.of("LOW_LIQUIDITY","RESERVATION_PRESSURE")),"liquidity reasons");
        }
        FinancialRiskService.observeNetwork(worker);
        try(var c=reader.getConnection();var s=c.createStatement();var r=s.executeQuery("SELECT * FROM risk_network_feed(0)")){
            check(r.next(),"network correlation observation persisted");
        }
        try(var c=reader.getConnection();var s=c.createStatement()){
            expectDenied(()->s.execute("SELECT risk_network_observe()"));
            expectDenied(()->s.execute("SELECT risk_liquidity_observe('RISK-A')"));
        }
        // High score is advisory only. Both approvals and rejection continue normally.
        mandates.decide(ledger,"RISK-B",first,JdbcClearingStore.Decision.ACCEPT);
        mandates.decide(ledger,"RISK-B",second,JdbcClearingStore.Decision.REJECT);
        mandates.decide(ledger,"RISK-C",third,JdbcClearingStore.Decision.ACCEPT);
        check(ledger.reconcile(),"risk analysis never mutates money");
        System.out.println("PASS: isolated risk role, bounded graph patterns, explainable risk reasons, concurrent exactly-once assessment and zero ledger drift");
    }
    private void settle(String a,String b,String amount)throws SQLException{
        UUID id=UUID.randomUUID();mandates.reserve(ledger,a,b,id,amount);mandates.decide(ledger,b,id,JdbcClearingStore.Decision.ACCEPT);
    }
    private PGSimpleDataSource login(String user,String password){
        var db=new PGSimpleDataSource();db.setURL(owner.getURL());db.setUser(user);db.setPassword(password);
        db.setConnectTimeout(5);db.setSocketTimeout(10);return db;
    }
    private void execute(String sql)throws SQLException{try(var c=owner.getConnection();var s=c.createStatement()){s.execute(sql);}}
    private static void check(boolean b,String msg){if(!b)throw new AssertionError(msg);}
    @FunctionalInterface private interface Action{void run()throws SQLException;}
    private static void expectDenied(Action action)throws SQLException{
        try{action.run();throw new AssertionError("unexpected risk privilege");}
        catch(SQLException denied){check("42501".equals(denied.getSQLState()),denied.toString());}
    }
}
