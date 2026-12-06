package com.elepay.ipn;

import java.math.BigDecimal;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.sql.SQLException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.IntStream;
import javax.crypto.SecretKey;
import org.postgresql.ds.PGSimpleDataSource;
import static com.elepay.ipn.InteropFixtures.*;

/** Real PostgreSQL, real hybrid signatures and MAC envelopes, the real clearing engine. Synthetic test
 * contract only (test sources). Exercises the scenario list of the bank-integration test plan. */
public final class InteropPostgresChecks {
    private static final String X="BANK-X",Z="BANK-Z",OUTSIDER="BANK-A",OP=InteropTranslationService.OPERATION;
    private final PGSimpleDataSource admin=Main.dataSource("IPN_OWNER");
    private final PGSimpleDataSource runtime=Main.dataSource("IPN_DB");
    private final PGSimpleDataSource gatewaySource=Main.dataSource("IPN_GATEWAY");
    private final ParticipantAuthenticator auth;
    private final JdbcClearingStore ledger=new JdbcClearingStore(runtime);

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
    private final Map<String,SecretKey> macKeys=new HashMap<>();
    private final AtomicBoolean hsmDown=new AtomicBoolean();
    private final ParticipantMac mac=new ParticipantMac((handle,input,tag)->{
        if(hsmDown.get())throw new java.security.GeneralSecurityException("token unavailable");
        if(!macKeys.containsKey(handle))throw new java.security.GeneralSecurityException("test token missing");
        return java.security.MessageDigest.isEqual(tag(handle,input),tag);
    });
    private final InteropTranslationService service;
    private final InteropContract contract=contract(legacy("TEST-LEGACY-PG"));
    private record Keys(String actor,String cert,KeyPair pq,KeyPair ec){}
    private Keys x,z;
    private int stan=100;

    private InteropPostgresChecks()throws Exception{
        var profile=new IsoProfile();
        service=new InteropTranslationService(runtime,profile,mac);
        auth=new ParticipantAuthenticator(gatewaySource,DebitMandates.of(DebitMandates.transfers(),DebitMandates.iso20022(profile),
            DebitMandates.iso8583(new InteropTranslationService(gatewaySource,profile,mac))));
    }
    public static void main(String[] args)throws Exception{new InteropPostgresChecks().run();}

    private void run()throws Exception{
        setup();
        identityRegistry();
        UUID settled=crossProtocolCredit();
        failures();
        timeoutAndLateConfirmation();
        reversals();
        returns(settled);
        controls();
        interruption();
        reconcile();
        System.out.println("PASS: interoperability PostgreSQL integration checks");
    }

    private void setup()throws Exception{
        execute("INSERT INTO participants(id) VALUES ('"+X+"'),('"+Z+"')");
        execute("INSERT INTO positions(participant,opening,available) VALUES ('"+X+"',1000,1000),('"+Z+"',1000,1000)");
        try(var c=admin.getConnection()){provision(c,legacy("TEST-LEGACY-PG"),X,Z);}
        x=keys(X,"a1".repeat(32));z=keys(Z,"b2".repeat(32));
        provisionMac(X,"k1","interop-x-1");provisionMac(Z,"k1","interop-z-1");
        try(var c=runtime.getConnection()){
            check(InteropContract.load(c,X).digest().equals(contract.digest()),"database contract equals reviewed fixture digest");
        }
        System.out.println("PASS: owner-provisioned contract loads read-only with identical digest");
    }

    private void identityRegistry()throws Exception{
        UUID t1=UUID.randomUUID(),t2=UUID.randomUUID();
        signedReserve(ledger,X,Z,t1,"1.00");signedReserve(ledger,X,Z,t2,"1.00");
        var key=TransactionIdentity.Key.rrn(X,INST_X,"CONCURRENT01");
        int[] wins={0},conflicts={0};
        try(var pool=Executors.newFixedThreadPool(8)){
            var jobs=IntStream.range(0,8).mapToObj(i->(Callable<String>)()->{
                try(var c=runtime.getConnection()){
                    c.setAutoCommit(false);
                    try{TransactionIdentity.claim(c,X,i%2==0?t1:t2,List.of(key));c.commit();return "win";}
                    catch(ClearingException e){c.rollback();return e.code();}
                }}).toList();
            for(var f:pool.invokeAll(jobs)){String r=f.get();if(r.equals("win"))wins[0]++;else if(r.equals("identity_conflict"))conflicts[0]++;else throw new AssertionError(r);}
        }
        try(var c=runtime.getConnection()){
            UUID bound=TransactionIdentity.resolve(c,X,key);
            check(bound!=null&&count("SELECT count(*) FROM transaction_identities WHERE value='CONCURRENT01' AND transfer=?",bound)==1,"one binding");
            check(wins[0]>=1&&conflicts[0]>=1&&wins[0]+conflicts[0]==8,"winner retries succeed, other transfer conflicts");
            check(TransactionIdentity.resolve(c,OUTSIDER,key)==null&&TransactionIdentity.list(c,OUTSIDER,bound).isEmpty(),"non-party cannot resolve or list");
            c.setAutoCommit(false);
            try{TransactionIdentity.claim(c,OUTSIDER,t1,List.of(TransactionIdentity.Key.rrn(OUTSIDER,INST_X,"SQUAT")));throw new AssertionError("squat");}
            catch(ClearingException e){check("identity_owner_invalid".equals(e.code()),e.code());c.rollback();}
            try{new TransactionIdentity.Key(TransactionIdentity.Namespace.ISO8583_RRN,"*","X");throw new AssertionError("global RRN");}
            catch(ClearingException e){check("identity_invalid".equals(e.code()),e.code());}
        }
        try{execute("INSERT INTO transaction_identities(namespace,scope,value,transfer,owner) VALUES('ISO8583_RRN','BANK-Z|1','V','"+t1+"','"+X+"')");throw new AssertionError("foreign scope");}
        catch(SQLException e){check("23514".equals(e.getSQLState()),"scope must begin with owner");}
        try{execute("UPDATE transaction_identities SET value='Y' WHERE value='CONCURRENT01'");throw new AssertionError("mutable");}
        catch(SQLException expected){/* append-only */}
        ledger.decide(Z,t1,JdbcClearingStore.Decision.REJECT);ledger.decide(Z,t2,JdbcClearingStore.Decision.REJECT);
        System.out.println("PASS: identity registry concurrent single binding, conflict, owner scope, privacy and immutability");
    }

    private UUID crossProtocolCredit()throws Exception{
        Instant at=now();
        byte[] frame=wire("1200",credit("000000001025",at,nextStan(),"RRN000000001",INST_Z));
        UUID first=admit(x,at,frame);
        var r=service.processInbound(X,first);
        expect(r,"PDNG");
        UUID t=r.transfer();
        check(ledger.inquiry(X,t).state()==JdbcClearingStore.State.AWAITING,"reserved on the authoritative ledger");
        try(var c=runtime.getConnection()){
            var ids=TransactionIdentity.list(c,X,t);
            for(String ns:List.of("ISO20022_UETR","ISO20022_MSGID","ISO20022_TXID","ISO8583_STAN","ISO8583_RRN","ISO20022_E2E"))
                check(ids.stream().anyMatch(i->i.namespace().equals(ns)),"identity "+ns);
            check(t.equals(TransactionIdentity.resolve(c,X,TransactionIdentity.Key.rrn(X,INST_X,"RRN000000001"))),"RRN resolves to transfer");
            check(t.equals(TransactionIdentity.resolve(c,Z,TransactionIdentity.Key.uetr(t))),"receiver resolves UETR");
        }
        check(count("SELECT count(*) FROM interop_translations WHERE transfer=? AND contract_digest='"+contract.digest()+"' AND preserved LIKE '%DE41%'",t)==1,
            "translation evidence with contract digest and preserved opaque field");
        // Retries: same bytes under new signed requests, concurrently, resolve to the same transfer and historical response.
        try(var pool=Executors.newFixedThreadPool(4)){
            var ids=new ArrayList<UUID>();for(int i=0;i<4;i++)ids.add(admit(x,now(),frame));
            var jobs=ids.stream().map(id->(Callable<InteropTranslationService.Result>)()->service.processInbound(X,id)).toList();
            for(var f:pool.invokeAll(jobs)){var v=f.get();expect(v,"PDNG");check(t.equals(v.transfer()),"retry resolves to one transaction");}
        }
        check(count("SELECT count(*) FROM transfers WHERE sender='"+X+"' AND id=?",t)==1&&count("SELECT count(*) FROM iso_transfer_reference WHERE uetr=?",t)==1,"no duplicate reservation");
        // Repeat MTI with identical exchange identity replays; altered financial content conflicts.
        var repeat=wire("1201",credit("000000001025",at,currentStan(),"RRN000000001",INST_Z));
        expect(service.processInbound(X,admit(x,now(),repeat)),"PDNG");
        error(service.processInbound(X,admit(x,now(),wire("1200",credit("000000002025",at,currentStan(),"RRN000000001",INST_Z)))),"iso_message_id_conflict");
        // Outbound rendering to the 8583 receiver with a switch-assigned STAN, then the receiver's response.
        byte[] pacs008=bytes("SELECT target_bytes FROM interop_translations WHERE transfer=? AND direction='ISO8583_TO_ISO20022'",t);
        var out=service.renderOutbound(Z,InteropCanonical.Kind.FINANCIAL_REQUEST,IsoProfile.CREDIT,pacs008);
        check(java.util.Arrays.equals(out.bytes(),service.renderOutbound(Z,InteropCanonical.Kind.FINANCIAL_REQUEST,IsoProfile.CREDIT,pacs008).bytes()),"rendering idempotent");
        var rendered=contract.codec().decode(out.bytes());
        check("1200".equals(rendered.mti())&&"000000001025".equals(text(rendered,4))&&"Kofi Boateng".equals(text(rendered,117)),"outbound exact amount and names");
        try{service.renderOutbound(X,InteropCanonical.Kind.FINANCIAL_REQUEST,IsoProfile.CREDIT,pacs008);throw new AssertionError("sender render");}
        catch(ClearingException e){check("interop_recipient_mismatch".equals(e.code()),e.code());}
        var resp=response(rendered,"000");
        UUID accept=admit(z,now(),resp);
        var acceptRetries=new ArrayList<UUID>(List.of(accept,accept));
        for(int i=0;i<4;i++)acceptRetries.add(admit(z,now(),resp));
        try(var pool=Executors.newFixedThreadPool(6)){
            var jobs=acceptRetries.stream().map(id->(Callable<InteropTranslationService.Result>)()->service.processInbound(Z,id)).toList();
            for(var f:pool.invokeAll(jobs))expect(f.get(),"ACSC");
        }
        expect(service.processInbound(Z,admit(z,now(),resp)),"ACSC");
        error(service.processInbound(Z,admit(z,now(),response(rendered,"116"))),"iso_message_id_conflict");
        check(count("SELECT count(*) FROM journal WHERE transfer=?",t)==1,"exactly one posting");
        // Immutable original response vs current authoritative state.
        expect(service.processInbound(X,first),"PDNG");
        check(service.current(X,TransactionIdentity.Key.rrn(X,INST_X,"RRN000000001")).state()==JdbcClearingStore.State.SETTLED_FINAL,"current state settled");
        var inquiry=new TreeMap<Integer,byte[]>();inquiry.put(7,ascii(de7(now())));inquiry.put(11,ascii(nextStan()));
        inquiry.put(90,ascii("1200"+text(contract.codec().decode(frame),11)+de7(at)));
        expect(service.processInbound(X,admit(x,now(),wire("1600",inquiry))),"ACSC");
        try{service.current(OUTSIDER,TransactionIdentity.Key.rrn(X,INST_X,"RRN000000001"));throw new AssertionError("leak");}
        catch(ClearingException e){check("transfer_not_found".equals(e.code()),e.code());}
        System.out.println("PASS: 8583->20022 reservation, cross-protocol identities, concurrent retries, repeat MTI, conflict, outbound render, concurrent response, single posting, historical vs current, inquiry");
        return t;
    }

    private void failures()throws Exception{
        long before=count0("SELECT count(*) FROM transfers WHERE sender='"+X+"'");
        error(service.processInbound(X,admit(x,now(),wire("1200",credit("000000500000",now(),nextStan(),"RRN000000002",INST_Z)))),"insufficient_prefund");
        var usd=credit("000000000100",now(),nextStan(),"RRN000000003",INST_Z);usd.put(49,ascii("840"));
        error(service.processInbound(X,admit(x,now(),wire("1200",usd))),"interop_currency_unmapped");
        var noAccount=credit("000000000100",now(),nextStan(),"RRN000000004",INST_Z);noAccount.remove(103);
        error(service.processInbound(X,admit(x,now(),wire("1200",noAccount))),"interop_missing_mandatory_field");
        byte[] good=wire("1200",credit("000000000100",now(),nextStan(),"RRN000000005",INST_Z));
        error(service.processInbound(X,admit(x,now(),java.util.Arrays.copyOf(good,good.length-3))),"iso8583_truncated_frame");
        Instant old=now().minusSeconds(600);
        error(service.processInbound(X,admit(x,now(),wire("1200",credit("000000000100",old,nextStan(),"RRN000000006",INST_Z)))),"interop_timestamp_out_of_window");
        UUID tampered=admitMac(x,now(),good,"k1","interop-x-1",true);
        error(service.processInbound(X,tampered),"iso8583_mac_invalid");
        var spoof=credit("000000000100",now(),nextStan(),"RRN000000007",INST_X);spoof.put(32,ascii(INST_Z));
        error(service.processInbound(X,admit(x,now(),wire("1200",spoof))),"interop_actor_mismatch");
        check(count0("SELECT count(*) FROM transfers WHERE sender='"+X+"'")==before,"no financial side effects from rejected input");
        // Receiver rejects (invalid account): funds released, nothing posted.
        Instant at=now();
        var r=service.processInbound(X,admit(x,at,wire("1200",credit("000000000300",at,nextStan(),"RRN000000008",INST_Z))));
        expect(r,"PDNG");
        BigDecimal held=available(X);
        var out=render(r.transfer());
        expect(service.processInbound(Z,admit(z,now(),response(out,"114"))),"RJCT");
        check(available(X).subtract(held).compareTo(new BigDecimal("3.00"))==0&&count("SELECT count(*) FROM journal WHERE transfer=?",r.transfer())==0,"rejection releases hold, no posting");
        System.out.println("PASS: insufficient funds, invalid currency, missing account, malformed, expired, tampered MAC, spoofed institution and receiver rejection without side effects");
    }

    private void timeoutAndLateConfirmation()throws Exception{
        Instant at=now();
        var r=service.processInbound(X,admit(x,at,wire("1200",credit("000000000150",at,nextStan(),"RRN000000009",INST_Z))));
        expect(r,"PDNG");
        var out=render(r.transfer());
        execute("UPDATE transfers SET deadline=clock_timestamp()-interval '1 second' WHERE id='"+r.transfer()+"'");
        ledger.markOverdue(100);
        check(ledger.inquiry(X,r.transfer()).state()==JdbcClearingStore.State.PENDING_INQUIRY,"timeout holds funds, no automatic reversal");
        check(count("SELECT count(*) FROM transfers WHERE state='REJECTED' AND id=?",r.transfer())==0,"no reversal without authoritative evidence");
        expect(service.processInbound(Z,admit(z,now(),response(out,"000"))),"ACSC");
        check(count("SELECT count(*) FROM journal WHERE transfer=?",r.transfer())==1,"late confirmation posts once");
        System.out.println("PASS: receiver timeout retains hold and late authoritative confirmation settles exactly once");
    }

    private void reversals()throws Exception{
        Instant at=now();String s=nextStan();
        var r=service.processInbound(X,admit(x,at,wire("1200",credit("000000000400",at,s,"RRN000000010",INST_Z))));
        expect(r,"PDNG");
        BigDecimal reserved=reserved(X);
        try(var pool=Executors.newFixedThreadPool(4)){
            var ids=new ArrayList<UUID>();
            for(int i=0;i<4;i++){
                var f=new TreeMap<Integer,byte[]>();f.put(7,ascii(de7(now())));f.put(11,ascii(nextStan()));f.put(25,ascii("4000"));
                f.put(90,ascii("1200"+s+de7(at)));ids.add(admit(x,now(),wire("1420",f)));
            }
            var jobs=ids.stream().map(id->(Callable<InteropTranslationService.Result>)()->service.processInbound(X,id)).toList();
            int admitted=0,dup=0;
            for(var f:pool.invokeAll(jobs)){var v=f.get();if("PDNG".equals(v.status()))admitted++;else if("recall_case_exists".equals(v.error()))dup++;else throw new AssertionError(v.toString());}
            check(admitted==1&&dup==3,"concurrent reversal attempts admit one case");
        }
        check(count("SELECT count(*) FROM iso_recall_cases WHERE original_uetr=?",r.transfer())==1,"one cancellation case");
        check(reserved(X).compareTo(reserved)==0&&ledger.inquiry(X,r.transfer()).state()==JdbcClearingStore.State.AWAITING,"reversal request moves no money by itself");
        var partial=new TreeMap<Integer,byte[]>();partial.put(4,ascii("000000000100"));partial.put(49,ascii("936"));partial.put(7,ascii(de7(now())));
        partial.put(11,ascii(nextStan()));partial.put(25,ascii("4000"));partial.put(90,ascii("1200"+s+de7(at)));
        error(service.processInbound(X,admit(x,now(),wire("1420",partial))),"interop_partial_reversal_unrepresentable");
        var unknown=new TreeMap<Integer,byte[]>();unknown.put(7,ascii(de7(now())));unknown.put(11,ascii(nextStan()));unknown.put(25,ascii("4000"));
        unknown.put(90,ascii("1200999999"+de7(at)));
        error(service.processInbound(X,admit(x,now(),wire("1420",unknown))),"interop_original_not_found");
        ledger.decide(Z,r.transfer(),JdbcClearingStore.Decision.REJECT);
        System.out.println("PASS: concurrent full reversal requests, single case, no implicit money movement, partial reversal refusal, unknown original");
    }

    private void returns(UUID settled)throws Exception{
        var out=bytes("SELECT target_bytes FROM interop_translations WHERE transfer=? AND direction='ISO20022_TO_ISO8583'",settled);
        var o=contract.codec().decode(out);
        String origin="1200"+text(o,11)+text(o,7);
        var f=new TreeMap<Integer,byte[]>();f.put(4,ascii("000000000200"));f.put(49,ascii("936"));f.put(7,ascii(de7(now())));
        f.put(11,ascii(nextStan()));f.put(25,ascii("1001"));f.put(90,ascii(origin));
        var r=service.processInbound(Z,admit(z,now(),wire("1220",f)));
        expect(r,"PDNG");
        check(!settled.equals(r.transfer())&&ledger.inquiry(X,r.transfer()).sender().equals(Z),"partial return is a linked reverse transfer");
        ledger.decide(X,r.transfer(),JdbcClearingStore.Decision.ACCEPT);
        var over=new TreeMap<>(f);over.put(4,ascii("000000000900"));over.put(11,ascii(nextStan()));over.put(7,ascii(de7(now())));
        error(service.processInbound(Z,admit(z,now(),wire("1220",over))),"return_limit");
        check(count("SELECT count(*) FROM journal WHERE transfer=?",settled)==1&&count("SELECT count(*) FROM journal WHERE transfer=?",r.transfer())==1,"original immutable, return posted once");
        System.out.println("PASS: partial return via contract mapping, cumulative cap and immutable original");
    }

    private void controls()throws Exception{
        execute("UPDATE participants SET status='SUSPENDED' WHERE id='"+Z+"'");
        error(service.processInbound(X,admit(x,now(),wire("1200",credit("000000000100",now(),nextStan(),"RRN000000011",INST_Z)))),"participant_unavailable");
        execute("UPDATE participants SET status='ACTIVE' WHERE id='"+Z+"'");
        execute("UPDATE governance_controls SET paused=true,revision=revision+1 WHERE scope='*'");
        UUID paused=admit(x,now(),wire("1200",credit("000000000100",now(),nextStan(),"RRN000000012",INST_Z)));
        try{service.processInbound(X,paused);throw new AssertionError("emergency pause ignored");}
        catch(SQLException e){check("P1401".equals(e.getSQLState()),e.getSQLState());}
        check(count("SELECT count(*) FROM interop_8583_results WHERE request_id=?",paused)==0,"suspension is retryable, not a terminal response");
        execute("UPDATE governance_controls SET paused=false,revision=revision+1 WHERE scope='*'");
        expect(service.processInbound(X,paused),"PDNG");
        UUID outage=admit(x,now(),wire("1200",credit("000000000100",now(),nextStan(),"RRN000000013",INST_Z)));
        hsmDown.set(true);
        try{service.processInbound(X,outage);throw new AssertionError("HSM outage ignored");}
        catch(java.sql.SQLTransientException expected){/* retryable */}
        check(count("SELECT count(*) FROM interop_8583_results WHERE request_id=?",outage)==0,"HSM outage leaves no result");
        // V016: the gateway verifies the MAC too, to derive the debit mandate. An outage at admission is
        // likewise retryable and leaves no claim, inbox entry or mandate behind.
        long claims=count0("SELECT count(*) FROM authenticated_requests");
        try{admit(x,now(),wire("1200",credit("000000000100",now(),nextStan(),"RRN000000015",INST_Z)));
            throw new AssertionError("HSM outage ignored at admission");}
        catch(java.sql.SQLTransientException expected){/* retryable */}
        check(count0("SELECT count(*) FROM authenticated_requests")==claims,"admission outage leaves no claim");
        hsmDown.set(false);
        expect(service.processInbound(X,outage),"PDNG");
        execute("UPDATE iso8583_mac_keys SET revoked_at=clock_timestamp() WHERE handle='interop-z-1'");
        var probe=new TreeMap<Integer,byte[]>(Map.of(7,ascii(de7(now())),11,ascii(nextStan()),90,ascii("1200000001"+de7(now()))));
        error(service.processInbound(Z,admit(z,now(),wire("1600",probe))),"iso8583_mac_key_unavailable");
        provisionMac(Z,"k2","interop-z-2");
        System.out.println("PASS: participant suspension, global emergency pause (retryable), HSM outage retry and MAC key revocation");
    }

    private void interruption()throws Exception{
        Instant at=now();
        UUID req=admit(x,at,wire("1200",credit("000000000100",at,nextStan(),"RRN000000014",INST_Z)));
        long before=count0("SELECT count(*) FROM transfers WHERE sender='"+X+"'");
        try(var blocker=admin.getConnection()){
            blocker.setAutoCommit(false);
            try(var s=blocker.createStatement()){s.execute("SELECT 1 FROM participant_daily_usage WHERE participant='"+X+"' FOR UPDATE");}
            try(var pool=Executors.newSingleThreadExecutor()){
                var job=pool.submit(()->service.processInbound(X,req));
                boolean killed=false;
                for(int i=0;i<100&&!killed;i++){
                    Thread.sleep(50);
                    try(var k=admin.getConnection();var s=k.createStatement();
                        var r=s.executeQuery("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename='ipn_app' AND wait_event_type='Lock'")){
                        killed=r.next()&&r.getBoolean(1);
                    }
                }
                check(killed,"worker blocked mid-transaction after inserting the transfer row");
                try{job.get();throw new AssertionError("terminated worker returned");}
                catch(java.util.concurrent.ExecutionException e){check(e.getCause() instanceof SQLException,"connection failure surfaced");}
            }
            blocker.rollback();
        }
        check(count0("SELECT count(*) FROM transfers WHERE sender='"+X+"'")==before,"interrupted transaction left no transfer");
        check(count("SELECT count(*) FROM interop_8583_results WHERE request_id=?",req)==0,"no partial result");
        var r=service.processInbound(X,req);
        expect(r,"PDNG");
        check(count0("SELECT count(*) FROM transfers WHERE sender='"+X+"'")==before+1,"recovery reserves exactly once");
        System.out.println("PASS: database connection terminated mid-transaction rolls back atomically and the retry recovers exactly once");
    }

    private void reconcile()throws Exception{
        check(count0("SELECT count(*) FROM positions WHERE available<0 OR reserved<0")==0,"no negative positions");
        check(count0("SELECT count(*) FROM (SELECT sum(opening)-sum(available)-sum(reserved) d FROM positions) x WHERE d<>0")==0,"zero ledger drift");
        check(count0("SELECT count(*) FROM transfers t WHERE (t.state='SETTLED_FINAL')<>(EXISTS(SELECT 1 FROM journal j WHERE j.transfer=t.id))")==0,"postings match finality");
        check(count0("SELECT count(*) FROM (SELECT transfer FROM journal GROUP BY transfer HAVING count(*)>1) x")==0,"zero duplicate postings");
        check(count0("""
            SELECT count(*) FROM positions p WHERE p.reserved<>coalesce((SELECT sum(t.amount) FROM transfers t
              WHERE t.sender=p.participant AND t.state IN ('AWAITING','PENDING_INQUIRY')),0)""")==0,"reservations equal open transfers per participant");
        check(count0("""
            SELECT count(*) FROM positions p WHERE p.opening
              -coalesce((SELECT sum(j.amount) FROM journal j WHERE j.debit=p.participant),0)
              +coalesce((SELECT sum(j.amount) FROM journal j WHERE j.credit=p.participant),0)
              <>p.available+p.reserved""")==0,"positions equal opening plus journal per participant");
        check(count0("SELECT count(*) FROM transaction_identities i JOIN transfers t ON t.id=i.transfer WHERE i.owner NOT IN (t.sender,t.receiver)")==0,"no cross-participant identity");
        check(count0("SELECT count(*) FROM interop_8583_results r WHERE r.status IS NOT NULL AND r.transfer IS NOT NULL AND NOT EXISTS(SELECT 1 FROM transfers t WHERE t.id=r.transfer AND r.participant IN (t.sender,t.receiver))")==0,
            "8583 results reference only own transfers");
        check(count0("""
            SELECT count(*) FROM interop_translations x JOIN iso_transfer_reference r ON r.uetr=x.transfer
            WHERE x.direction='ISO8583_TO_ISO20022' AND x.kind='FINANCIAL_REQUEST' AND x.target_bytes IS NOT NULL
              AND position(convert_to(r.original_message_id,'UTF8') in x.target_bytes)=0""")==0,"protocol reconciliation: ISO 20022 reference equals translated message");
        System.out.println("PASS: zero drift, zero duplicate postings, per-participant journal reconciliation, reservations, party-scoped identities and cross-protocol references");
    }

    private Iso8583Codec.Message render(UUID transfer)throws Exception{
        byte[] xml=bytes("SELECT target_bytes FROM interop_translations WHERE transfer=? AND direction='ISO8583_TO_ISO20022' AND kind='FINANCIAL_REQUEST' ORDER BY created_at LIMIT 1",transfer);
        return contract.codec().decode(service.renderOutbound(Z,InteropCanonical.Kind.FINANCIAL_REQUEST,IsoProfile.CREDIT,xml).bytes());
    }
    private byte[] response(Iso8583Codec.Message request,String code){
        var f=new TreeMap<Integer,byte[]>();f.put(7,request.field(7));f.put(11,request.field(11));f.put(39,ascii(code));
        return wire("1210",f);
    }
    private byte[] wire(String mti,Map<Integer,byte[]> f){return contract.codec().encode(new Iso8583Codec.Message(mti,new HashMap<>(f)));}
    private String nextStan(){return String.format("%06d",++stan);}
    private String currentStan(){return String.format("%06d",stan);}
    private static Instant now(){return Instant.now().truncatedTo(ChronoUnit.SECONDS);}
    private static String text(Iso8583Codec.Message m,int de){return new String(m.field(de),java.nio.charset.StandardCharsets.US_ASCII);}
    private Keys keys(String actor,String cert)throws Exception{
        var ec=KeyPairGenerator.getInstance("EC");ec.initialize(new ECGenParameterSpec("secp256r1"));
        var k=new Keys(actor,cert,KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair(),ec.generateKeyPair());
        try(var db=admin.getConnection();var s=db.prepareStatement("INSERT INTO participant_certificates(fingerprint,participant,valid_from,valid_until) VALUES(?,?,now()-interval '1 hour',now()+interval '1 hour')")){
            s.setString(1,cert);s.setString(2,actor);s.executeUpdate();
        }
        try(var db=admin.getConnection();var s=db.prepareStatement("INSERT INTO participant_signing_keys(participant,key_id,ml_dsa,ecdsa,valid_from,valid_until) VALUES(?,'interop-test',?,?,now()-interval '1 hour',now()+interval '1 hour')")){
            s.setString(1,actor);s.setBytes(2,k.pq().getPublic().getEncoded());s.setBytes(3,k.ec().getPublic().getEncoded());s.executeUpdate();
        }
        return k;
    }
    private void provisionMac(String actor,String kid,String handle)throws Exception{
        var g=javax.crypto.KeyGenerator.getInstance("HmacSHA256");g.init(256);macKeys.put(handle,g.generateKey());
        execute("INSERT INTO iso8583_mac_keys(participant,key_id,handle,valid_from,valid_until) VALUES ('"+actor+"','"+kid+"','"+handle+"',now()-interval '1 hour',now()+interval '1 hour')");
    }
    private byte[] tag(String handle,byte[] input)throws java.security.GeneralSecurityException{
        var h=javax.crypto.Mac.getInstance("HmacSHA256");h.init(macKeys.get(handle));return h.doFinal(input);
    }
    private UUID admit(Keys k,Instant at,byte[] body)throws Exception{
        String kid=k.actor().equals(Z)&&macKeys.containsKey("interop-z-2")?"k2":"k1";
        String handle=k.actor().equals(X)?"interop-x-1":kid.equals("k2")?"interop-z-2":"interop-z-1";
        return admitMac(k,at,body,kid,handle,false);
    }
    private UUID admitMac(Keys k,Instant at,byte[] body,String kid,String handle,boolean tamper)throws Exception{
        UUID id=UUID.randomUUID();
        byte[] t=tag(handle,ParticipantMac.input(k.actor(),OP,id,kid,body));
        if(tamper)t[0]^=1;
        var m=new HybridVerifier.Message(k.actor(),"interop-test",OP,id,Instant.now(),ParticipantMac.pack(new ParticipantMac.Frame(kid,body,t)));
        check(auth.authenticateTrustedFingerprint(k.actor(),k.cert(),m,sign("ML-DSA-65",k.pq(),m),sign("SHA256withECDSA",k.ec(),m)),"signed admission");
        return id;
    }
    private static byte[] sign(String alg,KeyPair k,HybridVerifier.Message m)throws Exception{
        var s=Signature.getInstance(alg);s.initSign(k.getPrivate());s.update(HybridVerifier.signingInput(m));return s.sign();
    }
    private BigDecimal available(String p)throws Exception{return decimal("SELECT available FROM positions WHERE participant=?",p);}
    private BigDecimal reserved(String p)throws Exception{return decimal("SELECT reserved FROM positions WHERE participant=?",p);}
    private BigDecimal decimal(String sql,String p)throws Exception{
        try(var db=admin.getConnection();var s=db.prepareStatement(sql)){s.setString(1,p);try(var r=s.executeQuery()){r.next();return r.getBigDecimal(1);}}
    }
    private byte[] bytes(String sql,UUID id)throws Exception{
        try(var db=admin.getConnection();var s=db.prepareStatement(sql)){s.setObject(1,id);try(var r=s.executeQuery()){check(r.next(),"row");return r.getBytes(1);}}
    }
    private long count(String sql,Object arg)throws Exception{
        try(var db=admin.getConnection();var s=db.prepareStatement(sql)){s.setObject(1,arg);try(var r=s.executeQuery()){r.next();return r.getLong(1);}}
    }
    private long count0(String sql)throws Exception{
        try(var db=admin.getConnection();var st=db.createStatement();var r=st.executeQuery(sql)){r.next();return r.getLong(1);}
    }
    private void execute(String sql)throws Exception{try(var db=admin.getConnection();var s=db.createStatement()){s.execute(sql);}}
    private static void check(boolean ok,String message){if(!ok)throw new AssertionError(message);}
    private static void expect(InteropTranslationService.Result r,String status){check(status.equals(r.status())&&r.error()==null,"expected "+status+": "+r);}
    private static void error(InteropTranslationService.Result r,String code){check(code.equals(r.error()),"expected "+code+": "+r);}
}
