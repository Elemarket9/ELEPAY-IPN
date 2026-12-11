package com.elepay.ipn.verification;

import com.elepay.ipn.iso.IsoProfile;
import com.elepay.ipn.kernel.Database;
import com.elepay.ipn.ledger.JdbcClearingStore;
import com.elepay.ipn.proof.FundingInstruction;
import com.elepay.ipn.proof.KeyAttestation;
import com.elepay.ipn.proof.SettlementVerifier;
import com.elepay.ipn.proof.TrustAnchor;
import com.elepay.ipn.witness.Witness;
import com.elepay.ipn.witness.WitnessLog;
import java.math.BigDecimal;
import java.nio.file.Files;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.postgresql.ds.PGSimpleDataSource;

/**
 * Signed funding and the outside witness, attacked by the database owner (who can disable triggers and rewrite
 * rows). Every way of creating money outside a settlement-agent-signed funding instruction or a bank-signed
 * settlement must be caught by the witness, which trusts only the pinned scheme authority.
 * Run last in the suite: the witness also flags (and pauses) the older fixtures' unfunded test banks.
 */
public final class WitnessChecks {
    private static final String A="WIT-A",B="WIT-B",C="WIT-C";
    private final PGSimpleDataSource owner=Database.dataSource("IPN_OWNER");
    private final PGSimpleDataSource runtime=Database.dataSource("IPN_DB");
    private final JdbcClearingStore ledger=new JdbcClearingStore(runtime);
    private final TestMandates banks=new TestMandates(owner);
    private KeyPair authorityPq,authorityEc,agentPq,agentEc;
    private TrustAnchor anchor;private String agentAttestation;

    public static void main(String[] args)throws Exception{new WitnessChecks().run();}

    private void run()throws Exception{
        authorityPq=KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();authorityEc=ec();
        anchor=new TrustAnchor("scheme-2026",authorityPq.getPublic(),authorityEc.getPublic());
        agentPq=KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();agentEc=ec();
        agentAttestation=KeyAttestation.issue(FundingInstruction.AGENT,"agent-1",agentPq.getPublic(),agentEc.getPublic(),
            Instant.now().minus(Duration.ofHours(1)),Instant.now().plus(Duration.ofDays(1)),"scheme-2026",authorityPq.getPrivate(),authorityEc.getPrivate()).encode();
        exec("INSERT INTO participants(id) VALUES ('"+A+"'),('"+B+"'),('"+C+"')");
        for(String reserved:new String[]{"IVSP-FAKE","SETTLEMENT-AGENT"}){   // role names the scheme authority attests to
            try{exec("INSERT INTO participants(id) VALUES ('"+reserved+"')");throw new AssertionError("participant "+reserved+" registered");}
            catch(SQLException refused){check("23514".equals(refused.getSQLState()),refused.toString());}
        }
        exec("CREATE ROLE test_witness LOGIN IN ROLE ipn_witness NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 4 PASSWORD 'disposable-witness-password'");
        var login=new PGSimpleDataSource();login.setURL(System.getenv("IPN_OWNER_URL"));login.setUser("test_witness");login.setPassword("disposable-witness-password");
        for(String bank:new String[]{A,B}){
            var s=banks.signer(bank);
            var a=KeyAttestation.issue(bank,s.keyId(),s.pq().getPublic(),s.ec().getPublic(),Instant.now().minus(Duration.ofHours(1)),
                Instant.now().plus(Duration.ofDays(1)),"scheme-2026",authorityPq.getPrivate(),authorityEc.getPrivate());
            exec("INSERT INTO participant_key_attestations(participant,key_id,attestation) VALUES('"+bank+"','"+s.keyId()+"','"+a.encode()+"')");
        }

        // Liquidity comes only from the settlement agent's signed instructions.
        fund(A,"FUND","500.00",agentPq,agentEc,agentAttestation);
        fund(B,"FUND","300.00",agentPq,agentEc,agentAttestation);
        fund(C,"FUND","100.00",agentPq,agentEc,agentAttestation);
        UUID paid=UUID.randomUUID();
        check(banks.authorize(A,B,paid,"25.00"),"A signs 25.00 to B");
        ledger.reserve(A,B,paid,"25.00");
        check(banks.decide(ledger,B,paid,JdbcClearingStore.Decision.ACCEPT).state()==JdbcClearingStore.State.SETTLED_FINAL,"B accepts; settled");
        var witness=new Witness(login,anchor,new SettlementVerifier(anchor,new IsoProfile()),null);
        var clean=mine(witness.pass());
        check(clean.isEmpty(),"funded banks and a signed settlement are fully explained: "+clean);
        System.out.println("PASS: witness explains every balance from signed funding and a bank-signed settlement");
        settlementAccount(witness);
        stripedUnderLoad(login);
        sponsoredRouting(login);

        // The owner cannot simply raise an opening balance.
        try{exec("UPDATE positions SET opening=opening+100,available=available+100 WHERE participant='"+A+"'");throw new AssertionError("opening raised");}
        catch(SQLException refused){check("55000".equals(refused.getSQLState()),refused.toString());}
        // An owner who disables that guard is caught by the witness, and A is paused.
        exec("ALTER TABLE position_accounts DISABLE TRIGGER positions_opening_signed");
        try{exec("UPDATE positions SET opening=opening+100,available=available+100 WHERE participant='"+A+"'");}
        finally{exec("ALTER TABLE position_accounts ENABLE TRIGGER positions_opening_signed");}
        var minted=mine(witness.pass());
        check(has(minted,A,"UNBACKED_OPENING"),"minted opening caught: "+minted);
        check(count("SELECT count(*) FROM governance_controls WHERE scope='"+A+"' AND paused")==1,"minting bank paused");
        check(count("SELECT count(*) FROM witness_alarms WHERE participant='"+A+"' AND kind='UNBACKED_OPENING' AND action='SCOPED_PAUSE'")==1,"alarm recorded with the pause");
        System.out.println("PASS: liquidity added by editing the database is caught and the participant paused");

        // A funding instruction the owner signs with a self-made authority does not count.
        KeyPair fakePq=KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair(),fakeEc=ec(),rogueAuthPq=KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair(),rogueAuthEc=ec();
        String rogue=KeyAttestation.issue(FundingInstruction.AGENT,"agent-1",fakePq.getPublic(),fakeEc.getPublic(),Instant.now().minus(Duration.ofHours(1)),
            Instant.now().plus(Duration.ofDays(1)),"scheme-2026",rogueAuthPq.getPrivate(),rogueAuthEc.getPrivate()).encode();
        fund(C,"FUND","1000.00",fakePq,fakeEc,rogue);
        var forged=mine(witness.pass());
        check(has(forged,C,"INVALID_FUNDING")&&has(forged,C,"UNBACKED_OPENING"),"forged funding caught: "+forged);
        System.out.println("PASS: a funding instruction not signed under the scheme authority's attestation is refused by the witness");

        // Changing available (not opening) breaks the signed balance.
        exec("UPDATE positions SET available=available+50 WHERE participant='"+B+"'");
        check(has(mine(witness.pass()),B,"BALANCE_MISMATCH"),"inflated available caught");
        // Rewriting verified history: delete a funding the witness already verified.
        exec("ALTER TABLE funding_instructions DISABLE TRIGGER funding_instructions_immutable");
        try{exec("DELETE FROM funding_instructions WHERE participant='"+A+"' AND amount=500");}
        finally{exec("ALTER TABLE funding_instructions ENABLE TRIGGER funding_instructions_immutable");}
        check(witness.pass().stream().anyMatch(a->a.kind().equals("HISTORY_REWRITTEN")),"removed verified funding caught");
        System.out.println("PASS: inflated balances and rewritten funding history are caught");

        // The witness's own log refuses to start once edited.
        var dir=Files.createTempDirectory("witness");var file=dir.resolve("witness.log");
        var log=new WitnessLog(file);log.record(witness.checkpoint(),1);
        log.record(new Witness.Checkpoint(witness.checkpoint().sequence(),witness.checkpoint().head(),0,"0".repeat(64)),2);
        check(new WitnessLog(file).lastCheckpoint()!=null,"intact log reopens");
        Files.writeString(file,Files.readString(file).replaceFirst("\"alarms\":1","\"alarms\":0"));
        try{new WitnessLog(file);throw new AssertionError("edited log accepted");}catch(java.io.IOException expected){/* refused */}
        // The witness login reads only through its functions.
        try(var c=login.getConnection();var s=c.createStatement()){s.execute("SELECT * FROM positions");throw new AssertionError("witness read a table");}
        catch(SQLException denied){check("42501".equals(denied.getSQLState()),denied.toString());}
        try(var c=runtime.getConnection();var s=c.createStatement()){s.execute("SELECT * FROM witness_positions()");throw new AssertionError("runtime used the witness feed");}
        catch(SQLException denied){check("42501".equals(denied.getSQLState()),denied.toString());}
        System.out.println("PASS: the witness log is tamper-evident and the witness login has no table access; the runtime cannot impersonate it");
    }

    /** V047: 50 threads pay through a 16-stripe hot participant while the witness keeps passing; it must find nothing. */
    private void stripedUnderLoad(PGSimpleDataSource login)throws Exception{
        String h1="WIT-H1",h2="WIT-H2";
        exec("INSERT INTO participants(id) VALUES ('"+h1+"'),('"+h2+"')");
        for(String bank:new String[]{h1,h2}){
            var k=banks.signer(bank);
            var a=KeyAttestation.issue(bank,k.keyId(),k.pq().getPublic(),k.ec().getPublic(),Instant.now().minus(Duration.ofHours(1)),
                Instant.now().plus(Duration.ofDays(1)),"scheme-2026",authorityPq.getPrivate(),authorityEc.getPrivate());
            exec("INSERT INTO participant_key_attestations(participant,key_id,attestation) VALUES('"+bank+"','"+k.keyId()+"','"+a.encode()+"')");
            fund(bank,"FUND","5000.00",agentPq,agentEc,agentAttestation);
        }
        exec("SELECT ipn_set_position_stripes('"+h1+"',16)");
        record Pay(String sender,String receiver,UUID id,String amount,boolean accept){}
        var queue=new java.util.concurrent.ConcurrentLinkedQueue<Pay>();var r=new java.util.Random(11);
        for(int i=0;i<200;i++){
            boolean out=r.nextBoolean();var p=new Pay(out?h1:h2,out?h2:h1,UUID.randomUUID(),(1+r.nextInt(30))+".00",r.nextInt(5)!=0);
            if(banks.authorize(p.sender(),p.receiver(),p.id(),p.amount())
                    &&banks.authorizeDecision(p.receiver(),p.id(),p.accept()?JdbcClearingStore.Decision.ACCEPT:JdbcClearingStore.Decision.REJECT))queue.add(p);
        }
        var witness=new Witness(login,anchor,new SettlementVerifier(anchor,new IsoProfile()),null);
        var running=new java.util.concurrent.atomic.AtomicBoolean(true);
        var seen=new java.util.concurrent.ConcurrentLinkedQueue<Witness.Alarm>();var passes=new java.util.concurrent.atomic.AtomicInteger();
        var watcher=Thread.ofPlatform().start(()->{
            while(running.get())try{for(var a:witness.pass())if(a.participant().startsWith("WIT-H"))seen.add(a);passes.incrementAndGet();}
            catch(SQLException e){seen.add(new Witness.Alarm("WIT-H?","PASS_FAILED",e.getSQLState()));}
        });
        var failures=new java.util.concurrent.ConcurrentLinkedQueue<String>();
        try(var pool=java.util.concurrent.Executors.newFixedThreadPool(50)){
            var jobs=new java.util.ArrayList<java.util.concurrent.Future<?>>();
            for(int t=0;t<50;t++)jobs.add(pool.submit(()->{
                Pay p;
                while((p=queue.poll())!=null)for(int attempt=0;;attempt++){
                    try{ledger.reserve(p.sender(),p.receiver(),p.id(),p.amount());
                        ledger.decide(p.receiver(),p.id(),p.accept()?JdbcClearingStore.Decision.ACCEPT:JdbcClearingStore.Decision.REJECT);break;}
                    catch(com.elepay.ipn.kernel.ClearingException e){if(!"insufficient_prefund".equals(e.code()))failures.add(e.code());break;}
                    catch(SQLException e){
                        if(("55P03".equals(e.getSQLState())||"57014".equals(e.getSQLState()))&&attempt<20)continue;   // overload: retry same id
                        failures.add(e.getSQLState());break;}
                }
                return null;
            }));
            for(var j:jobs)j.get();
        }
        running.set(false);watcher.join();
        for(var a:witness.pass())if(a.participant().startsWith("WIT-H"))seen.add(a);
        check(failures.isEmpty(),"no deadlocks or failures under load: "+failures.stream().distinct().limit(3).toList());
        check(passes.get()>0&&seen.isEmpty(),"witness found nothing across "+passes.get()+" concurrent passes and a final one: "+seen.stream().limit(3).toList());
        check(count("SELECT count(*) FROM position_stripes WHERE participant='"+h1+"' AND reserved<>0")==0,"no reservation left on any stripe");
        System.out.println("PASS: 50 threads through a 16-stripe participant; the witness found every balance explained in "+passes.get()+" concurrent passes");
    }

    /** V107/V109: independent witness verifies sponsored pacs.008 routing against transfer_sponsored_routing and catches tampering. */
    private void sponsoredRouting(PGSimpleDataSource login)throws Exception{
        String s1="WIT-S1",s2="WIT-S2",i1="IND-WIT-1",i2="IND-WIT-2";
        exec("INSERT INTO participants(id) VALUES ('"+s1+"'),('"+s2+"')");
        for(String bank:new String[]{s1,s2}){
            var k=banks.signer(bank);
            var a=KeyAttestation.issue(bank,k.keyId(),k.pq().getPublic(),k.ec().getPublic(),Instant.now().minus(Duration.ofHours(1)),
                Instant.now().plus(Duration.ofDays(1)),"scheme-2026",authorityPq.getPrivate(),authorityEc.getPrivate());
            exec("INSERT INTO participant_key_attestations(participant,key_id,attestation) VALUES('"+bank+"','"+k.keyId()+"','"+a.encode()+"')");
            fund(bank,"FUND","1000.00",agentPq,agentEc,agentAttestation);
        }
        exec("INSERT INTO indirect_participants(indirect_id,sponsor,since,status,display_name,institution_type,"
            +"per_transfer_limit,daily_limit,max_per_transfer_limit,max_daily_limit) VALUES "
            +"('"+i1+"','"+s1+"',current_date,'ACTIVE','Witness Indirect 1','FINTECH',500,1000,500,1000),"
            +"('"+i2+"','"+s2+"',current_date,'ACTIVE','Witness Indirect 2','EMI',500,1000,500,1000)");
        long prevCop=count("SELECT value::bigint FROM ipn_settings WHERE key='name_confirmation_required'");
        exec("UPDATE ipn_settings SET value=0 WHERE key='name_confirmation_required'");
        UUID uetr=UUID.randomUUID();
        try{
            var iso=new IsoProfile();
            var proc=new com.elepay.ipn.clearing.IsoClearingProcessor(runtime,iso);
            Instant now=Instant.now();
            String day=now.atZone(com.elepay.ipn.kernel.Settings.settlementZone()).toLocalDate().toString();
            String msgId="WSP"+uetr.toString().replace("-","").substring(0,16);
            String xml="<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                +"<Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08\"><FIToFICstmrCdtTrf>"
                +"<GrpHdr><MsgId>"+msgId+"</MsgId><CreDtTm>"+now+"</CreDtTm><NbOfTxs>1</NbOfTxs>"
                +"<SttlmInf><SttlmMtd>CLRG</SttlmMtd></SttlmInf>"
                +"<InstgAgt><FinInstnId><ClrSysMmbId><MmbId>"+s1+"</MmbId></ClrSysMmbId></FinInstnId></InstgAgt>"
                +"<InstdAgt><FinInstnId><ClrSysMmbId><MmbId>"+s2+"</MmbId></ClrSysMmbId></FinInstnId></InstdAgt></GrpHdr>"
                +"<CdtTrfTxInf><PmtId><EndToEndId>E2E-"+msgId+"</EndToEndId><TxId>TX-"+msgId+"</TxId><UETR>"+uetr+"</UETR></PmtId>"
                +"<IntrBkSttlmAmt Ccy=\"GHS\">40.00</IntrBkSttlmAmt><IntrBkSttlmDt>"+day+"</IntrBkSttlmDt>"
                +"<ChrgBr>SLEV</ChrgBr><Dbtr><Nm>Ama</Nm></Dbtr><DbtrAcct><Id><Othr><Id>A1</Id></Othr></Id></DbtrAcct>"
                +"<DbtrAgt><FinInstnId><ClrSysMmbId><MmbId>"+i1+"</MmbId></ClrSysMmbId></FinInstnId></DbtrAgt>"
                +"<CdtrAgt><FinInstnId><ClrSysMmbId><MmbId>"+i2+"</MmbId></ClrSysMmbId></FinInstnId></CdtrAgt>"
                +"<Cdtr><Nm>Kofi</Nm></Cdtr><CdtrAcct><Id><Othr><Id>A2</Id></Othr></Id></CdtrAcct></CdtTrfTxInf>"
                +"<SplmtryData><Envlp><CustomerSecurity xmlns=\"urn:elepay:ipn:customer-security:v1\">"
                +"<Channel>DIGITAL</Channel><PayeeAddedAt>"+now.minusSeconds(86400)+"</PayeeAddedAt>"
                +"</CustomerSecurity></Envlp></SplmtryData></FIToFICstmrCdtTrf></Document>";
            byte[] env=com.elepay.ipn.iso.IsoEnvelope.pack(com.elepay.ipn.iso.IsoEnvelope.header(s1,s2,IsoProfile.CREDIT,msgId,now),xml.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            var sig1=banks.signer(s1);UUID req1=UUID.randomUUID();
            var m1=TestMandates.sign(sig1,"pacs.008",req1,now,env);
            check(banks.gateway(s1,com.elepay.ipn.gateway.DebitMandates.iso20022(iso)).authenticateTrustedFingerprint(s1,sig1.cert(),m1.message(),m1.pq(),m1.ec()),"admit sponsored pacs.008");
            banks.verify(s1,req1);
            check(proc.process(s1,req1).error()==null,"reserve sponsored pacs.008");

            String stsId="WST"+uetr.toString().replace("-","").substring(0,16);
            String sXml="<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                +"<Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:pacs.002.001.10\"><FIToFIPmtStsRpt>"
                +"<GrpHdr><MsgId>"+stsId+"</MsgId><CreDtTm>"+now+"</CreDtTm>"
                +"<InstgAgt><FinInstnId><ClrSysMmbId><MmbId>"+s2+"</MmbId></ClrSysMmbId></FinInstnId></InstgAgt>"
                +"<InstdAgt><FinInstnId><ClrSysMmbId><MmbId>"+IsoProfile.SWITCH+"</MmbId></ClrSysMmbId></FinInstnId></InstdAgt></GrpHdr>"
                +"<TxInfAndSts><OrgnlGrpInf><OrgnlMsgId>"+msgId+"</OrgnlMsgId><OrgnlMsgNmId>"+IsoProfile.CREDIT+"</OrgnlMsgNmId></OrgnlGrpInf>"
                +"<OrgnlEndToEndId>E2E-"+msgId+"</OrgnlEndToEndId><OrgnlTxId>TX-"+msgId+"</OrgnlTxId><OrgnlUETR>"+uetr+"</OrgnlUETR>"
                +"<TxSts>ACSP</TxSts></TxInfAndSts></FIToFIPmtStsRpt></Document>";
            byte[] sEnv=com.elepay.ipn.iso.IsoEnvelope.pack(com.elepay.ipn.iso.IsoEnvelope.header(s2,IsoProfile.SWITCH,IsoProfile.STATUS,stsId,now),sXml.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            var sig2=banks.signer(s2);UUID req2=UUID.randomUUID();
            var m2=TestMandates.sign(sig2,"pacs.002",req2,now,sEnv);
            check(banks.gateway(s2,com.elepay.ipn.gateway.DebitMandates.iso20022(iso)).authenticateTrustedFingerprint(s2,sig2.cert(),m2.message(),m2.pq(),m2.ec()),"admit sponsored pacs.002");
            banks.verify(s2,req2);
            check(proc.process(s2,req2).error()==null,"settle sponsored pacs.008");

            var cleanWitness=new Witness(login,anchor,new SettlementVerifier(anchor,iso),null);
            var cleanAlarms=cleanWitness.pass().stream().filter(a->a.participant().startsWith("WIT-S")).toList();
            check(cleanAlarms.isEmpty(),"valid sponsored pacs.008 raises zero witness alarms: "+cleanAlarms);

            // Owner disables immutability trigger and tampers debtor_agent:
            // 1) Existing cleanWitness MUST catch post-verification tampering via HISTORY_REWRITTEN on next pass!
            // 2) Fresh witness MUST catch mismatch via SPONSORED_ROUTING_MISMATCH!
            exec("ALTER TABLE transfer_sponsored_routing DISABLE TRIGGER transfer_sponsored_routing_immutable");
            try{exec("UPDATE transfer_sponsored_routing SET debtor_agent='IND-TAMPER' WHERE transfer='"+uetr+"'");}
            finally{exec("ALTER TABLE transfer_sponsored_routing ENABLE TRIGGER transfer_sponsored_routing_immutable");}
            try{
                var postTamperAlarms=cleanWitness.pass();
                check(postTamperAlarms.stream().anyMatch(a->a.kind().equals("HISTORY_REWRITTEN")),
                    "post-verification routing tamper caught by existing witness: "+postTamperAlarms);
                var tamperWitness=new Witness(login,anchor,new SettlementVerifier(anchor,iso),null);
                var tamperAlarms=tamperWitness.pass().stream().filter(a->a.participant().equals(s1)).toList();
                check(has(tamperAlarms,s1,"SPONSORED_ROUTING_MISMATCH"),"tampered sponsored routing caught by fresh witness: "+tamperAlarms);
            }finally{
                exec("ALTER TABLE transfer_sponsored_routing DISABLE TRIGGER transfer_sponsored_routing_immutable");
                try{exec("UPDATE transfer_sponsored_routing SET debtor_agent='"+i1+"' WHERE transfer='"+uetr+"'");}
                finally{exec("ALTER TABLE transfer_sponsored_routing ENABLE TRIGGER transfer_sponsored_routing_immutable");}
            }

            // Owner tampers immutable indirect_sponsorship_history: existing witness MUST catch via HISTORY_REWRITTEN.
            exec("ALTER TABLE indirect_sponsorship_history DISABLE TRIGGER indirect_history_immutable");
            try{exec("UPDATE indirect_sponsorship_history SET per_transfer_limit=99999 WHERE indirect_id='"+i1+"' AND version=1");}
            finally{exec("ALTER TABLE indirect_sponsorship_history ENABLE TRIGGER indirect_history_immutable");}
            try{
                var histAlarms=cleanWitness.pass();
                check(histAlarms.stream().anyMatch(a->a.kind().equals("HISTORY_REWRITTEN")),
                    "sponsorship history tamper caught by witness: "+histAlarms);
            }finally{
                exec("ALTER TABLE indirect_sponsorship_history DISABLE TRIGGER indirect_history_immutable");
                try{exec("UPDATE indirect_sponsorship_history SET per_transfer_limit=500 WHERE indirect_id='"+i1+"' AND version=1");}
                finally{exec("ALTER TABLE indirect_sponsorship_history ENABLE TRIGGER indirect_history_immutable");}
            }
            System.out.println("PASS: witness independently verifies V107/V111 sponsored pacs.008 routing, historical versions, and catches post-verification routing/history tampering");
        }finally{
            exec("UPDATE ipn_settings SET value="+prevCop+" WHERE key='name_confirmation_required'");
        }
    }
    /** V069: the settlement account at the RTGS must hold exactly the liquidity the agent signed into IPN. */
    private void settlementAccount(Witness witness)throws Exception{
        Instant now=Instant.now();
        BigDecimal signedIn=BigDecimal.ZERO;      // every funding verified under this run's authority, across all tests
        try(var c=owner.getConnection();var s=c.createStatement();var r=s.executeQuery("SELECT encoded FROM funding_instructions")){
            while(r.next()){
                FundingInstruction f;
                try{f=FundingInstruction.decode(r.getString(1));}catch(RuntimeException unreadable){continue;}
                if(f.verify(anchor)==null&&!f.signedAt().isAfter(now))signedIn=signedIn.add("FUND".equals(f.direction())?f.amount():f.amount().negate());
            }
        }
        statement(signedIn,now,agentPq,agentEc,agentAttestation);
        check(witness.pass().stream().noneMatch(a->a.kind().equals("SETTLEMENT_ACCOUNT_MISMATCH")||a.kind().equals("INVALID_STATEMENT")),
            "a statement matching the signed funding raises nothing");
        statement(signedIn.subtract(new BigDecimal("1.00")),now,agentPq,agentEc,agentAttestation);
        check(witness.pass().stream().anyMatch(a->a.kind().equals("SETTLEMENT_ACCOUNT_MISMATCH")),"1 GHS short in the settlement account is caught");
        KeyPair fakePq=KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair(),fakeEc=ec();
        String rogue=KeyAttestation.issue(FundingInstruction.AGENT,"agent-1",fakePq.getPublic(),fakeEc.getPublic(),Instant.now().minus(Duration.ofHours(1)),
            Instant.now().plus(Duration.ofDays(1)),"scheme-2026",fakePq.getPrivate(),fakeEc.getPrivate()).encode();
        statement(signedIn,now,fakePq,fakeEc,rogue);
        check(witness.pass().stream().anyMatch(a->a.kind().equals("INVALID_STATEMENT")),"a statement not signed under the scheme authority is refused");
        try(var c=runtime.getConnection();var s=c.createStatement()){s.execute("SELECT ipn_record_settlement_statement('x')");throw new AssertionError("runtime recorded a statement");}
        catch(SQLException denied){check("42501".equals(denied.getSQLState()),denied.toString());}
        System.out.println("PASS: settlement account statements reconcile against signed funding; a shortfall and a forged statement are caught");
    }
    private void statement(BigDecimal balance,Instant asOf,KeyPair pq,KeyPair ec,String attestation)throws Exception{
        var s=com.elepay.ipn.proof.SettlementStatement.issue(UUID.randomUUID(),"IPN-SETTLEMENT",balance,asOf,"agent-1",pq.getPublic(),ec.getPublic(),attestation,pq.getPrivate(),ec.getPrivate());
        try(var c=owner.getConnection();var p=c.prepareStatement("SELECT ipn_record_settlement_statement(?)")){p.setString(1,s.encode());p.execute();}
    }
    private void fund(String who,String direction,String amount,KeyPair pq,KeyPair ec,String attestation)throws Exception{
        var f=FundingInstruction.issue(UUID.randomUUID(),who,direction,new BigDecimal(amount),"agent-1",pq.getPublic(),ec.getPublic(),attestation,pq.getPrivate(),ec.getPrivate());
        try(var c=owner.getConnection();var p=c.prepareStatement("SELECT ipn_apply_funding(?)")){p.setString(1,f.encode());p.execute();}
    }
    private static List<Witness.Alarm> mine(List<Witness.Alarm> all){return all.stream().filter(a->a.participant().startsWith("WIT-")).toList();}
    private static boolean has(List<Witness.Alarm> alarms,String who,String kind){return alarms.stream().anyMatch(a->a.participant().equals(who)&&a.kind().equals(kind));}
    private void exec(String sql)throws SQLException{try(var c=owner.getConnection();var s=c.createStatement()){s.execute(sql);}}
    private long count(String sql)throws SQLException{try(var c=owner.getConnection();var s=c.createStatement();var r=s.executeQuery(sql)){r.next();return r.getLong(1);}}
    private static KeyPair ec()throws Exception{var g=KeyPairGenerator.getInstance("EC");g.initialize(new ECGenParameterSpec("secp256r1"));return g.generateKeyPair();}
    private static void check(boolean ok,String message){if(!ok)throw new AssertionError(message);}
}
