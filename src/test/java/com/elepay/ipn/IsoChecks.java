package com.elepay.ipn;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.sql.SQLException;
import java.time.Instant;
import java.time.ZoneId;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import java.util.stream.IntStream;
import org.postgresql.ds.PGSimpleDataSource;

/** Full schema, real signature admission and database clearing; no test-only ledger. */
public final class IsoChecks {
    private static final String A="BANK-A",B="BANK-B",C="BANK-C";
    private final PGSimpleDataSource admin=Main.dataSource("IPN_OWNER");
    private final PGSimpleDataSource runtime=Main.dataSource("IPN_DB");
    private final IsoProfile profile;
    private final IsoClearingProcessor processor;
    private final ParticipantAuthenticator auth=new ParticipantAuthenticator(runtime);
    private final JdbcClearingStore ledger=new JdbcClearingStore(runtime);
    private final java.util.Map<String,javax.crypto.SecretKey> macKeys=new java.util.HashMap<>();
    private final ParticipantMac mac=new ParticipantMac((handle,input,tag)->{
        if(!macKeys.containsKey(handle))throw new java.security.GeneralSecurityException("test token missing");
        return java.security.MessageDigest.isEqual(testMac(handle,input),tag);
    });
    private record Keys(String actor,String cert,KeyPair pq,KeyPair ec){}
    private record Payment(UUID id,String msg,String end,String tx,Instant at){}
    private IsoChecks()throws Exception{profile=new IsoProfile();processor=new IsoClearingProcessor(runtime,profile);}
    public static void main(String[] args)throws Exception{new IsoChecks().run();}

    private void run()throws Exception{
        Keys a=keys(A,"d".repeat(64)),b=keys(B,"e".repeat(64)),c=keys(C,"f".repeat(64));
        allSchemasRejectMalformed();
        nativeNetwork(a,b);
        nativeRisk(a,b);
        bahChecks(a,b);
        rtpChecks(a,b,c);
        iso8583Routing(a,b,c);
        Payment p=payment();
        String xml=credit(p,"10.25");
        check(profile.parse("pacs.008",A,p.at(),bytes(xml)) instanceof IsoProfile.Credit,"schema and business validation");
        bad(p,xml.replace("<NbOfTxs>1</NbOfTxs>","<NbOfTxs>2</NbOfTxs>"));
        bad(p,xml.replace("Ccy=\"GHS\"","Ccy=\"USD\""));
        bad(p,xml.replace("10.25","10.251"));
        bad(p,xml.replace("<CtrlSum>10.25</CtrlSum>","<CtrlSum>10.26</CtrlSum>"));
        bad(p,xml.replaceFirst("<IntrBkSttlmDt>[^<]+</IntrBkSttlmDt>",""));
        bad(p,xml.replace("<ChrgBr>", "<IntrBkSttlmDt>"+day(p)+"</IntrBkSttlmDt><ChrgBr>"));
        bad(p,xml.replace("<Dbtr>",agent("InstgAgt",A)+"<Dbtr>"));
        bad(p,xml.replace("<MmbId>BANK-A</MmbId>","<MmbId>BANK-C</MmbId>"));
        bad(p,xml.replace(IsoProfile.CREDIT,"pacs.008.001.09"));
        bad(p,"<!DOCTYPE Document [<!ENTITY x SYSTEM 'file:///etc/passwd'>]>"+xml);
        System.out.println("PASS: full ISO schemas, repository date/agent/count/amount rules and GHS precision");

        UUID req=admit(a,"pacs.008",p.at(),xml);
        expect(processor.process(A,req),"PDNG");
        var reports=new IsoStatusReports(runtime,profile);
        check(new String(reports.report(A,req),StandardCharsets.UTF_8).contains("<TxSts>PDNG</TxSts>"),"pending report");
        expect(processor.process(A,req),"PDNG");
        expect(processor.process(A,admit(a,"pacs.008",p.at(),xml)),"PDNG");
        check(ledger.inquiry(A,p.id()).state()==JdbcClearingStore.State.AWAITING,"reserved");
        error(processor.process(A,admit(a,"pacs.008",p.at(),xml.replace("10.25","11.25"))),"iso_message_id_conflict");
        Payment duplicate=new Payment(p.id(),shortId(),p.end(),shortId(),p.at());
        error(processor.process(A,admit(a,"pacs.008",p.at(),credit(duplicate,"10.25"))),"iso_uetr_conflict");
        System.out.println("PASS: authenticated credit reservation and duplicate/conflict handling");

        expect(processor.process(B,admit(b,"pacs.002",p.at(),status(p,B,"ACTC",null))),"PDNG");
        expect(processor.process(B,admit(b,"pacs.002",p.at(),status(p,B,"ACCP",null))),"PDNG");
        error(processor.process(B,admit(b,"pacs.002",p.at(),status(p,B,"ACSC",null))),"iso_status_not_allowed");
        error(processor.process(A,admit(a,"pacs.002",p.at(),status(p,A,"ACSP",null))),"transfer_not_found");
        error(processor.process(C,admit(c,"pacs.028",p.at(),inquiry(p,C))),"transfer_not_found");
        error(processor.process(B,admit(b,"pacs.002",p.at(),status(p,B,"ACSP",null).replace(p.tx(),"WRONG"))),"iso_reference_mismatch");
        check(ledger.inquiry(A,p.id()).state()==JdbcClearingStore.State.AWAITING,"no premature settlement");
        try(var db=admin.getConnection();var st=db.prepareStatement("UPDATE transfers SET deadline=clock_timestamp()-interval '1 second' WHERE id=?")){
            st.setObject(1,p.id());st.executeUpdate();
        }
        ledger.markOverdue(100);
        expect(processor.process(A,admit(a,"pacs.028",p.at(),inquiry(p,A))),"PDNG");
        check(ledger.inquiry(A,p.id()).state()==JdbcClearingStore.State.PENDING_INQUIRY,"hold retained");
        UUID decision=admit(b,"pacs.002",p.at(),status(p,B,"ACSP",null));
        try(var pool=Executors.newFixedThreadPool(4)){
            var jobs=IntStream.range(0,4).mapToObj(i->(Callable<IsoClearingProcessor.Result>)()->processor.process(B,decision)).toList();
            for(var f:pool.invokeAll(jobs))expect(f.get(),"ACSC");
        }
        expect(processor.process(A,admit(a,"pacs.028",p.at(),inquiry(p,A))),"ACSC");
        error(processor.process(B,admit(b,"pacs.002",p.at(),status(p,B,"RJCT","AC01"))),"decision_conflict");
        check(count("SELECT count(*) FROM journal WHERE transfer=?",p.id())==1,"exactly one final posting");
        expect(processor.process(A,req),"PDNG");
        expect(processor.process(A,admit(a,"pacs.008",p.at(),xml)),"PDNG");
        expect(processor.process(A,admit(a,"pacs.028",p.at(),inquiry(p,A))),"ACSC");
        check(count("SELECT count(*) FROM journal WHERE transfer=?",p.id())==1,"original receipt replay after settlement");
        Instant bridgeAt=Instant.now();
        var bridgeRouter=new Iso8583Router(runtime,mac);
        byte[] collision=wire8583("0200",p.id(),B,"000000001025","CROSS0000001","TERMA001",null,bridgeAt,Iso8583Codec.Bitmap.BINARY);
        UUID cross=admitMac(a,Iso8583Router.RESERVE,bridgeAt,collision,"v2","test-a-2",false);
        check("iso8583_duplicate_conflict".equals(bridgeRouter.process(A,cross).error()),"8583 cannot adopt a 20022 UUID");
        check(count("SELECT count(*) FROM journal WHERE transfer=?",p.id())==1,"cross-protocol conflict no double post");
        Payment insufficient=payment();
        error(processor.process(A,admit(a,"pacs.008",insufficient.at(),credit(insufficient,"2000.00"))),"insufficient_prefund");
        check(count("SELECT count(*) FROM transfers WHERE id=?",insufficient.id())==0,"actual insufficient prefund rolls back");
        System.out.println("PASS: post-finality original receipt replay, cross-protocol UUID exclusion and real insufficient prefund");
        byte[] finalReport=reports.report(B,decision);
        check(new String(finalReport,StandardCharsets.UTF_8).contains("<TxSts>ACSC</TxSts>"),"final report");
        check(java.util.Arrays.equals(finalReport,reports.report(B,decision)),"stable report");
        try{reports.report(C,decision);throw new AssertionError("foreign report");}catch(ClearingException e){check("iso_report_not_available".equals(e.code()),e.code());}
        System.out.println("PASS: status authority, provisional acceptance, timeout, late finality and concurrent replay");

        Payment r=payment();
        expect(processor.process(A,admit(a,"pacs.008",r.at(),credit(r,"2.00"))),"PDNG");
        UUID rejection=admit(b,"pacs.002",r.at(),status(r,B,"RJCT","AC01"));
        expect(processor.process(B,rejection),"RJCT");
        String rejectedReport=new String(reports.report(B,rejection),StandardCharsets.UTF_8);
        check(rejectedReport.contains("<TxSts>RJCT</TxSts>")&&rejectedReport.contains("<Cd>AC01</Cd>"),"rejection reason preserved");
        error(processor.process(B,admit(b,"pacs.002",r.at(),status(r,B,"RJCT","AC04"))),"iso_rejection_reason_conflict");
        expect(processor.process(A,admit(a,"pacs.028",r.at(),inquiry(r,A))),"RJCT");
        check(count("SELECT count(*) FROM journal WHERE transfer=?",r.id())==0,"rejected never posted");

        Payment rollback=payment();
        UUID broken=admit(a,"pacs.008",rollback.at(),credit(rollback,"3.00"));
        execute("CREATE FUNCTION fixture_iso_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture'; END; $$");
        execute("CREATE TRIGGER fixture_iso_failure BEFORE INSERT ON iso_processing_results FOR EACH ROW EXECUTE FUNCTION fixture_iso_failure()");
        try{
            try{processor.process(A,broken);throw new AssertionError("expected receipt failure");}
            catch(SQLException e){check("P0001".equals(e.getSQLState()),e.toString());}
            check(count("SELECT count(*) FROM transfers WHERE id=?",rollback.id())==0,"atomic reserve rollback");
        }finally{execute("DROP TRIGGER fixture_iso_failure ON iso_processing_results");execute("DROP FUNCTION fixture_iso_failure()");}
        expect(processor.process(A,broken),"PDNG");
        expect(processor.process(B,admit(b,"pacs.002",rollback.at(),status(rollback,B,"RJCT","AC01"))),"RJCT");
        recalls(a,b,c,p,r,reports);
        returns(a,b,c,p,r,reports);
        var finalCase=new IsoRecallCases(runtime).find(A,p.id());
        String finalResolution=resolutionXml(p,finalCase.cancellationId(),"10.25",B,A,"CNCL");
        UUID resolved=admit(b,"camt.029",p.at(),finalResolution);
        expect(processor.process(B,resolved),"PDNG");
        expect(processor.process(B,resolved),"PDNG");
        check(new IsoRecallCases(runtime).find(A,p.id()).caseOutcome().equals("CNCL"),"full linked return resolves recall");
        check(ledger.inquiry(A,p.id()).state()==JdbcClearingStore.State.SETTLED_FINAL,"recall resolution never changes payment finality");
        error(processor.process(B,admit(b,"camt.029",p.at(),resolutionXml(p,finalCase.cancellationId(),"10.25",B,A,"RJCR"))),"recall_already_resolved");
        try{reports.report(B,resolved);throw new AssertionError("resolution rendered as payment status");}catch(ClearingException e){check("iso_report_not_available".equals(e.code()),e.code());}
        accountReports();
        check(ledger.reconcile(),"independent ledger reconciliation");
        System.out.println("PASS: rejected payment, receipt failure rollback and independent reconciliation");
    }
    private void nativeRisk(Keys a,Keys b)throws Exception{
        execute("INSERT INTO native_velocity_policy VALUES('BANK-A',1)");
        try{
            execute("INSERT INTO native_velocity_usage VALUES('BANK-A',floor(extract(epoch FROM clock_timestamp())/60)::bigint,1),('BANK-A',floor(extract(epoch FROM clock_timestamp())/60)::bigint+1,1)");
            var p=payment();UUID request=admit(a,"pacs.008",p.at(),credit(p,"1.00"));
            error(processor.process(A,request),"velocity_limit");
            check(count("SELECT count(*) FROM transfers WHERE id=?",p.id())==0,"velocity rejects before reservation");
            check(ledger.reconcile(),"risk rejection has zero drift");
        }finally{execute("DELETE FROM native_velocity_policy WHERE participant='BANK-A'");}
        var p=payment();
        expect(processor.process(A,admit(a,"pacs.008",p.at(),credit(p,"1.00"))),"PDNG");
        expect(processor.process(B,admit(b,"pacs.002",p.at(),status(p,B,"RJCT","AC01"))),"RJCT");
        execute("INSERT INTO native_liquidity_threshold VALUES('BANK-A',100000)");
        try{check(nativeRead(new NativeParticipantApi(runtime),A,"ipn.liquidity","0").json().contains("\"lowLiquidity\":true"),"liquidity threshold");}
        finally{execute("DELETE FROM native_liquidity_threshold WHERE participant='BANK-A'");}
        System.out.println("PASS: velocity control atomic rollback and own liquidity threshold");
    }
    private void nativeNetwork(Keys a,Keys b)throws Exception{
        var dispatch=new NativeDispatch(runtime,profile);
        var api=new NativeParticipantApi(runtime);
        for(String actor:java.util.List.of(A,B)){
            for(int i=0;i<100&&dispatch.runOnce(actor);i++){/* drain earlier test admissions */}
        }
        Payment p=payment();
        String xml=credit(p,"1.00");
        UUID req=admit(a,"pacs.008",p.at(),xml);
        check(nativeRead(api,A,"ipn.status",req.toString()).status()==202,"admitted not processed");
        check(nativeRead(api,B,"ipn.status",req.toString()).status()==404,"foreign receipt");
        // Simulate worker death after durable claim. A new worker must recover the same request.
        try(var c=runtime.getConnection();var s=c.prepareStatement("SELECT claim_native_dispatch(?)")){
            s.setString(1,A);try(var r=s.executeQuery()){r.next();check(req.equals(r.getObject(1,UUID.class)),"durable claim");}
        }
        check(!dispatch.runOnce(A),"active lease prevents repeat claim");
        try(var c=admin.getConnection();var s=c.prepareStatement("UPDATE native_dispatch_leases SET next_attempt=clock_timestamp()-interval '1 second' WHERE participant=? AND request_id=?")){
            s.setString(1,A);s.setObject(2,req);check(s.executeUpdate()==1,"expire crashed lease");
        }
        check(new NativeDispatch(runtime,profile).runOnce(A),"restart recovers request");
        check(nativeRead(api,A,"ipn.status",req.toString()).json().contains("\"status\":\"PDNG\""),"reserved receipt");
        check(nativeRead(api,C,"ipn.delivery",p.id().toString()).status()==404,"foreign delivery");
        check(nativeRead(api,A,"ipn.delivery",p.id().toString()).status()==404,"sender cannot pull receiver delivery");
        var delivery=nativeRead(api,B,"ipn.delivery",p.id().toString());
        check(delivery.status()==200&&delivery.json().contains("envelopeBase64"),"receiver gets original payment envelope");
        check(delivery.equals(nativeRead(api,B,"ipn.delivery",p.id().toString())),"stable redelivery");
        check(nativeRead(api,B,"ipn.events","0").json().contains(p.id().toString()),"receiver event");
        check(nativeRead(api,C,"ipn.events","0").json().indexOf(p.id().toString())<0,"foreign event isolation");
        check(nativeRead(api,A,"ipn.directory",B).json().contains("\"available\":true"),"directory available");
        UUID decision=admit(b,"pacs.002",p.at(),status(p,B,"ACSP",null));
        check(dispatch.runOnce(B),"receiver decision dispatched");
        check(nativeRead(api,B,"ipn.status",decision.toString()).json().contains("\"status\":\"ACSC\""),"final receipt");
        check(nativeRead(api,B,"ipn.delivery",p.id().toString()).status()==404,"no new delivery after finality");
        check(count("SELECT count(*) FROM journal WHERE transfer=?",p.id())==1,"single posting");
        check(!dispatch.runOnce(A)&&!dispatch.runOnce(B),"completed requests not reclaimed");
        check(ledger.reconcile(),"native interoperability reconciliation");
        System.out.println("PASS: native dispatch crash recovery, directory, scoped pull delivery, finality and zero drift");
    }
    private static NativeParticipantApi.Reply nativeRead(NativeParticipantApi api,String actor,String op,String value)throws Exception{
        // Internal test seam; real mTLS and signed HTTP exercised in IngressChecks.
        return api.respond(new HybridVerifier.Message(actor,"test",op,UUID.randomUUID(),Instant.now(),bytes(value)));
    }
    private void allSchemasRejectMalformed()throws Exception{
        for(String version:java.util.List.of(IsoProfile.CREDIT,IsoProfile.STATUS,IsoProfile.INQUIRY,IsoProfile.RETURN,
                IsoProfile.CANCELLATION,IsoProfile.RESOLUTION,IsoProfile.RTP,IsoProfile.RTP_STATUS,
                IsoEnvelope.HEADER,IsoAccountReports.REPORT,IsoAccountReports.STATEMENT)){
            for(byte[] bad:new byte[][]{
                bytes("<!DOCTYPE Document [<!ENTITY ext SYSTEM 'file:///etc/passwd'>]><Document>&ext;</Document>"),
                bytes("<Document xmlns='urn:iso:std:iso:20022:tech:xsd:"+version+"'/>"),
                new byte[]{(byte)0xff,(byte)0xff},new byte[65537]}){
                try{profile.validate(version,bad);throw new AssertionError("invalid XML accepted "+version);}
                catch(org.xml.sax.SAXException expected){/* rejected */}
            }
        }
        System.out.println("PASS: all eleven pinned XML schemas reject XXE, invalid structures, malformed bytes and oversized documents");
    }
    private void iso8583Routing(Keys a,Keys b,Keys c)throws Exception{
        execute("INSERT INTO iso8583_dev_profiles VALUES ('BANK-A','BINARY','TERMA001'),('BANK-B','HEX_ASCII','TERMB001')");
        provisionMac(A,"v1","test-a-1","now()-interval '1 hour'","now()+interval '1 hour'");
        provisionMac(B,"v1","test-b-1","now()-interval '1 hour'","now()+interval '1 hour'");
        var router=new Iso8583Router(runtime,mac);
        UUID id=UUID.randomUUID();Instant at=Instant.now();
        String rrn="TEST00000001";
        byte[] raw=wire8583("0200",id,B,"000000001025",rrn,"TERMA001",null,at,Iso8583Codec.Bitmap.BINARY);
        UUID q1=admit8583(a,Iso8583Router.RESERVE,at,raw),q2=admit8583(a,Iso8583Router.RESERVE,at,raw);
        try(var pool=Executors.newFixedThreadPool(2)){
            var x=pool.submit(()->router.process(A,q1));var y=pool.submit(()->router.process(A,q2));
            response8583(x.get(),Iso8583Codec.Bitmap.BINARY,"0210","09");
            response8583(y.get(),Iso8583Codec.Bitmap.BINARY,"0210","09");
        }
        check(java.util.Arrays.equals(router.process(A,q1).response(),router.process(A,q2).response()),"exact duplicate response");
        check(count("SELECT count(*) FROM transfers WHERE id=?",id)==1,"one reserve");
        check(count("SELECT count(*) FROM journal WHERE transfer=?",id)==0,"no premature settlement");
        check(ledger.inquiry(A,id).amount().toPlainString().equals("10.2500"),"GHS minor units");
        UUID conflicting=admit8583(a,Iso8583Router.RESERVE,at,wire8583("0200",id,B,"000000001026",rrn,"TERMA001",null,at,Iso8583Codec.Bitmap.BINARY));
        check("iso8583_duplicate_conflict".equals(router.process(A,conflicting).error()),"conflicting amount");
        UUID unauth=admit8583(a,Iso8583Router.DECIDE,at,wire8583("0220",id,B,"000000001025",rrn,"TERMA001","00",at,Iso8583Codec.Bitmap.BINARY));
        check("iso8583_transfer_not_found".equals(router.process(A,unauth).error()),"sender cannot settle");
        UUID noProfile=admit8583(c,Iso8583Router.INQUIRE,at,raw);
        check("iso8583_profile_not_enabled".equals(router.process(C,noProfile).error()),"not enrolled");
        byte[] wrong=wire8583("0220",id,A,"000000001026",rrn,"TERMB001","00",at,Iso8583Codec.Bitmap.HEX_ASCII);
        check("iso8583_original_reference_mismatch".equals(router.process(B,admit8583(b,Iso8583Router.DECIDE,at,wrong)).error()),"exact original amount");
        byte[] accept=wire8583("0220",id,A,"000000001025",rrn,"TERMB001","00",at,Iso8583Codec.Bitmap.HEX_ASCII);
        UUID r1=admit8583(b,Iso8583Router.DECIDE,at,accept),r2=admit8583(b,Iso8583Router.DECIDE,at,accept);
        try(var pool=Executors.newFixedThreadPool(2)){
            var x=pool.submit(()->router.process(B,r1));var y=pool.submit(()->router.process(B,r2));
            response8583(x.get(),Iso8583Codec.Bitmap.HEX_ASCII,"0230","00");
            response8583(y.get(),Iso8583Codec.Bitmap.HEX_ASCII,"0230","00");
        }
        check(count("SELECT count(*) FROM journal WHERE transfer=?",id)==1,"one final posting");
        Payment cross=new Payment(id,shortId(),shortId(),shortId(),Instant.now());
        error(processor.process(A,admit(a,"pacs.008",cross.at(),credit(cross,"10.25"))),"iso_uetr_conflict");
        check(count("SELECT count(*) FROM journal WHERE transfer=?",id)==1,"20022 cannot adopt 8583 UUID");
        response8583(router.process(A,admit8583(a,Iso8583Router.RESERVE,at,raw)),Iso8583Codec.Bitmap.BINARY,"0210","09");
        byte[] inquiry=wire8583("0600",id,B,"000000001025",rrn,"TERMA001",null,at,Iso8583Codec.Bitmap.BINARY);
        response8583(router.process(A,admit8583(a,Iso8583Router.INQUIRE,at,inquiry)),Iso8583Codec.Bitmap.BINARY,"0610","00");
        byte[] reject=wire8583("0220",id,A,"000000001025",rrn,"TERMB001","05",at,Iso8583Codec.Bitmap.HEX_ASCII);
        check("decision_conflict".equals(router.process(B,admit8583(b,Iso8583Router.DECIDE,at,reject)).error()),"finality preserved");
        UUID rejectId=UUID.randomUUID();String rejectRrn="TEST00000002";
        response8583(router.process(A,admit8583(a,Iso8583Router.RESERVE,at,wire8583("0200",rejectId,B,"000000000100",rejectRrn,"TERMA001",null,at,Iso8583Codec.Bitmap.BINARY))),Iso8583Codec.Bitmap.BINARY,"0210","09");
        response8583(router.process(B,admit8583(b,Iso8583Router.DECIDE,at,wire8583("0220",rejectId,A,"000000000100",rejectRrn,"TERMB001","05",at,Iso8583Codec.Bitmap.HEX_ASCII))),Iso8583Codec.Bitmap.HEX_ASCII,"0230","05");
        check(count("SELECT count(*) FROM journal WHERE transfer=?",rejectId)==0,"rejected reserve released without posting");
        UUID other=UUID.randomUUID();
        check("iso8583_duplicate_conflict".equals(router.process(A,admit8583(a,Iso8583Router.RESERVE,at,wire8583("0200",other,B,"000000001025",rrn,"TERMA001",null,at,Iso8583Codec.Bitmap.BINARY))).error()),"RRN collision");
        check(count("SELECT count(*) FROM transfers WHERE id=?",other)==0,"duplicate no reserve");
        UUID failed=UUID.randomUUID();String failedRrn="TEST00000003";
        UUID retry=admit8583(a,Iso8583Router.RESERVE,at,wire8583("0200",failed,B,"000000000100",failedRrn,"TERMA001",null,at,Iso8583Codec.Bitmap.BINARY));
        execute("CREATE FUNCTION fixture_8583_failure() RETURNS trigger LANGUAGE plpgsql AS $fixture$ BEGIN RAISE EXCEPTION 'fixture'; END; $fixture$");
        execute("CREATE TRIGGER fixture_8583_failure BEFORE INSERT ON iso8583_results FOR EACH ROW EXECUTE FUNCTION fixture_8583_failure()");
        try{
            try{router.process(A,retry);throw new AssertionError("expected failure");}catch(SQLException e){check("P0001".equals(e.getSQLState()),e.toString());}
            check(count("SELECT count(*) FROM transfers WHERE id=?",failed)==0,"receipt failure rolls back reserve");
        }finally{execute("DROP TRIGGER fixture_8583_failure ON iso8583_results");execute("DROP FUNCTION fixture_8583_failure()");}
        response8583(router.process(A,retry),Iso8583Codec.Bitmap.BINARY,"0210","09");
        response8583(router.process(B,admit8583(b,Iso8583Router.DECIDE,at,wire8583("0220",failed,A,"000000000100",failedRrn,"TERMB001","05",at,Iso8583Codec.Bitmap.HEX_ASCII))),Iso8583Codec.Bitmap.HEX_ASCII,"0230","05");
        iso8583Reversals(a,b,id,rrn);
        macChecks(a,id,rrn);
        check(ledger.reconcile(),"8583 journal reconciles");
        System.out.println("PASS: ISO8583 signed routing, binary/hex participant profiles, replay, receiver authority, finality, rejection and atomic rollback");
    }
    private void iso8583Reversals(Keys a,Keys b,UUID original,String originalRrn)throws Exception{
        var router=new Iso8583Router(runtime,mac);
        Instant at=Instant.now();
        UUID v1=UUID.randomUUID(),v2=UUID.randomUUID();
        String r1="REV000000001",r2="REV000000002";
        byte[] one=reverse8583(v1,original,originalRrn,"000000000600",r1,at);
        byte[] two=reverse8583(v2,original,originalRrn,"000000000600",r2,at);
        UUID q1=admit8583(b,Iso8583Router.REVERSE,at,one),q2=admit8583(b,Iso8583Router.REVERSE,at,two);
        Iso8583Router.Result x,y;
        try(var pool=Executors.newFixedThreadPool(2)){
            var f=pool.submit(()->router.process(B,q1));var g=pool.submit(()->router.process(B,q2));
            x=f.get();y=g.get();
        }
        boolean first=x.error()==null;
        response8583(first?x:y,Iso8583Codec.Bitmap.HEX_ASCII,"0430","09");
        check("iso8583_reversal_limit".equals((first?y:x).error()),"concurrent cap");
        UUID winner=first?v1:v2;String rrn=first?r1:r2;
        response8583(router.process(B,admit8583(b,Iso8583Router.REVERSE,at,first?one:two)),Iso8583Codec.Bitmap.HEX_ASCII,"0430","09");
        check(count("SELECT count(*) FROM iso8583_reversals WHERE original_transfer=?",original)==1,"single immutable link");
        response8583(router.process(A,admit8583(a,Iso8583Router.DECIDE,at,wire8583("0220",winner,B,"000000000600",rrn,"TERMA001","05",at,Iso8583Codec.Bitmap.BINARY))),Iso8583Codec.Bitmap.BINARY,"0230","05");
        UUID partial=UUID.randomUUID();String pr="REV000000003";
        response8583(router.process(B,admit8583(b,Iso8583Router.REVERSE,at,reverse8583(partial,original,originalRrn,"000000000425",pr,at))),Iso8583Codec.Bitmap.HEX_ASCII,"0430","09");
        response8583(router.process(A,admit8583(a,Iso8583Router.DECIDE,at,wire8583("0220",partial,B,"000000000425",pr,"TERMA001","00",at,Iso8583Codec.Bitmap.BINARY))),Iso8583Codec.Bitmap.BINARY,"0230","00");
        UUID remaining=UUID.randomUUID();String rem="REV000000004";
        response8583(router.process(B,admit8583(b,Iso8583Router.REVERSE,at,reverse8583(remaining,original,originalRrn,"000000000600",rem,at))),Iso8583Codec.Bitmap.HEX_ASCII,"0430","09");
        response8583(router.process(A,admit8583(a,Iso8583Router.DECIDE,at,wire8583("0220",remaining,B,"000000000600",rem,"TERMA001","00",at,Iso8583Codec.Bitmap.BINARY))),Iso8583Codec.Bitmap.BINARY,"0230","00");
        UUID excess=UUID.randomUUID();
        check("iso8583_reversal_limit".equals(router.process(B,admit8583(b,Iso8583Router.REVERSE,at,reverse8583(excess,original,originalRrn,"000000000001","REV000000005",at))).error()),"cap exhausted");
        check("iso8583_original_reference_mismatch".equals(router.process(B,admit8583(b,Iso8583Router.REVERSE,at,reverse8583(UUID.randomUUID(),original,"WRONG0000000","000000000001","REV000000006",at))).error()),"exact original reference");
        check(count("SELECT count(*) FROM journal WHERE transfer=?",original)==1&&ledger.inquiry(A,original).state()==JdbcClearingStore.State.SETTLED_FINAL,"original unchanged");
        check(count("SELECT count(*) FROM journal WHERE transfer=?",partial)==1&&count("SELECT count(*) FROM journal WHERE transfer=?",remaining)==1,"two compensating postings");
        System.out.println("PASS: ISO8583 synthetic reversals, concurrent cap, replay, rejection recovery, exact original reference and immutable finality");
    }
    private static byte[] reverse8583(UUID id,UUID original,String originalRrn,String amount,String rrn,Instant at){
        var codec=Iso8583Router.codec(Iso8583Codec.Bitmap.HEX_ASCII);
        var fields=new java.util.TreeMap<>(codec.decode(wire8583("0420",id,A,amount,rrn,"TERMB001",null,at,Iso8583Codec.Bitmap.HEX_ASCII)).fields());
        fields.put(61,bytes("123456"+originalRrn));fields.put(63,bytes(original.toString()));
        return codec.encode(new Iso8583Codec.Message("0420",fields));
    }
    private void macChecks(Keys a,UUID original,String rrn)throws Exception{
        var router=new Iso8583Router(runtime,mac);
        Instant at=Instant.now();
        byte[] inquiry=wire8583("0600",original,B,"000000001025",rrn,"TERMA001",null,at,Iso8583Codec.Bitmap.BINARY);
        UUID old=admitMac(a,Iso8583Router.INQUIRE,at,inquiry,"v1","test-a-1",false);
        response8583(router.process(A,old),Iso8583Codec.Bitmap.BINARY,"0610","00");
        check("iso8583_mac_frame_invalid".equals(router.process(A,admitMacRaw(a,Iso8583Router.INQUIRE,at,UUID.randomUUID(),inquiry)).error()),"bare signed ISO cannot bypass MAC");
        check("iso8583_mac_invalid".equals(router.process(A,admitMac(a,Iso8583Router.INQUIRE,at,inquiry,"v1","test-a-1",true)).error()),"tampered MAC");
        check("iso8583_mac_invalid".equals(router.process(A,admitMac(a,Iso8583Router.INQUIRE,at,inquiry,"v1","test-b-1",false)).error()),"cross-participant key");
        check("iso8583_mac_key_unavailable".equals(router.process(A,admitMac(a,Iso8583Router.INQUIRE,at,inquiry,"missing","test-a-1",false)).error()),"unknown key");
        UUID replayId=UUID.randomUUID();
        byte[] tag=testMac("test-a-1",ParticipantMac.input(A,Iso8583Router.INQUIRE,replayId,"v1",inquiry));
        byte[] frame=ParticipantMac.pack(new ParticipantMac.Frame("v1",inquiry,tag));
        check("iso8583_mac_invalid".equals(router.process(A,admitMacRaw(a,Iso8583Router.INQUIRE,at,UUID.randomUUID(),frame)).error()),"MAC binds request UUID");
        provisionMac(A,"v2","test-a-2","now()-interval '1 hour'","now()+interval '1 hour'");
        response8583(router.process(A,admitMac(a,Iso8583Router.INQUIRE,at,inquiry,"v2","test-a-2",false)),Iso8583Codec.Bitmap.BINARY,"0610","00");
        UUID beforeRevoke=admitMac(a,Iso8583Router.INQUIRE,at,inquiry,"v1","test-a-1",false);
        execute("UPDATE iso8583_mac_keys SET revoked_at=now() WHERE participant='BANK-A' AND key_id='v1'");
        check("iso8583_mac_key_unavailable".equals(router.process(A,beforeRevoke).error()),"revocation blocks admitted unprocessed message");
        response8583(router.process(A,old),Iso8583Codec.Bitmap.BINARY,"0610","00");
        response8583(router.process(A,admitMac(a,Iso8583Router.INQUIRE,at,inquiry,"v2","test-a-2",false)),Iso8583Codec.Bitmap.BINARY,"0610","00");
        try{execute("UPDATE iso8583_mac_keys SET revoked_at=NULL WHERE participant='BANK-A' AND key_id='v1'");throw new AssertionError("unrevoked key");}
        catch(SQLException e){check("23514".equals(e.getSQLState()),e.toString());}
        provisionMac(A,"expired","test-a-expired","now()-interval '2 hours'","now()-interval '1 hour'");
        check("iso8583_mac_key_unavailable".equals(router.process(A,admitMac(a,Iso8583Router.INQUIRE,at,inquiry,"expired","test-a-expired",false)).error()),"expired key");
        try(var c=runtime.getConnection();var s=c.createStatement()){
            try{s.executeQuery("SELECT * FROM iso8583_mac_keys");throw new AssertionError("registry exposed");}
            catch(SQLException e){check("42501".equals(e.getSQLState()),e.toString());}
        }
        UUID retry=admitMac(a,Iso8583Router.INQUIRE,at,inquiry,"v2","test-a-2",false);
        var outage=new Iso8583Router(runtime,new ParticipantMac((handle,input,t)->{throw new java.security.GeneralSecurityException("test outage");}));
        try{outage.process(A,retry);throw new AssertionError("outage accepted");}
        catch(java.sql.SQLTransientException e){check("08006".equals(e.getSQLState()),e.toString());}
        check(count("SELECT count(*) FROM iso8583_results WHERE request_id=?",retry)==0,"outage no terminal receipt");
        response8583(router.process(A,retry),Iso8583Codec.Bitmap.BINARY,"0610","00");
        System.out.println("PASS: mandatory ISO8583 MAC, participant/request binding, rotation, revocation, expiry, registry isolation and outage retry");
    }
    private byte[] testMac(String handle,byte[] input)throws java.security.GeneralSecurityException{
        var h=javax.crypto.Mac.getInstance("HmacSHA256");h.init(macKeys.get(handle));return h.doFinal(input);
    }
    private void provisionMac(String actor,String kid,String handle,String from,String until)throws Exception{
        var generator=javax.crypto.KeyGenerator.getInstance("HmacSHA256");generator.init(256);
        macKeys.put(handle,generator.generateKey());
        execute("INSERT INTO iso8583_mac_keys(participant,key_id,handle,valid_from,valid_until) VALUES ('"+actor+"','"+kid+"','"+handle+"',"+from+","+until+")");
    }
    private UUID admit8583(Keys k,String op,Instant at,byte[] body)throws Exception{
        if(k.actor().equals(C))return admitMacRaw(k,op,at,UUID.randomUUID(),body);
        return admitMac(k,op,at,body,"v1",k.actor().equals(A)?"test-a-1":"test-b-1",false);
    }
    private UUID admitMac(Keys k,String op,Instant at,byte[] body,String kid,String handle,boolean tamper)throws Exception{
        UUID id=UUID.randomUUID();
        byte[] tag=testMac(handle,ParticipantMac.input(k.actor(),op,id,kid,body));
        if(tamper)tag[0]^=1;
        return admitMacRaw(k,op,at,id,ParticipantMac.pack(new ParticipantMac.Frame(kid,body,tag)));
    }
    private UUID admitMacRaw(Keys k,String op,Instant at,UUID requestId,byte[] body)throws Exception{
        var m=new HybridVerifier.Message(k.actor(),"iso-test",op,requestId,at,body);
        check(auth.authenticateTrustedFingerprint(k.actor(),k.cert(),m,sign("ML-DSA-65",k.pq(),m),sign("SHA256withECDSA",k.ec(),m)),"8583 signed admission");
        return m.requestId();
    }
    private static byte[] wire8583(String mti,UUID id,String peer,String amount,String rrn,String terminal,String code,Instant at,Iso8583Codec.Bitmap bitmap){
        var fields=new java.util.TreeMap<Integer,byte[]>();
        fields.put(3,bytes("400000"));fields.put(4,bytes(amount));
        fields.put(7,bytes(java.time.format.DateTimeFormatter.ofPattern("MMddHHmmss").withZone(java.time.ZoneOffset.UTC).format(at)));
        fields.put(11,bytes("123456"));fields.put(37,bytes(rrn));fields.put(41,bytes(terminal));
        fields.put(48,bytes(peer));fields.put(49,bytes("936"));fields.put(62,bytes(id.toString()));
        if(code!=null)fields.put(39,bytes(code));
        return Iso8583Router.codec(bitmap).encode(new Iso8583Codec.Message(mti,fields));
    }
    private static void response8583(Iso8583Router.Result result,Iso8583Codec.Bitmap bitmap,String mti,String code){
        check(result.error()==null,"8583 error: "+result.error());
        var m=Iso8583Router.codec(bitmap).decode(result.response());
        check(mti.equals(m.mti())&&code.equals(new String(m.field(39),StandardCharsets.US_ASCII)),"8583 response");
    }
    private void rtpChecks(Keys a,Keys b,Keys c)throws Exception{
        var view=new IsoRequestToPay(runtime);
        Payment p=payment();
        String info=shortId(), requestMsg=shortId();
        String request=rtpXml(p,requestMsg,info,"8.50",p.at(),p.at().plusSeconds(600));
        UUID requestId=admit(b,"pain.013",p.at(),request);
        expect(processor.process(B,requestId),"PDNG");
        expect(processor.process(B,admit(b,"pain.013",p.at(),request)),"PDNG");
        check(view.find(A,p.id()).state().equals("PENDING"),"request pending");
        check(count("SELECT count(*) FROM transfers WHERE id=?",p.id())==0,"request cannot reserve");
        try{view.find(C,p.id());throw new AssertionError("foreign request");}catch(ClearingException e){check("rtp_not_found".equals(e.code()),e.code());}
        try{new IsoStatusReports(runtime,profile).report(B,requestId);throw new AssertionError("request emitted as payment status");}
        catch(ClearingException e){check("iso_report_not_available".equals(e.code()),e.code());}
        error(processor.process(B,admit(b,"pain.013",p.at(),request.replace("8.50","8.51"))),"iso_message_id_conflict");
        error(processor.process(A,admit(a,"pacs.008",p.at(),credit(p,"8.50"))),"rtp_not_accepted");
        try{ledger.reserve(A,B,p.id(),"8.50");throw new AssertionError("unlinked direct reserve");}
        catch(SQLException e){check("23514".equals(e.getSQLState()),e.toString());}
        check(count("SELECT count(*) FROM transfers WHERE id=?",p.id())==0,"unlinked reserve rolled back");
        error(processor.process(C,admit(c,"pain.014",p.at(),rtpDecision(p,requestMsg,info,C,B,"ACCP"))),"rtp_not_found");
        error(processor.process(A,admit(a,"pain.014",p.at(),rtpDecision(p,requestMsg,shortId(),A,B,"ACCP"))),"iso_reference_mismatch");
        error(processor.process(A,admit(a,"pain.014",p.at(),rtpDecision(p,requestMsg,info,A,B,"ACSC"))),"rtp_status_not_allowed");
        expect(processor.process(A,admit(a,"pain.014",p.at(),rtpDecision(p,requestMsg,info,A,B,"PDNG"))),"PDNG");
        check(view.find(B,p.id()).state().equals("PENDING"),"provisional status not authorization");
        String accept=rtpDecision(p,requestMsg,info,A,B,"ACCP");
        UUID acceptId=admit(a,"pain.014",p.at(),accept);
        expect(processor.process(A,acceptId),"PDNG");
        expect(processor.process(A,admit(a,"pain.014",p.at(),accept)),"PDNG");
        check(view.find(B,p.id()).state().equals("ACCEPTED"),"payer accepted");
        check(count("SELECT count(*) FROM transfers WHERE id=?",p.id())==0,"acceptance cannot reserve");
        error(processor.process(A,admit(a,"pain.014",p.at(),rtpDecision(p,requestMsg,info,A,B,"RJCT"))),"rtp_already_decided");
        Payment wrong=new Payment(p.id(),shortId(),p.end(),shortId(),p.at());
        error(processor.process(A,admit(a,"pacs.008",p.at(),credit(wrong,"8.51"))),"rtp_payment_mismatch");
        wrong=new Payment(p.id(),shortId(),p.end(),shortId(),p.at());
        error(processor.process(A,admit(a,"pacs.008",p.at(),credit(wrong,"8.50").replace("TEST2","OTHER"))),"rtp_payment_mismatch");
        Payment pay=new Payment(p.id(),shortId(),p.end(),shortId(),p.at());
        String payment=credit(pay,"8.50");
        UUID q1=admit(a,"pacs.008",p.at(),payment),q2=admit(a,"pacs.008",p.at(),payment);
        try(var pool=Executors.newFixedThreadPool(2)){
            var x=pool.submit(()->processor.process(A,q1));var y=pool.submit(()->processor.process(A,q2));
            expect(x.get(),"PDNG");expect(y.get(),"PDNG");
        }
        check(view.find(A,p.id()).state().equals("PAYMENT_PENDING"),"linked payment reserved");
        check(count("SELECT count(*) FROM iso_rtp_payment_links WHERE uetr=?",p.id())==1,"exactly one link");
        check(count("SELECT count(*) FROM journal WHERE transfer=?",p.id())==0,"no premature posting");
        expect(processor.process(B,admit(b,"pacs.002",p.at(),status(pay,B,"ACSP",null))),"ACSC");
        check(view.find(B,p.id()).state().equals("PAID"),"settlement evidence only");
        check(count("SELECT count(*) FROM journal WHERE transfer=?",p.id())==1,"one posting");

        Payment refused=payment();String ri=shortId(),rm=shortId();
        expect(processor.process(B,admit(b,"pain.013",refused.at(),rtpXml(refused,rm,ri,"1.00",refused.at(),refused.at().plusSeconds(600)))),"PDNG");
        expect(processor.process(A,admit(a,"pain.014",refused.at(),rtpDecision(refused,rm,ri,A,B,"RJCT"))),"PDNG");
        check(view.find(B,refused.id()).state().equals("DECLINED"),"decline recorded");
        error(processor.process(A,admit(a,"pacs.008",refused.at(),credit(refused,"1.00"))),"rtp_not_accepted");
        Payment expired=new Payment(UUID.randomUUID(),shortId(),shortId(),shortId(),Instant.now().minusSeconds(60));
        error(processor.process(B,admit(b,"pain.013",expired.at(),rtpXml(expired,shortId(),shortId(),"1.00",expired.at(),expired.at().plusSeconds(30)))),"rtp_expired");
        Payment future=payment();String fi=shortId(),fm=shortId();
        expect(processor.process(B,admit(b,"pain.013",future.at(),rtpXml(future,fm,fi,"1.00",future.at().plusSeconds(120),future.at().plusSeconds(600)))),"PDNG");
        expect(processor.process(A,admit(a,"pain.014",future.at(),rtpDecision(future,fm,fi,A,B,"ACCP"))),"PDNG");
        error(processor.process(A,admit(a,"pacs.008",future.at(),credit(future,"1.00"))),"rtp_not_due");
        check(ledger.reconcile(),"RTP linked reconciliation");
        System.out.println("PASS: pain.013/014 payer authorization, expiry, exact account/amount linkage, concurrency and financial finality");
    }
    private static String rtpXml(Payment p,String msg,String info,String amount,Instant execution,Instant expiry){
        String g="<GrpHdr><MsgId>"+msg+"</MsgId><CreDtTm>"+p.at()+"</CreDtTm><NbOfTxs>1</NbOfTxs><CtrlSum>"+amount+"</CtrlSum><InitgPty><Nm>"+B+"</Nm></InitgPty></GrpHdr>";
        String pi="<PmtInf><PmtInfId>"+info+"</PmtInfId><PmtMtd>TRF</PmtMtd><ReqdExctnDt><DtTm>"+execution+"</DtTm></ReqdExctnDt><XpryDt><DtTm>"+expiry+"</DtTm></XpryDt><Dbtr><Nm>Test Sender</Nm></Dbtr><DbtrAcct><Id><Othr><Id>TEST1</Id></Othr></Id></DbtrAcct>"+agent("DbtrAgt",A);
        String tx="<CdtTrfTx><PmtId><EndToEndId>"+p.end()+"</EndToEndId><UETR>"+p.id()+"</UETR></PmtId><Amt><InstdAmt Ccy=\"GHS\">"+amount+"</InstdAmt></Amt><ChrgBr>SLEV</ChrgBr>"+agent("CdtrAgt",B)+"<Cdtr><Nm>Test Receiver</Nm></Cdtr><CdtrAcct><Id><Othr><Id>TEST2</Id></Othr></Id></CdtrAcct></CdtTrfTx></PmtInf>";
        return doc(IsoProfile.RTP,"CdtrPmtActvtnReq",g+pi+tx);
    }
    private static String rtpDecision(Payment p,String msg,String info,String from,String to,String code){
        String g="<GrpHdr><MsgId>"+shortId()+"</MsgId><CreDtTm>"+Instant.now()+"</CreDtTm><InitgPty><Nm>"+from+"</Nm></InitgPty>"+agent("DbtrAgt",from)+agent("CdtrAgt",to)+"</GrpHdr>";
        String original="<OrgnlGrpInfAndSts><OrgnlMsgId>"+msg+"</OrgnlMsgId><OrgnlMsgNmId>"+IsoProfile.RTP+"</OrgnlMsgNmId></OrgnlGrpInfAndSts>";
        String tx="<OrgnlPmtInfAndSts><OrgnlPmtInfId>"+info+"</OrgnlPmtInfId><TxInfAndSts><OrgnlEndToEndId>"+p.end()+"</OrgnlEndToEndId><OrgnlUETR>"+p.id()+"</OrgnlUETR><TxSts>"+code+"</TxSts>"+("RJCT".equals(code)?"<StsRsnInf><Rsn><Cd>MS03</Cd></Rsn></StsRsnInf>":"")+"</TxInfAndSts></OrgnlPmtInfAndSts>";
        return doc(IsoProfile.RTP_STATUS,"CdtrPmtActvtnReqStsRpt",g+original+tx);
    }
    private void bahChecks(Keys a,Keys b)throws Exception{
        Payment p=payment();String doc=credit(p,"1.00");
        byte[] h=IsoEnvelope.header(A,B,IsoProfile.CREDIT,p.msg(),p.at());
        byte[] raw=IsoEnvelope.pack(h,bytes(doc));
        var framing=new IsoEnvelope(profile);
        check(framing.verify("pacs.008",A,p.at(),raw) instanceof IsoProfile.Credit,"valid signed BAH binding");
        error(processor.process(A,admitRaw(a,"pacs.008",bytes(doc))),"bah_invalid");
        byte[] wrongSender=IsoEnvelope.header(C,B,IsoProfile.CREDIT,p.msg(),p.at());
        error(processor.process(A,admitRaw(a,"pacs.008",IsoEnvelope.pack(wrongSender,bytes(doc)))),"bah_sender_mismatch");
        error(processor.process(A,admitRaw(a,"pacs.008",IsoEnvelope.pack(IsoEnvelope.header(A,C,IsoProfile.CREDIT,p.msg(),p.at()),bytes(doc)))),"bah_recipient_mismatch");
        error(processor.process(A,admitRaw(a,"pacs.008",IsoEnvelope.pack(IsoEnvelope.header(A,B,IsoProfile.STATUS,p.msg(),p.at()),bytes(doc)))),"bah_version_mismatch");
        error(processor.process(A,admitRaw(a,"pacs.008",IsoEnvelope.pack(IsoEnvelope.header(A,B,IsoProfile.CREDIT,shortId(),p.at()),bytes(doc)))),"bah_message_id_mismatch");
        error(processor.process(A,admitRaw(a,"pacs.008",IsoEnvelope.pack(IsoEnvelope.header(A,B,IsoProfile.CREDIT,p.msg(),p.at().minusSeconds(600)),bytes(doc)))),"bah_timestamp");
        String head=new String(h,StandardCharsets.UTF_8);
        error(processor.process(A,admitRaw(a,"pacs.008",IsoEnvelope.pack(bytes(head.replace("</AppHdr>","<PssblDplct>true</PssblDplct></AppHdr>")),bytes(doc)))),"bah_invalid");
        error(processor.process(A,admitRaw(a,"pacs.008",IsoEnvelope.pack(bytes("<!DOCTYPE AppHdr [<!ENTITY x SYSTEM 'file:///etc/passwd'>]>"+head),bytes(doc)))),"bah_invalid");
        byte[] trailing=java.util.Arrays.copyOf(raw,raw.length+1);
        error(processor.process(A,admitRaw(a,"pacs.008",trailing)),"bah_invalid");
        byte[] overflow=raw.clone();java.nio.ByteBuffer.wrap(overflow).putInt(8,Integer.MAX_VALUE);
        error(processor.process(A,admitRaw(a,"pacs.008",overflow)),"bah_invalid");
        check(count("SELECT count(*) FROM transfers WHERE id=?",p.id())==0,"no invalid header moved funds");
        var signed=new HybridVerifier.Message(A,"iso-test","pacs.008",UUID.randomUUID(),Instant.now(),raw);
        byte[] pq=sign("ML-DSA-65",a.pq(),signed),ec=sign("SHA256withECDSA",a.ec(),signed);
        var mutated=new HybridVerifier.Message(A,"iso-test","pacs.008",signed.requestId(),signed.timestamp(),
            IsoEnvelope.pack(IsoEnvelope.header(A,C,IsoProfile.CREDIT,p.msg(),p.at()),bytes(doc)));
        check(!auth.authenticateTrustedFingerprint(A,a.cert(),mutated,pq,ec),"header tamper invalidates both-body signature binding");
        check(auth.authenticateTrustedFingerprint(A,a.cert(),signed,pq,ec),"original signed pair admitted");
        expect(processor.process(A,signed.requestId()),"PDNG");
        expect(processor.process(A,admitRaw(a,"pacs.008",raw)),"PDNG");
        error(processor.process(A,admitRaw(a,"pacs.008",IsoEnvelope.pack(IsoEnvelope.header(A,B,IsoProfile.CREDIT,p.msg(),p.at().plusSeconds(1)),bytes(doc)))),"iso_message_id_conflict");
        var statusReports=new IsoStatusReports(runtime,profile);
        var outbound=IsoEnvelope.unpack(statusReports.envelope(A,signed.requestId()));
        var hdr=framing.readHeader(outbound.header());
        check(hdr.from().equals("IPN")&&hdr.to().equals(A)&&hdr.version().equals(IsoProfile.STATUS),"status report header");
        check(java.util.Arrays.equals(outbound.document(),statusReports.report(A,signed.requestId())),"outbound exact business bytes");
        expect(processor.process(B,admit(b,"pacs.002",p.at(),status(p,B,"RJCT","AC01"))),"RJCT");
        System.out.println("PASS: mandatory BAH, strict framing, sender/recipient/version/id/freshness binding, hybrid tamper rejection and outbound headers");
    }

    private void accountReports()throws Exception{
        String d="BANK-D",e="BANK-E";
        execute("INSERT INTO participants(id) VALUES ('BANK-D'),('BANK-E'),('BANK-F')");
        execute("INSERT INTO positions(participant,opening,available) VALUES ('BANK-D',100,100),('BANK-E',100,100),('BANK-F',100,100)");
        var reports=new IsoAccountReports(runtime,profile);
        var empty=reports.report(d,0);
        var h=new IsoEnvelope(profile).readHeader(IsoEnvelope.unpack(empty.envelope()).header());
        check(h.from().equals("IPN")&&h.to().equals(d)&&h.version().equals(IsoAccountReports.REPORT),"outbound report header");
        check(java.util.Arrays.equals(empty.xml(),IsoEnvelope.unpack(empty.envelope()).document()),"report exact payload");
        check(empty.entries()==0&&empty.opening().toPlainString().equals("100.00")&&empty.through()==0,"empty report");
        UUID outbound=UUID.randomUUID(),inbound=UUID.randomUUID(),pending=UUID.randomUUID();
        ledger.reserve(d,e,outbound,"10.50");ledger.decide(e,outbound,JdbcClearingStore.Decision.ACCEPT);
        ledger.reserve(e,d,inbound,"4.25");ledger.decide(d,inbound,JdbcClearingStore.Decision.ACCEPT);
        ledger.reserve(d,e,pending,"3.00");
        var snap=reports.report(d,0);
        check(snap.entries()==2&&snap.opening().toPlainString().equals("100.00")&&snap.closing().toPlainString().equals("93.75")&&snap.available().toPlainString().equals("90.75"),"booked and available balances");
        check(snap.through()==5,"participant event boundary includes pending events");
        var doc=profile.validate(IsoAccountReports.REPORT,snap.xml());
        String ns=doc.getDocumentElement().getNamespaceURI();
        check(doc.getElementsByTagNameNS(ns,"Ntry").getLength()==2,"booked entries only");
        String raw=new String(snap.xml(),StandardCharsets.UTF_8);
        check(raw.contains("ITBD")&&raw.contains("ITAV")&&raw.contains("reserved GHS 3.00"),"intraday balance types");
        check(!raw.contains(pending.toString().replace("-","")),"pending transfer excluded");
        var statement=reports.statement(d,0,snap.through());
        check(statement.entries()==2&&statement.available()==null&&statement.closing().compareTo(snap.closing())==0,"booked statement");
        var first=reports.statement(d,0,2);
        var remainder=reports.statement(d,2,5);
        check(first.entries()==1&&remainder.entries()==1&&first.closing().compareTo(remainder.opening())==0,"adjacent window reconciliation");
        ledger.decide(e,pending,JdbcClearingStore.Decision.ACCEPT);
        check(reports.statement(d,0,5).closing().compareTo(statement.closing())==0,"historical cursor stable");
        check(reports.report(d,5).closing().toPlainString().equals("90.75"),"next incremental report");
        var other=reports.report(e,0);
        check(other.closing().toPlainString().equals("109.25")&&other.entries()==3,"counterparty own report");
        check(reports.report("BANK-F",0).entries()==0&&!new String(reports.report("BANK-F",0).xml(),StandardCharsets.UTF_8).contains(outbound.toString().replace("-","")),"foreign posting excluded");
        try{reports.statement(d,0,999999);throw new AssertionError("future cursor");}catch(ClearingException x){check("invalid_report_range".equals(x.code()),x.code());}
        try{reports.report("BANK-UNKNOWN",0);throw new AssertionError("unknown account");}catch(ClearingException x){check("report_account_not_found".equals(x.code()),x.code());}
        execute("UPDATE positions SET available=available+1 WHERE participant='BANK-D'");
        try{reports.report(d,0);throw new AssertionError("drift report");}catch(ClearingException x){check("report_ledger_mismatch".equals(x.code()),x.code());}
        finally{execute("UPDATE positions SET available=available-1 WHERE participant='BANK-D'");}
        UUID fractional=UUID.randomUUID();ledger.reserve(d,e,fractional,"0.0001");
        try{reports.report(d,0);throw new AssertionError("fractional amount rounded");}catch(ClearingException x){check("report_currency_precision".equals(x.code()),x.code());}
        finally{ledger.decide(e,fractional,JdbcClearingStore.Decision.REJECT);}
        // Limit is fail-closed, not silent truncation.
        for(int i=0;i<51;i++){UUID id=UUID.randomUUID();ledger.reserve(d,e,id,"0.01");ledger.decide(e,id,JdbcClearingStore.Decision.ACCEPT);}
        try{reports.report(d,0);throw new AssertionError("truncated report");}catch(ClearingException x){check("report_range_too_large".equals(x.code()),x.code());}
        check(reports.statement(d,0,6).entries()==3,"bounded statement still available");
        System.out.println("PASS: camt.052/053 booked and available balances, exact cursor windows, privacy, drift, precision and bounded entries");
    }
    private void recalls(Keys a,Keys b,Keys c,Payment settled,Payment rejected,IsoStatusReports reports)throws Exception{
        var cases=new IsoRecallCases(runtime);
        Payment pending=payment();
        expect(processor.process(A,admit(a,"pacs.008",pending.at(),credit(pending,"5.00"))),"PDNG");
        String assignment=shortId(),cancel=shortId();
        String xml=cancelXml(pending,assignment,cancel,"5.00",A,B);
        UUID req=admit(a,"camt.056",pending.at(),xml);
        expect(processor.process(A,req),"PDNG");
        expect(processor.process(A,req),"PDNG");
        expect(processor.process(A,admit(a,"camt.056",pending.at(),xml)),"PDNG");
        check(count("SELECT count(*) FROM iso_recall_cases WHERE original_uetr=?",pending.id())==1,"one durable case");
        check(cases.find(A,pending.id()).kind().equals("CANCELLATION"),"pending case classification");
        check(cases.received(B,null,100).stream().anyMatch(x->x.originalUetr().equals(pending.id())),"recipient sees case");
        check(cases.received(C,null,100).isEmpty(),"unrelated participant has no case");
        try{cases.find(C,pending.id());throw new AssertionError("foreign case");}catch(ClearingException e){check("recall_not_found".equals(e.code()),e.code());}
        try{reports.report(A,req);throw new AssertionError("case rendered as payment status");}catch(ClearingException e){check("iso_report_not_available".equals(e.code()),e.code());}
        check(ledger.inquiry(A,pending.id()).state()==JdbcClearingStore.State.AWAITING,"request cannot release reservation");
        check(count("SELECT count(*) FROM journal WHERE transfer=?",pending.id())==0,"request cannot post");
        error(processor.process(A,admit(a,"camt.056",pending.at(),cancelXml(pending,shortId(),shortId(),"5.00",A,B))),"recall_case_exists");
        error(processor.process(B,admit(b,"camt.056",pending.at(),cancelXml(pending,shortId(),shortId(),"5.00",B,A))),"transfer_not_found");
        error(processor.process(A,admit(a,"camt.056",pending.at(),xml.replace("<Cd>DUPL</Cd>","<Cd>TECH</Cd>"))),"iso_message_id_conflict");
        expect(processor.process(B,admit(b,"camt.029",pending.at(),resolutionXml(pending,cancel,"5.00",B,A,"PDCR"))),"PDNG");
        check(cases.find(A,pending.id()).caseOutcome().equals("PDCR"),"pending investigation");
        error(processor.process(B,admit(b,"camt.029",pending.at(),resolutionXml(pending,cancel,"5.00",B,A,"CNCL"))),"recall_financial_evidence_missing");
        error(processor.process(B,admit(b,"camt.029",pending.at(),resolutionXml(pending,shortId(),"5.00",B,A,"PDCR"))),"recall_not_found");
        error(processor.process(A,admit(a,"camt.029",pending.at(),resolutionXml(pending,cancel,"5.00",A,B,"PDCR"))),"recall_not_found");
        error(processor.process(B,admit(b,"camt.029",pending.at(),resolutionXml(pending,cancel,"5.00",B,A,"PDCR").replace("<TxCxlSts>PDCR</TxCxlSts>","<TxCxlSts>ACCR</TxCxlSts>"))),"iso_profile_invalid");
        expect(processor.process(B,admit(b,"pacs.002",pending.at(),status(pending,B,"RJCT","AC01"))),"RJCT");
        expect(processor.process(B,admit(b,"camt.029",pending.at(),resolutionXml(pending,cancel,"5.00",B,A,"CNCL"))),"PDNG");
        check(cases.find(A,pending.id()).caseOutcome().equals("CNCL"),"rejected original resolves cancellation");
        error(processor.process(B,admit(b,"camt.029",pending.at(),resolutionXml(pending,cancel,"5.00",B,A,"PDCR"))),"recall_already_resolved");
        check(cases.find(A,pending.id()).currentPaymentState().equals("REJECTED"),"payment state visible separately");
        error(processor.process(A,admit(a,"camt.056",rejected.at(),cancelXml(rejected,shortId(),shortId(),"2.00",A,B))),"recall_original_rejected");
        error(processor.process(A,admit(a,"camt.056",settled.at(),cancelXml(settled,shortId(),shortId(),"10.26",A,B))),"iso_reference_mismatch");
        error(processor.process(A,admit(a,"camt.056",settled.at(),cancelXml(settled,shortId(),shortId(),"10.25",A,B).replace("<NbOfTxs>1</NbOfTxs>","<NbOfTxs>2</NbOfTxs>"))),"iso_profile_invalid");
        error(processor.process(A,admit(a,"camt.056",settled.at(),cancelXml(settled,shortId(),cancel,"10.25",A,B))),"recall_id_conflict");
        String recall=cancelXml(settled,shortId(),shortId(),"10.25",A,B);
        UUID retry=admit(a,"camt.056",settled.at(),recall);
        execute("CREATE FUNCTION fixture_recall_failure() RETURNS trigger LANGUAGE plpgsql AS $fixture$ BEGIN RAISE EXCEPTION 'fixture'; END; $fixture$");
        execute("CREATE TRIGGER fixture_recall_failure BEFORE INSERT ON iso_processing_results FOR EACH ROW EXECUTE FUNCTION fixture_recall_failure()");
        try{
            try{processor.process(A,retry);throw new AssertionError("expected failure");}
            catch(SQLException e){check("P0001".equals(e.getSQLState()),e.toString());}
            check(count("SELECT count(*) FROM iso_recall_cases WHERE original_uetr=?",settled.id())==0,"case rolled back");
        }finally{execute("DROP TRIGGER fixture_recall_failure ON iso_processing_results");execute("DROP FUNCTION fixture_recall_failure()");}
        expect(processor.process(A,retry),"PDNG");
        check(cases.find(B,settled.id()).kind().equals("RECALL"),"settled recall classification");
        check(ledger.inquiry(A,settled.id()).state()==JdbcClearingStore.State.SETTLED_FINAL,"finality preserved");
        check(count("SELECT count(*) FROM journal WHERE transfer=?",settled.id())==1,"original posting remains");
        String settledCase=cases.find(A,settled.id()).cancellationId();
        error(processor.process(B,admit(b,"camt.029",settled.at(),resolutionXml(settled,settledCase,"10.25",B,A,"CNCL"))),"recall_financial_evidence_missing");
        Payment denied=payment();
        expect(processor.process(A,admit(a,"pacs.008",denied.at(),credit(denied,"1.00"))),"PDNG");
        String deniedCase=shortId();
        expect(processor.process(A,admit(a,"camt.056",denied.at(),cancelXml(denied,shortId(),deniedCase,"1.00",A,B))),"PDNG");
        String refusal=resolutionXml(denied,deniedCase,"1.00",B,A,"RJCR");
        UUID refusalReq=admit(b,"camt.029",denied.at(),refusal);
        expect(processor.process(B,refusalReq),"PDNG");
        expect(processor.process(B,admit(b,"camt.029",denied.at(),refusal)),"PDNG");
        check(cases.find(A,denied.id()).caseOutcome().equals("RJCR")&&"AGNT".equals(cases.find(A,denied.id()).resolutionReason()),"refusal reason preserved");
        check(ledger.inquiry(A,denied.id()).state()==JdbcClearingStore.State.AWAITING,"case refusal leaves payment alone");
        expect(processor.process(B,admit(b,"pacs.002",denied.at(),status(denied,B,"RJCT","AC01"))),"RJCT");
        System.out.println("PASS: camt.029 authorization, consistent codes, evidence, immutable final resolution and non-financial rejection");
        System.out.println("PASS: camt.056 case admission, tenant retrieval, idempotency, rollback and no financial mutation");
    }
    private static String resolutionXml(Payment p,String cancel,String amount,String from,String to,String outcome){
        String head="<Assgnmt><Id>"+shortId()+"</Id><Assgnr>"+agent("Agt",from)+"</Assgnr><Assgne>"+agent("Agt",to)+"</Assgne><CreDtTm>"+Instant.now()+"</CreDtTm></Assgnmt>";
        String resolved="<RslvdCase><Id>"+cancel+"</Id><Cretr>"+agent("Agt",to)+"</Cretr></RslvdCase>";
        String status="<Sts><Conf>"+outcome+"</Conf></Sts>";
        String code="CNCL".equals(outcome)?"ACCR":outcome;
        String reason="RJCR".equals(outcome)?"<CxlStsRsnInf><Rsn><Cd>AGNT</Cd></Rsn></CxlStsRsnInf>":"";
        String tx="<CxlDtls><TxInfAndSts>"+original(p)+"<TxCxlSts>"+code+"</TxCxlSts>"+reason+"<OrgnlIntrBkSttlmAmt Ccy=\"GHS\">"+amount+"</OrgnlIntrBkSttlmAmt></TxInfAndSts></CxlDtls>";
        return doc(IsoProfile.RESOLUTION,"RsltnOfInvstgtn",head+resolved+status+tx);
    }
    private static String cancelXml(Payment p,String assignment,String cancellation,String amount,String from,String to){
        String head="<Assgnmt><Id>"+assignment+"</Id><Assgnr>"+agent("Agt",from)+"</Assgnr><Assgne>"+agent("Agt",to)+"</Assgne><CreDtTm>"+Instant.now()+"</CreDtTm></Assgnmt>";
        String control="<CtrlData><NbOfTxs>1</NbOfTxs><CtrlSum>"+amount+"</CtrlSum></CtrlData>";
        String tx="<Undrlyg><TxInf><CxlId>"+cancellation+"</CxlId>"+original(p)+"<OrgnlIntrBkSttlmAmt Ccy=\"GHS\">"+amount+"</OrgnlIntrBkSttlmAmt><CxlRsnInf><Rsn><Cd>DUPL</Cd></Rsn></CxlRsnInf></TxInf></Undrlyg>";
        return doc(IsoProfile.CANCELLATION,"FIToFIPmtCxlReq",head+control+tx);
    }
    private void returns(Keys a,Keys b,Keys c,Payment p,Payment rejected,IsoStatusReports reports)throws Exception{
        String id1=shortId(),id2=shortId(),msg1=shortId(),msg2=shortId();
        String one=returnXml(p,msg1,id1,"6.00","10.25",B,A),two=returnXml(p,msg2,id2,"6.00","10.25",B,A);
        error(processor.process(C,admit(c,"pacs.004",p.at(),returnXml(p,shortId(),shortId(),"1.00","10.25",C,A))),"transfer_not_found");
        error(processor.process(B,admit(b,"pacs.004",p.at(),returnXml(rejected,shortId(),shortId(),"1.00","2.00",B,A))),"return_original_not_final");
        error(processor.process(B,admit(b,"pacs.004",p.at(),returnXml(p,shortId(),shortId(),"1.00","10.26",B,A))),"iso_reference_mismatch");
        UUID q1=admit(b,"pacs.004",p.at(),one),q2=admit(b,"pacs.004",p.at(),two);
        IsoClearingProcessor.Result x,y;
        try(var pool=Executors.newFixedThreadPool(2)){
            var f1=pool.submit(()->processor.process(B,q1));var f2=pool.submit(()->processor.process(B,q2));
            x=f1.get();y=f2.get();
        }
        boolean first="PDNG".equals(x.status());
        expect(first?x:y,"PDNG");error(first?y:x,"return_limit");
        String winId=first?id1:id2,winMsg=first?msg1:msg2;
        UUID winReq=first?q1:q2, reverse=(first?x:y).uetr();
        check(reverse.equals(processor.process(B,winReq).uetr()),"return request replay");
        check(reverse.equals(processor.process(B,admit(b,"pacs.004",p.at(),first?one:two)).uetr()),"return message replay");
        String pendingReport=new String(reports.report(B,winReq),StandardCharsets.UTF_8);
        check(pendingReport.contains(IsoProfile.RETURN)&&pendingReport.contains(winId)&&!pendingReport.contains("<OrgnlUETR>"),"return report references RtrId");
        error(processor.process(B,admit(b,"pacs.002",p.at(),returnStatus(winMsg,winId,B,"ACSP",null))),"transfer_not_found");
        expect(processor.process(A,admit(a,"pacs.002",p.at(),returnStatus(winMsg,winId,A,"RJCT","AC04"))),"RJCT");
        check(count("SELECT count(*) FROM journal WHERE transfer=?",reverse)==0,"rejected return never posts");
        String partialId=shortId(),partialMsg=shortId();
        var partial=processor.process(B,admit(b,"pacs.004",p.at(),returnXml(p,partialMsg,partialId,"4.25","10.25",B,A).replace("<Cd>AC04</Cd>","<Cd>FOCR</Cd>")));
        expect(partial,"PDNG");
        expect(processor.process(A,admit(a,"pacs.002",p.at(),returnStatus(partialMsg,partialId,A,"ACSP",null))),"ACSC");
        error(processor.process(B,admit(b,"camt.029",p.at(),resolutionXml(p,new IsoRecallCases(runtime).find(A,p.id()).cancellationId(),"10.25",B,A,"CNCL"))),"recall_financial_evidence_missing");
        String restId=shortId(),restMsg=shortId();
        var rest=processor.process(B,admit(b,"pacs.004",p.at(),returnXml(p,restMsg,restId,"6.00","10.25",B,A).replace("<Cd>AC04</Cd>","<Cd>FOCR</Cd>")));
        expect(rest,"PDNG");
        expect(processor.process(A,admit(a,"pacs.002",p.at(),returnStatus(restMsg,restId,A,"ACSP",null))),"ACSC");
        error(processor.process(B,admit(b,"pacs.004",p.at(),returnXml(p,shortId(),shortId(),"0.01","10.25",B,A))),"return_limit");
        check(count("SELECT count(*) FROM journal WHERE transfer=?",partial.uetr())==1,"partial posts once");
        check(count("SELECT count(*) FROM journal WHERE transfer=?",rest.uetr())==1,"remaining posts once");
        check(ledger.inquiry(A,p.id()).state()==JdbcClearingStore.State.SETTLED_FINAL,"original remains final");
        check(count("SELECT count(*) FROM journal WHERE transfer=?",p.id())==1,"original posting immutable");
        System.out.println("PASS: full/partial returns, concurrent cap, rejection recovery, authorization and immutable original");
    }

    private static String returnXml(Payment p,String msg,String returnId,String amount,String originalAmount,String from,String to){
        String g="<GrpHdr><MsgId>"+msg+"</MsgId><CreDtTm>"+p.at()+"</CreDtTm><NbOfTxs>1</NbOfTxs><CtrlSum>"+amount+"</CtrlSum><GrpRtr>false</GrpRtr><TtlRtrdIntrBkSttlmAmt Ccy=\"GHS\">"+amount+"</TtlRtrdIntrBkSttlmAmt><IntrBkSttlmDt>"+day(p)+"</IntrBkSttlmDt><SttlmInf><SttlmMtd>CLRG</SttlmMtd></SttlmInf>"+agent("InstgAgt",from)+agent("InstdAgt",to)+"</GrpHdr>";
        String t="<TxInf><RtrId>"+returnId+"</RtrId>"+original(p)+"<OrgnlIntrBkSttlmAmt Ccy=\"GHS\">"+originalAmount+"</OrgnlIntrBkSttlmAmt><RtrdIntrBkSttlmAmt Ccy=\"GHS\">"+amount+"</RtrdIntrBkSttlmAmt><ChrgBr>SLEV</ChrgBr><RtrRsnInf><Rsn><Cd>AC04</Cd></Rsn></RtrRsnInf></TxInf>";
        return doc(IsoProfile.RETURN,"PmtRtr",g+t);
    }
    private static String returnStatus(String msg,String returnId,String actor,String code,String reason){
        String original="<OrgnlGrpInf><OrgnlMsgId>"+msg+"</OrgnlMsgId><OrgnlMsgNmId>"+IsoProfile.RETURN+"</OrgnlMsgNmId></OrgnlGrpInf><OrgnlTxId>"+returnId+"</OrgnlTxId>";
        return doc(IsoProfile.STATUS,"FIToFIPmtStsRpt","<GrpHdr>"+header(shortId(),Instant.now(),actor,"IPN")+"</GrpHdr><TxInfAndSts>"+original+"<TxSts>"+code+"</TxSts>"+(reason==null?"":"<StsRsnInf><Rsn><Cd>"+reason+"</Cd></Rsn></StsRsnInf>")+"</TxInfAndSts>");
    }
    private void bad(Payment p,String xml)throws Exception{
        try{profile.parse("pacs.008",A,p.at(),bytes(xml));throw new AssertionError("invalid ISO accepted");}
        catch(ClearingException expected){/* fail closed */}
    }
    private static Payment payment(){return new Payment(UUID.randomUUID(),shortId(),shortId(),shortId(),Instant.now());}
    private static String shortId(){return UUID.randomUUID().toString().replace("-","");}
    private static String day(Payment p){return p.at().atZone(ZoneId.of("Africa/Accra")).toLocalDate().toString();}
    private static String agent(String role,String actor){return "<"+role+"><FinInstnId><ClrSysMmbId><MmbId>"+actor+"</MmbId></ClrSysMmbId></FinInstnId></"+role+">";}
    private static String header(String msg,Instant at,String from,String to){return "<MsgId>"+msg+"</MsgId><CreDtTm>"+at+"</CreDtTm>"+agent("InstgAgt",from)+agent("InstdAgt",to);}
    private static String doc(String version,String root,String payload){return "<Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:"+version+"\"><"+root+">"+payload+"</"+root+"></Document>";}
    private static String credit(Payment p,String amount){
        String g="<GrpHdr><MsgId>"+p.msg()+"</MsgId><CreDtTm>"+p.at()+"</CreDtTm><NbOfTxs>1</NbOfTxs><CtrlSum>"+amount+"</CtrlSum><TtlIntrBkSttlmAmt Ccy=\"GHS\">"+amount+"</TtlIntrBkSttlmAmt><IntrBkSttlmDt>"+day(p)+"</IntrBkSttlmDt><SttlmInf><SttlmMtd>CLRG</SttlmMtd></SttlmInf>"+agent("InstgAgt",A)+agent("InstdAgt",B)+"</GrpHdr>";
        String t="<CdtTrfTxInf><PmtId><EndToEndId>"+p.end()+"</EndToEndId><TxId>"+p.tx()+"</TxId><UETR>"+p.id()+"</UETR></PmtId><IntrBkSttlmAmt Ccy=\"GHS\">"+amount+"</IntrBkSttlmAmt><ChrgBr>SLEV</ChrgBr><Dbtr><Nm>Test Sender</Nm></Dbtr><DbtrAcct><Id><Othr><Id>TEST1</Id></Othr></Id></DbtrAcct>"+agent("DbtrAgt",A)+agent("CdtrAgt",B)+"<Cdtr><Nm>Test Receiver</Nm></Cdtr><CdtrAcct><Id><Othr><Id>TEST2</Id></Othr></Id></CdtrAcct></CdtTrfTxInf>";
        return doc(IsoProfile.CREDIT,"FIToFICstmrCdtTrf",g+t);
    }
    private static String original(Payment p){return "<OrgnlGrpInf><OrgnlMsgId>"+p.msg()+"</OrgnlMsgId><OrgnlMsgNmId>"+IsoProfile.CREDIT+"</OrgnlMsgNmId></OrgnlGrpInf><OrgnlEndToEndId>"+p.end()+"</OrgnlEndToEndId><OrgnlTxId>"+p.tx()+"</OrgnlTxId><OrgnlUETR>"+p.id()+"</OrgnlUETR>";}
    private static String status(Payment p,String actor,String code,String reason){return doc(IsoProfile.STATUS,"FIToFIPmtStsRpt","<GrpHdr>"+header(shortId(),p.at(),actor,"IPN")+"</GrpHdr><TxInfAndSts>"+original(p)+"<TxSts>"+code+"</TxSts>"+(reason==null?"":"<StsRsnInf><Rsn><Cd>"+reason+"</Cd></Rsn></StsRsnInf>")+"</TxInfAndSts>");}
    private static String inquiry(Payment p,String actor){return doc(IsoProfile.INQUIRY,"FIToFIPmtStsReq","<GrpHdr>"+header(shortId(),p.at(),actor,"IPN")+"</GrpHdr><TxInf>"+original(p)+"</TxInf>");}
    private Keys keys(String actor,String cert)throws Exception{
        var ec=KeyPairGenerator.getInstance("EC");ec.initialize(new ECGenParameterSpec("secp256r1"));
        var k=new Keys(actor,cert,KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair(),ec.generateKeyPair());
        try(var db=admin.getConnection();var s=db.prepareStatement("INSERT INTO participant_certificates(fingerprint,participant,valid_from,valid_until) VALUES(?,?,now()-interval '1 hour',now()+interval '1 hour')")){
            s.setString(1,cert);s.setString(2,actor);s.executeUpdate();
        }
        try(var db=admin.getConnection();var s=db.prepareStatement("INSERT INTO participant_signing_keys(participant,key_id,ml_dsa,ecdsa,valid_from,valid_until) VALUES(?,'iso-test',?,?,now()-interval '1 hour',now()+interval '1 hour')")){
            s.setString(1,actor);s.setBytes(2,k.pq().getPublic().getEncoded());s.setBytes(3,k.ec().getPublic().getEncoded());s.executeUpdate();
        }
        return k;
    }
    private UUID admit(Keys k,String op,Instant at,String xml)throws Exception{
        boolean assignment=op.startsWith("camt.");
        String tag=assignment?"Assgne":op.equals("pain.013")?"DbtrAgt":op.equals("pain.014")?"CdtrAgt":"InstdAgt";
        String target=match(xml,"<"+tag+">.*?<MmbId>([^<]+)</MmbId>");
        String id=match(xml,assignment?"<Assgnmt><Id>([^<]+)</Id>":"<MsgId>([^<]+)</MsgId>");
        Instant created=Instant.parse(match(xml,"<CreDtTm>([^<]+)</CreDtTm>"));
        byte[] header=IsoEnvelope.header(k.actor(),target,IsoProfile.versionFor(op),id,created);
        return admitRaw(k,op,IsoEnvelope.pack(header,bytes(xml)));
    }
    private static String match(String xml,String pattern){
        var m=java.util.regex.Pattern.compile(pattern).matcher(xml);
        if(!m.find())throw new AssertionError("fixture missing "+pattern);
        return m.group(1);
    }
    private UUID admitRaw(Keys k,String op,byte[] body)throws Exception{
        var m=new HybridVerifier.Message(k.actor(),"iso-test",op,UUID.randomUUID(),Instant.now(),body);
        check(auth.authenticateTrustedFingerprint(k.actor(),k.cert(),m,sign("ML-DSA-65",k.pq(),m),sign("SHA256withECDSA",k.ec(),m)),"signed admission");
        return m.requestId();
    }
    private static byte[] sign(String alg,KeyPair k,HybridVerifier.Message m)throws Exception{
        var s=Signature.getInstance(alg);s.initSign(k.getPrivate());s.update(HybridVerifier.signingInput(m));return s.sign();
    }
    private long count(String sql,UUID id)throws Exception{try(var db=admin.getConnection();var s=db.prepareStatement(sql)){s.setObject(1,id);try(var r=s.executeQuery()){r.next();return r.getLong(1);}}}
    private void execute(String sql)throws Exception{try(var db=admin.getConnection();var s=db.createStatement()){s.execute(sql);}}
    private static byte[] bytes(String s){return s.getBytes(StandardCharsets.UTF_8);}
    private static void check(boolean ok,String message){if(!ok)throw new AssertionError(message);}
    private static void expect(IsoClearingProcessor.Result r,String status){check(status.equals(r.status())&&r.error()==null,"expected "+status+": "+r);}
    private static void error(IsoClearingProcessor.Result r,String error){check(error.equals(r.error()),"expected "+error+": "+r);}
}
