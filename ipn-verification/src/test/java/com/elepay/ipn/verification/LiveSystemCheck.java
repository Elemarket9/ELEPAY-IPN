package com.elepay.ipn.verification;

import com.elepay.ipn.iso.IsoEnvelope;
import com.elepay.ipn.iso.IsoProfile;
import com.elepay.ipn.kernel.Database;
import com.elepay.ipn.kernel.HybridVerifier;
import com.elepay.ipn.kernel.NativeResponseSigner;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

/**
 * Live system check (scripts/run-live-system.sh): drives the real ipn-app.jar processes, each started separately
 * with its own database login: independent authority, one clearing worker and one HTTPS gateway per bank.
 * "setup DIR" registers two banks (certificates, signing keys, gateway logins, response keys, owner-only secret
 * files). "run DIR PORT_A PORT_B" sends signed pacs.008 payments over mTLS, the receiver's signed pacs.002
 * acceptance, verifies signed gateway replies, then has each bank fetch and locally verify its settlement proof
 * against the pinned scheme authority, and checks balances, journal, mandate and authority evidence.
 */
public final class LiveSystemCheck {
    static final String PASS="e2e-store-password", A="E2E-A", B="E2E-B";
    /** Client-side status polling of this test harness (not a system setting). */
    static final long POLL_MS=Long.parseLong(System.getenv().getOrDefault("IPN_LIVE_CLIENT_POLL_MS","100"));
    public static void main(String[] args)throws Exception{
        Path dir=Path.of(args[1]);
        if(args[0].equals("setup"))setup(dir);else run(dir,Integer.parseInt(args[2]),Integer.parseInt(args[3]),Integer.parseInt(args.length>4?args[4]:"3"));
    }

    static void setup(Path dir)throws Exception{
        Files.createDirectories(dir);
        var owner=Database.dataSource("IPN_OWNER");
        exec(owner,"INSERT INTO participants(id,display_name,institution_type) VALUES ('"+A+"','Live Test Bank A','BANK'),('"+B+"','Live Test Wallet B','MOBILE_MONEY')");
        // Production setting: every credit must follow a name enquiry for that exact account.
        exec(owner,"UPDATE ipn_settings SET value=1 WHERE key='name_confirmation_required'");
        // No liquidity here: it arrives only as settlement-agent-signed funding instructions (run-live-system.sh).
        exec(owner,"CREATE ROLE e2e_witness LOGIN IN ROLE ipn_witness NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 4 PASSWORD 'x'");
        exec(owner,"CREATE ROLE e2e_authority LOGIN IN ROLE ipn_authority NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 8 PASSWORD 'x'");
        generate(dir,"server","SAN=DNS:localhost,IP:127.0.0.1","EKU=serverAuth");
        trust(dir,"client-trust","server");
        for(String bank:List.of(A,B)){
            String b=bank.substring(4).toLowerCase();
            generate(dir,"client-"+b,"SAN=URI:urn:elepay:participant:"+bank,"EKU=clientAuth");
            trust(dir,"gateway-trust-"+b,"client-"+b);
            var cert=(X509Certificate)store(dir,"client-"+b).getCertificate("client-"+b);
            String fp=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(cert.getEncoded()));
            exec(owner,"INSERT INTO participant_certificates(fingerprint,participant,valid_from,valid_until) VALUES('"+fp+"','"+bank+"',now()-interval '1 hour',now()+interval '1 day')");
            KeyPair pq=KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair(),ec=ec();
            exec(owner,"INSERT INTO participant_signing_keys(participant,key_id,ml_dsa,ecdsa,valid_from,valid_until) VALUES('"+bank+"','e2e',decode('"+hex(pq.getPublic())+"','hex'),decode('"+hex(ec.getPublic())+"','hex'),now()-interval '1 hour',now()+interval '1 day')");
            writePrivate(dir.resolve("bank-"+b+"-pq.key"),pq.getPrivate().getEncoded());writePrivate(dir.resolve("bank-"+b+"-ec.key"),ec.getPrivate().getEncoded());
            // Public keys the bank hands to the scheme authority out of band, for attestation.
            Files.write(dir.resolve("bank-"+b+"-pq.spki"),pq.getPublic().getEncoded());Files.write(dir.resolve("bank-"+b+"-ec.spki"),ec.getPublic().getEncoded());
            String login="e2e_gw_"+b;
            exec(owner,"CREATE ROLE "+login+" LOGIN IN ROLE ipn_gateway NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 6 PASSWORD 'x'");
            exec(owner,"INSERT INTO gateway_principals(login,participant) VALUES('"+login+"','"+bank+"')");
            KeyPair rpq=KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair(),rec=ec();
            writePrivate(dir.resolve("resp-"+b+"-pq.pk8"),rpq.getPrivate().getEncoded());writePrivate(dir.resolve("resp-"+b+"-ec.pk8"),rec.getPrivate().getEncoded());
            Files.write(dir.resolve("resp-"+b+"-pq.pub"),rpq.getPublic().getEncoded());Files.write(dir.resolve("resp-"+b+"-ec.pub"),rec.getPublic().getEncoded());
            exec(owner,"INSERT INTO gateway_response_keys(participant,login,key_id,ml_dsa,ecdsa,valid_from,valid_until) VALUES('"+bank+"','"+login+"','resp',decode('"+hex(rpq.getPublic())+"','hex'),decode('"+hex(rec.getPublic())+"','hex'),now()-interval '1 hour',now()+interval '1 day')");
        }
        writePrivate(dir.resolve("store.pass"),PASS.getBytes(StandardCharsets.US_ASCII));
        System.out.println("setup complete");
    }

    static int portA,portB;
    static void run(Path dir,int a,int b,int payments)throws Exception{
        portA=a;portB=b;
        HttpClient clientA=client(dir,"client-a"),clientB=client(dir,"client-b");
        for(int i=1;i<=payments;i++){System.out.println("=== name enquiry "+i);nameEnquiry(dir,clientA,clientB);}
        System.out.println("=== payment to an account nobody confirmed");
        unconfirmed(dir,clientA);
        for(int i=1;i<=payments;i++){System.out.println("=== payment "+i);one(dir,clientA,clientB);}
        System.out.println("=== unanswered payment and late acceptance");
        one(dir,clientA,clientB,false,true);
        System.out.println("=== Ghana Card branch payment");
        unsignedBranch(dir,clientA);
        one(dir,clientA,clientB,true);
        System.out.println("PASS: live system: "+payments+" ordinary payments settled across separate processes; the unanswered payment settled after a late acceptance; a Ghana Card branch payment settled only with the identity provider's signed match");
    }
    static void one(Path dir,HttpClient clientA,HttpClient clientB)throws Exception{one(dir,clientA,clientB,false);}
    static void one(Path dir,HttpClient clientA,HttpClient clientB,boolean branch)throws Exception{
        one(dir,clientA,clientB,branch,false);
    }
    static void one(Path dir,HttpClient clientA,HttpClient clientB,boolean branch,boolean waitForInquiry)throws Exception{
        var owner=Database.dataSource("IPN_OWNER");
        var c0=branch?credit("ACCT002",dir,true):credit("ACCT002");String msg=c0.msg(),end=c0.end(),tx=c0.tx();UUID uetr=c0.uetr();byte[] creditBody=c0.body();
        long t0=System.nanoTime();
        var sent=send(dir,clientA,portA,"/v1/messages",A,"a","pacs.008",creditBody);
        System.out.println("1. BANK A -> gateway A  POST /v1/messages pacs.008 10.00 GHS to "+B+" ACCT002 (name confirmed"
            +(branch?"; BRANCH, Ghana Card match signed by IVSP-DEMO for this payment":"")+"): HTTP "+sent.reply().statusCode()+" "+sent.reply().body());
        verifyResponse(dir,"a",sent);
        System.out.println("   gateway response signature (ML-DSA-65 + ECDSA) verified by bank A");
        String status=poll(dir,clientA,portA,A,"a",sent.request(),"PDNG");
        System.out.println("2. independent authority verified it; clearing A reserved the funds: status "+status+"  ("+ms(t0)+" ms)");
        var delivered=send(dir,clientB,portB,"/v1/delivery",B,"b","ipn.delivery",uetr.toString().getBytes(StandardCharsets.US_ASCII));
        System.out.println("3. BANK B <- gateway B  /v1/delivery: HTTP "+delivered.reply().statusCode()+", original signed envelope included: "+delivered.reply().body().contains("envelopeBase64"));
        if(waitForInquiry) awaitInquiry(owner,uetr);
        Instant n2=Instant.now();String smsg="E2ES"+UUID.randomUUID().toString().replace("-","").substring(0,20);
        String st=doc(IsoProfile.STATUS,"FIToFIPmtStsRpt","<GrpHdr><MsgId>"+smsg+"</MsgId><CreDtTm>"+n2+"</CreDtTm>"+agent("InstgAgt",B)+agent("InstdAgt",IsoProfile.SWITCH)+"</GrpHdr><TxInfAndSts><OrgnlGrpInf><OrgnlMsgId>"+msg+"</OrgnlMsgId><OrgnlMsgNmId>"+IsoProfile.CREDIT+"</OrgnlMsgNmId></OrgnlGrpInf><OrgnlEndToEndId>"+end+"</OrgnlEndToEndId><OrgnlTxId>"+tx+"</OrgnlTxId><OrgnlUETR>"+uetr+"</OrgnlUETR><TxSts>ACSP</TxSts></TxInfAndSts>");
        byte[] statusBody=IsoEnvelope.pack(IsoEnvelope.header(B,IsoProfile.SWITCH,IsoProfile.STATUS,smsg,n2),st.getBytes(StandardCharsets.UTF_8));
        var accept=send(dir,clientB,portB,"/v1/messages",B,"b","pacs.002",statusBody);
        System.out.println("4. BANK B -> gateway B  POST /v1/messages pacs.002 ACSP: HTTP "+accept.reply().statusCode());
        String settled=poll(dir,clientB,portB,B,"b",accept.request(),"ACSC");
        System.out.println("5. authority verified B's decision; clearing B settled: status "+settled+"  (end to end "+ms(t0)+" ms)");
        try(var c=owner.getConnection();var s=c.createStatement();var r=s.executeQuery("SELECT participant,available,reserved FROM positions WHERE participant LIKE 'E2E-%' ORDER BY 1")){
            while(r.next())System.out.println("   "+r.getString(1)+" available="+r.getBigDecimal(2)+" reserved="+r.getBigDecimal(3));
        }
        // Each bank fetches its settlement proof over its own gateway and verifies it locally, trusting only the
        // pinned scheme authority: no IPN key, database or operator is involved in the verdict.
        var verifier=new com.elepay.ipn.proof.SettlementVerifier(com.elepay.ipn.proof.TrustAnchor.load("scheme-testnet",
            dir.resolve("sa/authority-pq.spki"),dir.resolve("sa/authority-ec.spki")),new IsoProfile());
        byte[] proofB=proof(send(dir,clientB,portB,"/v1/settlement-proof",B,"b","ipn.settlement.proof",uetr.toString().getBytes(StandardCharsets.US_ASCII)));
        byte[] proofA=proof(send(dir,clientA,portA,"/v1/settlement-proof",A,"a","ipn.settlement.proof",uetr.toString().getBytes(StandardCharsets.US_ASCII)));
        var asReceiver=verifier.verify(proofB,B,com.elepay.ipn.proof.SettlementVerifier.Role.RECEIVER);
        var asSender=verifier.verify(proofA,A,com.elepay.ipn.proof.SettlementVerifier.Role.SENDER);
        var misused=verifier.verify(proofB,A,com.elepay.ipn.proof.SettlementVerifier.Role.RECEIVER);
        if(!asReceiver.valid()||!asSender.valid()||misused.valid())
            throw new IllegalStateException("settlement proof: receiver "+asReceiver.reason()+"; sender "+asSender.reason()+"; misuse "+misused.reason());
        System.out.println("6. settlement proof fetched by each bank over HTTPS and verified locally against the scheme authority: B as receiver "
            +asReceiver.reason()+", A as sender "+asSender.reason()+"; B's proof claimed by A refused ("+misused.reason()+")");
        try(var c=owner.getConnection();var s=c.createStatement();var r=s.executeQuery("SELECT t.state,j.seq IS NOT NULL,m.request_id IS NOT NULL,f.kind FROM transfers t LEFT JOIN journal j ON j.transfer=t.id LEFT JOIN debit_mandates m ON m.participant=t.sender AND m.request_id=t.source_request LEFT JOIN financial_authorizations f ON f.participant=t.sender AND f.request_id=t.source_request WHERE t.id='"+uetr+"'")){
            r.next();System.out.println("   transfer "+r.getString(1)+"; journal entry "+r.getBoolean(2)+"; gateway mandate "+r.getBoolean(3)+"; authority evidence "+r.getString(4));
        }
    }
    /** Exercise the actual clearing process without calling the operator sweep or modifying the deadline. */
    static void awaitInquiry(javax.sql.DataSource owner,UUID uetr)throws Exception{
        long until=System.nanoTime()+java.util.concurrent.TimeUnit.SECONDS.toNanos(12);
        try(var c=owner.getConnection();var p=c.prepareStatement("""
            SELECT t.state,t.amount,s.reserved,clock_timestamp()>=t.deadline,
              ((SELECT count(*) FROM participant_event e WHERE e.transfer=t.id AND e.kind='INQUIRY_REQUIRED')
               + (SELECT count(*) FROM participant_event_outbox o WHERE o.transfer=t.id AND o.kind='INQUIRY_REQUIRED')),
              (SELECT count(*) FROM journal j WHERE j.transfer=t.id)
            FROM transfers t JOIN position_stripes s ON s.participant=t.sender AND s.stripe=t.stripe
            WHERE t.id=?
            """)){
            p.setObject(1,uetr);
            while(System.nanoTime()<until){
                try(var r=p.executeQuery()){
                    if(!r.next())throw new IllegalStateException("reserved transfer disappeared");
                    String state=r.getString(1);
                    if(r.getBigDecimal(3).compareTo(r.getBigDecimal(2))<0||r.getLong(6)!=0)
                        throw new IllegalStateException("unanswered transfer released its hold or posted a journal entry");
                    if("PENDING_INQUIRY".equals(state)){
                        if(!r.getBoolean(4)||r.getLong(5)!=2)
                            throw new IllegalStateException("pending inquiry was early or not atomic with both events");
                        System.out.println("PASS: unanswered payment automatically entered inquiry with its hold and both events intact");
                        return;
                    }
                    if(!"AWAITING".equals(state))throw new IllegalStateException("unexpected state: "+state);
                }
                Thread.sleep(POLL_MS);
            }
        }
        throw new IllegalStateException("unanswered payment never entered pending inquiry");
    }

    static String branchSecurity(Path dir,boolean signed,UUID uetr,String account,Instant created){
        try{
            UUID ref=UUID.randomUUID();Instant verified=created.minusSeconds(1);
            String fields="<Channel>BRANCH</Channel><PayeeAddedAt>UNKNOWN</PayeeAddedAt><VerificationMethod>NIA_IVSP_BIOMETRIC</VerificationMethod><DocumentType>GHANA_CARD</DocumentType>"
                +"<VerificationRef>"+ref+"</VerificationRef><VerifiedAt>"+verified+"</VerifiedAt>";
            if(!signed)return fields;
            // Done by the identity provider after its biometric check; bank A only passes the challenge and gets this back.
            Path ivsp=dir.resolve("ivsp");
            var ml=java.security.KeyFactory.getInstance("ML-DSA-65").generatePublic(new java.security.spec.X509EncodedKeySpec(Files.readAllBytes(ivsp.resolve("ivsp-pq.spki"))));
            var ec=java.security.KeyFactory.getInstance("EC").generatePublic(new java.security.spec.X509EncodedKeySpec(Files.readAllBytes(ivsp.resolve("ivsp-ec.spki"))));
            String challenge=com.elepay.ipn.proof.IdentityVerification.challenge(A,uetr,new java.math.BigDecimal("10.00"),B,"LOCAL:ACCT001","LOCAL:"+account);
            var v=com.elepay.ipn.proof.IdentityVerification.issue(ref,"IVSP-DEMO",A,"GHANA_CARD",verified,challenge,
                com.elepay.ipn.proof.IdentityProviderTool.subject(Files.readAllBytes(ivsp.resolve("subject.key")),A,"GHA-000000001-0"),"ivsp-1",ml,ec,
                Files.readString(ivsp.resolve("attestation")).strip(),
                com.elepay.ipn.kernel.ResponseSigningBackend.developmentFile(ivsp.resolve("ivsp-pq.pk8"),"ML-DSA-65"),
                com.elepay.ipn.kernel.ResponseSigningBackend.developmentFile(ivsp.resolve("ivsp-ec.pk8"),"EC"));
            return fields+"<IdentityAttestation>"+v.encode()+"</IdentityAttestation>";
        }catch(Exception e){throw new IllegalStateException(e);}
    }
    /** Bank A claims a branch Ghana Card check with no provider signature: refused before any funds move. */
    static void unsignedBranch(Path dir,HttpClient clientA)throws Exception{
        var c=credit("ACCT002",dir,false);
        var sent=send(dir,clientA,portA,"/v1/messages",A,"a","pacs.008",c.body());
        String body="";
        for(int i=0;i<200;i++){
            body=send(dir,clientA,portA,"/v1/requests/status",A,"a","ipn.status",sent.request().requestId().toString().getBytes(StandardCharsets.US_ASCII)).reply().body();
            if(body.contains("branch_identity_verification_required"))break;Thread.sleep(POLL_MS);
        }
        if(!body.contains("branch_identity_verification_required"))throw new IllegalStateException("unsigned branch claim was not refused: "+body);
        System.out.println("   BRANCH pacs.008 with only bank A's own Ghana Card claim refused before any funds moved: "+body);
    }
    record Credit(String msg,String end,String tx,UUID uetr,byte[] body){}
    static Credit credit(String account){return credit(account,null,false);}
    /** A branch payment: the customer was at bank A's branch; the identity provider signed a Ghana Card match for
     * exactly this payment (signed=false: bank A's own claim only, which must be refused). */
    static Credit credit(String account,Path dir,boolean signed){
        Instant now=Instant.now();String msg="E2E"+UUID.randomUUID().toString().replace("-","").substring(0,20);UUID uetr=UUID.randomUUID();
        String end="END"+msg.substring(3,15),tx="TX"+msg.substring(3,15);
        String day=now.atZone(ZoneId.of("Africa/Accra")).toLocalDate().toString();
        String credit=doc(IsoProfile.CREDIT,"FIToFICstmrCdtTrf","<GrpHdr><MsgId>"+msg+"</MsgId><CreDtTm>"+now+"</CreDtTm><NbOfTxs>1</NbOfTxs><CtrlSum>10.00</CtrlSum><TtlIntrBkSttlmAmt Ccy=\"GHS\">10.00</TtlIntrBkSttlmAmt><IntrBkSttlmDt>"+day+"</IntrBkSttlmDt><SttlmInf><SttlmMtd>CLRG</SttlmMtd></SttlmInf>"+agent("InstgAgt",A)+agent("InstdAgt",B)+"</GrpHdr>"+
            "<CdtTrfTxInf><PmtId><EndToEndId>"+end+"</EndToEndId><TxId>"+tx+"</TxId><UETR>"+uetr+"</UETR></PmtId><IntrBkSttlmAmt Ccy=\"GHS\">10.00</IntrBkSttlmAmt><ChrgBr>SLEV</ChrgBr><Dbtr><Nm>Ama Mensah</Nm></Dbtr><DbtrAcct><Id><Othr><Id>ACCT001</Id></Othr></Id></DbtrAcct>"+agent("DbtrAgt",A)+agent("CdtrAgt",B)+"<Cdtr><Nm>Kofi Boateng</Nm></Cdtr><CdtrAcct><Id><Othr><Id>"+account+"</Id></Othr></Id></CdtrAcct></CdtTrfTxInf>"+
            "<SplmtryData><Envlp><CustomerSecurity xmlns=\"urn:elepay:ipn:customer-security:v1\">"+(dir==null?"<Channel>DIGITAL</Channel><PayeeAddedAt>UNKNOWN</PayeeAddedAt>"
                :branchSecurity(dir,signed,uetr,account,now))+"</CustomerSecurity></Envlp></SplmtryData>");
        byte[] creditBody=IsoEnvelope.pack(IsoEnvelope.header(A,B,IsoProfile.CREDIT,msg,now),credit.getBytes(StandardCharsets.UTF_8));
        return new Credit(msg,end,tx,uetr,creditBody);
    }

    /** Name confirmation is on in this system: a credit to an account bank A never looked up is refused. */
    static void unconfirmed(Path dir,HttpClient clientA)throws Exception{
        var c=credit("ACCT999");
        var sent=send(dir,clientA,portA,"/v1/messages",A,"a","pacs.008",c.body());
        String body="";
        for(int i=0;i<200;i++){
            body=send(dir,clientA,portA,"/v1/requests/status",A,"a","ipn.status",sent.request().requestId().toString().getBytes(StandardCharsets.US_ASCII)).reply().body();
            if(body.contains("payee_name_not_confirmed"))break;Thread.sleep(POLL_MS);
        }
        if(!body.contains("payee_name_not_confirmed"))throw new IllegalStateException("unconfirmed payee was not refused: "+body);
        System.out.println("   pacs.008 to "+B+" ACCT999 without a name enquiry refused before any funds moved: "+body);
    }
    /** Seconds each core-banking call may wait for a push; below the 10 s HTTP client timeout. */
    static final String WAIT="8";
    /** Customer at bank A enters an account number at bank B; B's core banking answers; A shows the registered name. */
    static void nameEnquiry(Path dir,HttpClient clientA,HttpClient clientB)throws Exception{
        long t0=System.nanoTime();
        var list=send(dir,clientA,portA,"/v1/participants",A,"a","ipn.directory.list","0".getBytes(StandardCharsets.US_ASCII));
        if(!list.reply().body().contains("\"id\":\""+B+"\",\"name\":\"Live Test Wallet B\",\"type\":\"MOBILE_MONEY\""))
            throw new IllegalStateException("directory: "+list.reply().body());
        System.out.println("   customer picks the receiving wallet from "+list.reply().body()+" ("+ms(t0)+" ms)");
        t0=System.nanoTime();
        var ask=send(dir,clientA,portA,"/v1/cop/request",A,"a","ipn.cop.request",(B+"|ACCT002").getBytes(StandardCharsets.US_ASCII));
        if(ask.reply().statusCode()>=300)throw new IllegalStateException("lookup refused: "+ask.reply().statusCode()+" "+ask.reply().body());
        String lookupId=null;
        for(int i=0;i<200&&lookupId==null;i++){     // bank B's core banking waits on a long poll; IPN pushes the lookup to it
            var pending=send(dir,clientB,portB,"/v1/cop/pending",B,"b","ipn.cop.pending",WAIT.getBytes(StandardCharsets.US_ASCII));
            var m=java.util.regex.Pattern.compile("\"lookupId\":\"([0-9a-f-]{36})\",\"requester\":\""+A+"\",\"account\":\"ACCT002\"").matcher(pending.reply().body());
            if(m.find())lookupId=m.group(1);else Thread.sleep(POLL_MS);
        }
        if(lookupId==null)throw new IllegalStateException("bank B never received the lookup");
        long seen=System.nanoTime();
        String answer=lookupId+"|FOUND|"+Base64.getEncoder().encodeToString("KOFI BOATENG".getBytes(StandardCharsets.UTF_8));
        var answered=send(dir,clientB,portB,"/v1/cop/answer",B,"b","ipn.cop.answer",answer.getBytes(StandardCharsets.US_ASCII));
        if(answered.reply().statusCode()>=300)throw new IllegalStateException("answer refused: "+answered.reply().body());
        String body="";
        for(int i=0;i<200;i++){
            body=send(dir,clientA,portA,"/v1/cop/status",A,"a","ipn.cop.status",(ask.request().requestId()+"|"+WAIT).getBytes(StandardCharsets.US_ASCII)).reply().body();
            if(body.contains("\"FOUND\""))break;Thread.sleep(POLL_MS);
        }
        if(!body.contains("KOFI BOATENG")||body.contains("Status"))throw new IllegalStateException("name not returned: "+body);
        System.out.println("   A asked for "+B+" account ACCT002; B received it after "+(seen-t0)/1_000_000+" ms; A shows "+body+" after "+ms(t0)+" ms total");
    }
    record Sent(HybridVerifier.Message request,HttpResponse<String> reply){}
    static byte[] proof(Sent s){
        var m=java.util.regex.Pattern.compile("\"proofBase64\":\"([A-Za-z0-9+/=]+)\"").matcher(s.reply().body());
        if(s.reply().statusCode()!=200||!m.find())throw new IllegalStateException("proof unavailable: HTTP "+s.reply().statusCode()+" "+s.reply().body());
        return Base64.getDecoder().decode(m.group(1));
    }
    static Sent send(Path dir,HttpClient client,int port,String path,String bank,String b,String op,byte[] body)throws Exception{
        var m=new HybridVerifier.Message(bank,"e2e",op,UUID.randomUUID(),Instant.now(),body);
        byte[] input=HybridVerifier.signingInput(m);
        byte[] pq=sign("ML-DSA-65",priv(dir.resolve("bank-"+b+"-pq.key"),"ML-DSA-65"),input),ec=sign("SHA256withECDSA",priv(dir.resolve("bank-"+b+"-ec.key"),"EC"),input);
        var b64=Base64.getEncoder();
        var req=HttpRequest.newBuilder(URI.create("https://localhost:"+port+path)).timeout(java.time.Duration.ofSeconds(10))
            .header("X-IPN-Operation",op).header("X-IPN-Key","e2e").header("X-IPN-Request",m.requestId().toString())
            .header("X-IPN-Time",m.timestamp().toString()).header("X-IPN-PQ",b64.encodeToString(pq)).header("X-IPN-EC",b64.encodeToString(ec))
            .POST(HttpRequest.BodyPublishers.ofByteArray(body)).build();
        return new Sent(m,client.send(req,HttpResponse.BodyHandlers.ofString()));
    }
    static String poll(Path dir,HttpClient c,int port,String bank,String b,HybridVerifier.Message request,String want)throws Exception{
        String last="";
        for(int i=0;i<80;i++){
            var r=send(dir,c,port,"/v1/requests/status",bank,b,"ipn.status",request.requestId().toString().getBytes(StandardCharsets.US_ASCII));
            last=r.reply().body();
            if(last.contains("\""+want+"\""))return want+" "+last;
            if(last.contains("error\":\"")&&!last.contains("\"error\":null")&&last.contains("errorCode\":\""))throw new IllegalStateException("failed: "+last);
            Thread.sleep(POLL_MS);
        }
        throw new IllegalStateException("timed out waiting for "+want+": "+last);
    }
    static void verifyResponse(Path dir,String b,Sent s)throws Exception{
        var h=s.reply().headers();var d=Base64.getDecoder();
        var proof=new NativeResponseSigner.Proof(h.firstValue("X-IPN-Response-Key").orElseThrow(),Instant.parse(h.firstValue("X-IPN-Response-Time").orElseThrow()),
            d.decode(h.firstValue("X-IPN-Response-PQ").orElseThrow()),d.decode(h.firstValue("X-IPN-Response-EC").orElseThrow()));
        PublicKey pq=KeyFactory.getInstance("ML-DSA-65").generatePublic(new X509EncodedKeySpec(Files.readAllBytes(dir.resolve("resp-"+b+"-pq.pub"))));
        PublicKey ec=KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(Files.readAllBytes(dir.resolve("resp-"+b+"-ec.pub"))));
        var m=s.request();
        byte[] input=NativeResponseSigner.input(m.participant(),m.requestId(),m.operation(),s.reply().statusCode(),proof.keyId(),proof.time(),s.reply().body().getBytes(StandardCharsets.UTF_8));
        if(!NativeResponseSigner.verify(pq,ec,input,proof))throw new IllegalStateException("response signature invalid");
    }
    static HttpClient client(Path dir,String identity)throws Exception{
        var km=KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());km.init(store(dir,identity),PASS.toCharArray());
        var tm=TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());tm.init(store(dir,"client-trust"));
        var ctx=SSLContext.getInstance("TLSv1.3");ctx.init(km.getKeyManagers(),tm.getTrustManagers(),null);
        return HttpClient.newBuilder().sslContext(ctx).build();
    }
    static String doc(String v,String root,String payload){return "<Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:"+v+"\"><"+root+">"+payload+"</"+root+"></Document>";}
    static String agent(String role,String actor){return "<"+role+"><FinInstnId><ClrSysMmbId><MmbId>"+actor+"</MmbId></ClrSysMmbId></FinInstnId></"+role+">";}
    static long ms(long t0){return (System.nanoTime()-t0)/1_000_000;}
    static KeyPair ec()throws Exception{var g=KeyPairGenerator.getInstance("EC");g.initialize(new ECGenParameterSpec("secp256r1"));return g.generateKeyPair();}
    static String hex(PublicKey k){return HexFormat.of().formatHex(k.getEncoded());}
    static byte[] sign(String alg,PrivateKey k,byte[] input)throws Exception{var s=Signature.getInstance(alg);s.initSign(k);s.update(input);return s.sign();}
    static PrivateKey priv(Path p,String alg)throws Exception{return KeyFactory.getInstance(alg).generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(p)));}
    static void writePrivate(Path p,byte[] b)throws IOException{Files.write(p,b);Files.setPosixFilePermissions(p,PosixFilePermissions.fromString("rw-------"));}
    static void exec(javax.sql.DataSource ds,String sql)throws Exception{try(var c=ds.getConnection();var s=c.createStatement()){s.execute(sql);}}
    static void generate(Path dir,String alias,String san,String eku)throws Exception{
        keytool("-genkeypair","-alias",alias,"-keyalg","EC","-groupname","secp256r1","-dname","CN="+alias,"-validity","2","-ext",san,"-ext",eku,
            "-storetype","PKCS12","-keystore",dir.resolve(alias+".p12").toString(),"-storepass",PASS,"-noprompt");
        keytool("-exportcert","-alias",alias,"-keystore",dir.resolve(alias+".p12").toString(),"-storepass",PASS,"-file",dir.resolve(alias+".cer").toString());
    }
    static void trust(Path dir,String store,String... aliases)throws Exception{
        for(String a:aliases)keytool("-importcert","-alias",a,"-file",dir.resolve(a+".cer").toString(),"-keystore",dir.resolve(store+".p12").toString(),"-storetype","PKCS12","-storepass",PASS,"-noprompt");
    }
    static void keytool(String... args)throws Exception{
        var cmd=new ArrayList<String>();cmd.add(Path.of(System.getProperty("java.home"),"bin","keytool").toString());cmd.addAll(List.of(args));
        var p=new ProcessBuilder(cmd).redirectErrorStream(true).start();byte[] out=p.getInputStream().readAllBytes();
        if(p.waitFor()!=0)throw new IOException(new String(out,StandardCharsets.UTF_8));
    }
    static KeyStore store(Path dir,String name)throws Exception{var ks=KeyStore.getInstance("PKCS12");try(var in=Files.newInputStream(dir.resolve(name+".p12"))){ks.load(in,PASS.toCharArray());}return ks;}
}
