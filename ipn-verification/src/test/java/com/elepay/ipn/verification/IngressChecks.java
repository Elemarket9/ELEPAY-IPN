package com.elepay.ipn.verification;

import com.elepay.ipn.clearing.VerifiedCopDispatch;
import com.elepay.ipn.gateway.GatewayIsolation;
import com.elepay.ipn.gateway.NativeParticipantApi;
import com.elepay.ipn.gateway.NativeParticipantGateway;
import com.elepay.ipn.gateway.ParticipantAuthenticator;
import com.elepay.ipn.gateway.ParticipantIngress;
import com.elepay.ipn.kernel.Database;
import com.elepay.ipn.kernel.HybridVerifier;
import com.elepay.ipn.kernel.NativeResponseSigner;
import com.elepay.ipn.kernel.ResponseSigningBackend;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;
import org.postgresql.ds.PGSimpleDataSource;

/** Disposable real TLS 1.3 handshakes, independent listeners and real PostgreSQL inbox. */
public final class IngressChecks {
    private static final String PASS="disposable-test-password";
    private final PGSimpleDataSource owner=Database.dataSource("IPN_OWNER");
    private final PGSimpleDataSource runtime=Database.dataSource("IPN_DB");
    private record Signing(KeyPair pq,KeyPair ec) {}
    /** Someone guessing account numbers gets mostly NOT_FOUND: their name enquiries are suspended and logged. */
    private void harvesting(java.net.http.HttpClient client,java.net.http.HttpClient wrong,int portA,int portB,Signing a,Signing b,VerifiedCopDispatch cop)throws Exception{
        execute("UPDATE ipn_settings SET value=3 WHERE key='name_enquiry_harvest_not_found'");
        try{
            for(int k=0;k<3;k++){
                var guess=command("BANK-A",a,"ipn.cop.request","BANK-B|9900000"+k);
                check(client.send(http(portA,"/v1/cop/request",guess),java.net.http.HttpResponse.BodyHandlers.ofString()).statusCode()==202,"guess queued");
                check(cop.runOnce("BANK-A"),"guess verified");
                var miss=command("BANK-B",b,"ipn.cop.answer",lookupIdFor(guess.m().requestId())+"|NOT_FOUND|-");
                check(wrong.send(http(portB,"/v1/cop/answer",miss),java.net.http.HttpResponse.BodyHandlers.ofString()).statusCode()==202,"miss queued");
                check(cop.runOnce("BANK-B"),"miss verified");
            }
            var next=command("BANK-A",a,"ipn.cop.request","BANK-B|99000099");
            var refused=client.send(http(portA,"/v1/cop/request",next),java.net.http.HttpResponse.BodyHandlers.ofString());
            check(refused.statusCode()==429&&refused.body().contains("name_enquiry_suspended"),"harvesting sender suspended: "+refused.statusCode()+" "+refused.body());
            check(claimCount(next.m().requestId())==0,"suspended request not admitted");
            check(count("SELECT count(*) FROM security_events WHERE participant='BANK-A' AND signal='NAME_HARVESTING'")==1L,"harvesting recorded in the security stream");
            check(count("SELECT count(*) FROM name_enquiry_suspensions WHERE participant='BANK-A' AND lifted_at IS NULL AND until>clock_timestamp()")==1L,"one active suspension");
            var payeeSide=command("BANK-B",b,"ipn.cop.request","BANK-A|ACCT1");
            check(wrong.send(http(portB,"/v1/cop/request",payeeSide),java.net.http.HttpResponse.BodyHandlers.ofString()).statusCode()==202,"other institutions unaffected");
            check(cop.runOnce("BANK-B"),"other institution lookup verified");
        }finally{
            execute("UPDATE ipn_settings SET value=15 WHERE key='name_enquiry_harvest_not_found'");
            execute("UPDATE name_enquiry_suspensions SET lifted_at=clock_timestamp(),lifted_by=session_user WHERE participant='BANK-A' AND lifted_at IS NULL");
        }
        System.out.println("PASS: name harvesting suspends the guessing institution's enquiries and is recorded; others unaffected");
    }
    /** Expired name enquiries lose the name, the account number and the signed bodies; recent ones keep them. */
    private void retention()throws Exception{
        UUID ask=UUID.randomUUID(),answer=UUID.randomUUID(),lookup=UUID.randomUUID(),stray=UUID.randomUUID();
        String row="WITH t AS (SELECT date_trunc('second',clock_timestamp())-interval '3 days' AS at) "
            +"INSERT INTO authenticated_requests(participant,request_id,key_id,cert_fingerprint,operation,message_digest,signed_at,signed_at_exact,verified_at,accepted_at) "
            +"SELECT k.participant,'%s',k.key_id,(SELECT fingerprint FROM participant_certificates c WHERE c.participant=k.participant ORDER BY valid_from DESC LIMIT 1),"
            +"'%s',decode(repeat('00',32),'hex'),t.at,to_char(t.at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'),t.at,t.at "
            +"FROM participant_signing_keys k,t WHERE k.participant='%s' ORDER BY k.valid_from DESC LIMIT 1";
        String body="INSERT INTO ingress_inbox VALUES('%s','%s',convert_to('%s','UTF8'),decode(repeat('00',3309),'hex'),decode(repeat('00',8),'hex'))";
        execute("INSERT INTO native_request_limits VALUES('BANK-A',10000,1000),('BANK-B',10000,1000) ON CONFLICT(participant) DO UPDATE SET per_second=10000,cop_per_minute=1000");
        execute(String.format(row,ask,"ipn.cop.request","BANK-A"));execute(String.format(body,"BANK-A",ask,"BANK-B|5550001"));
        execute(String.format(row,answer,"ipn.cop.answer","BANK-B"));execute(String.format(body,"BANK-B",answer,lookup+"|FOUND|T2xkIEN1c3RvbWVy"));
        execute(String.format(row,stray,"ipn.cop.answer","BANK-B"));execute(String.format(body,"BANK-B",stray,lookup+"|FOUND|U3RyYXkgTmFtZQ=="));
        execute("INSERT INTO native_cop_queries(lookup_id,requester,recipient,request_id,account,created_at,expires_at) VALUES('"+lookup+"','BANK-A','BANK-B','"+ask+"','5550001',clock_timestamp()-interval '3 days',clock_timestamp()-interval '3 days'+interval '5 minutes')");
        execute("INSERT INTO native_cop_answers(lookup_id,responder,request_id,outcome,name,answered_at) VALUES('"+lookup+"','BANK-B','"+answer+"','FOUND','Old Customer',clock_timestamp()-interval '3 days')");
        execute("UPDATE ipn_settings SET value=172800 WHERE key='name_enquiry_retention_seconds'");
        try{
            try{execute("UPDATE native_cop_answers SET name=NULL,erased_at=clock_timestamp() WHERE lookup_id='"+lookup+"'");throw new AssertionError("direct erase allowed");}
            catch(java.sql.SQLException refused){check("55000".equals(refused.getSQLState()),refused.toString());}
            try{execute("UPDATE ingress_inbox SET body=convert_to('x','UTF8') WHERE request_id='"+answer+"'");throw new AssertionError("inbox rewrite allowed");}
            catch(java.sql.SQLException refused){check("55000".equals(refused.getSQLState()),refused.toString());}
            int erased;
            try(var c=runtime.getConnection();var p=c.prepareStatement("SELECT ipn_erase_expired_personal_data()");var r=p.executeQuery()){r.next();erased=r.getInt(1);}
            check(erased>=2,"erase job ran: "+erased);
            check(count("SELECT count(*) FROM native_cop_answers WHERE lookup_id='"+lookup+"' AND name IS NULL AND erased_at IS NOT NULL AND outcome='FOUND'")==1L,"expired name erased, outcome kept");
            check(count("SELECT count(*) FROM native_cop_queries WHERE lookup_id='"+lookup+"' AND account IS NULL AND requester='BANK-A' AND recipient='BANK-B'")==1L,"expired account number erased, parties kept");
            check(count("SELECT count(*) FROM ingress_inbox WHERE request_id IN ('"+ask+"','"+answer+"','"+stray+"') AND body=convert_to('ERASED','UTF8')")==3L,"signed bodies erased, stray answer too");
            check(count("SELECT count(*) FROM authenticated_requests WHERE request_id IN ('"+ask+"','"+answer+"')")==2L,"audit trail of the lookup kept");
            check(count("SELECT count(*) FROM native_cop_answers WHERE name='Synthetic Customer'")==1L,"recent names untouched");
            check(count("SELECT count(*) FROM personal_data_erasures")>=1L,"erasure recorded");
            try(var c=runtime.getConnection();var p=c.prepareStatement("SELECT ipn_erase_expired_personal_data()");var r=p.executeQuery()){r.next();check(r.getInt(1)==0,"second run finds nothing");}
            try(var c=runtime.getConnection();var st=c.createStatement()){st.execute("UPDATE native_cop_answers SET name='X'");throw new AssertionError("runtime wrote answers");}
            catch(java.sql.SQLException denied){check("42501".equals(denied.getSQLState()),denied.toString());}
        }finally{
            execute("UPDATE ipn_settings SET value=2592000 WHERE key='name_enquiry_retention_seconds'");
            execute("DELETE FROM native_request_limits WHERE participant IN ('BANK-A','BANK-B')");
        }
        System.out.println("PASS: expired name enquiries erased (name, account number, signed bodies); audit trail kept; tables stay append-only otherwise");
    }
    private UUID lookupIdFor(UUID request)throws Exception{
        try(var c=owner.getConnection();var p=c.prepareStatement("SELECT lookup_id FROM native_cop_queries WHERE request_id=?")){
            p.setObject(1,request);try(var r=p.executeQuery()){check(r.next(),"lookup exists");return r.getObject(1,UUID.class);}
        }
    }
    private static String channel(java.sql.Connection c,String actor)throws java.sql.SQLException{
        try(var p=c.prepareStatement("SELECT gateway_notify_channel(?)")){p.setString(1,actor);try(var r=p.executeQuery()){r.next();return r.getString(1);}}
    }
    private static java.net.http.HttpResponse<String> send(java.net.http.HttpClient c,java.net.http.HttpRequest r){
        try{return c.send(r,java.net.http.HttpResponse.BodyHandlers.ofString());}catch(Exception e){throw new IllegalStateException(e);}
    }
    /** A customer credit must match a recent FOUND answer for that exact account from the receiving bank. */
    private void nameBinding()throws Exception{
        String row="INSERT INTO customer_payment_observations SELECT gen_random_uuid(),'BANK-A',?,sha256(secret||sha256(convert_to('BANK-A:LOCAL:PAYER','UTF8'))),"
            +"sha256(secret||sha256(convert_to(?,'UTF8'))),1,clock_timestamp(),'DIGITAL',NULL,NULL,NULL FROM customer_token_secret";
        try(var c=owner.getConnection()){
            c.setAutoCommit(false);
            try{
                try(var st=c.createStatement()){st.execute("UPDATE ipn_settings SET value=1 WHERE key='name_confirmation_required'");}
                check(bindingState(c,row,"BANK-B","BANK-B:LOCAL:1234567890")==null,"credit to the confirmed account allowed");
                check("P4001".equals(bindingState(c,row,"BANK-B","BANK-B:LOCAL:1234567899")),"credit to an unconfirmed account refused");
                check("P4001".equals(bindingState(c,row,"BANK-C","BANK-C:LOCAL:1234567890")),"confirmation does not carry to another institution");
                // A confirmation older than name_confirmation_window_seconds no longer backs a payment.
                check("P4001".equals(bindingState(c,row.replace("clock_timestamp(),'DIGITAL'","clock_timestamp()+interval '2 hours','DIGITAL'"),"BANK-B","BANK-B:LOCAL:1234567890")),"stale confirmation refused");
            }finally{c.rollback();c.setAutoCommit(true);}
        }
        System.out.println("PASS: name enquiry directory, name-only answers and payment binding to the confirmed account");
    }
    private static String bindingState(java.sql.Connection c,String sql,String receiver,String payee)throws Exception{
        try(var st=c.createStatement()){st.execute("SAVEPOINT b");}
        try(var p=c.prepareStatement(sql)){p.setString(1,receiver);p.setString(2,payee);p.execute();
            try(var st=c.createStatement()){st.execute("RELEASE SAVEPOINT b");}return null;}
        catch(java.sql.SQLException e){try(var st=c.createStatement()){st.execute("ROLLBACK TO SAVEPOINT b");}return e.getSQLState();}
    }
    private record Signed(HybridVerifier.Message m,byte[] pq,byte[] ec) {}
    public static void main(String[] args)throws Exception{
        Path dir=Files.createTempDirectory("ipn-ingress-test");
        try{new IngressChecks().run(dir);}
        finally{try(var paths=Files.walk(dir)){
            for(Path p:paths.sorted(java.util.Comparator.reverseOrder()).toList())Files.deleteIfExists(p);
        }}
    }
    private void run(Path dir)throws Exception{
        generate(dir,"server","SAN=DNS:localhost,IP:127.0.0.1","EKU=serverAuth");
        generate(dir,"a","SAN=URI:urn:elepay:participant:BANK-A","EKU=clientAuth");
        generate(dir,"b","SAN=URI:urn:elepay:participant:BANK-B","EKU=clientAuth");
        generate(dir,"foreign","SAN=URI:urn:elepay:participant:BANK-A","EKU=clientAuth");
        generate(dir,"unregistered","SAN=URI:urn:elepay:participant:BANK-A","EKU=clientAuth");   // trusted by TLS, not registered
        trust(dir,"server-trust","a","b","unregistered");
        trust(dir,"client-trust","server");
        Signing a=signing(),b=signing();
        register("BANK-A",certificate(dir,"a"),a);
        register("BANK-B",certificate(dir,"b"),b);
        SSLContext server=context(dir,"server","server-trust");
        SSLContext clientA=context(dir,"a","client-trust"),clientB=context(dir,"b","client-trust");
        SSLContext foreign=context(dir,"foreign","client-trust"),anonymous=context(dir,null,"client-trust");
        var dbA=gatewayLogin("test_gateway_a","BANK-A");
        var dbB=gatewayLogin("test_gateway_b","BANK-B");
        isolationChecks(dbA,dbB);
        nativeHttps(server,clientA,clientB,a,b,dbA,dbB,context(dir,"unregistered","client-trust"),certificate(dir,"unregistered"));
        try(var gateA=new ParticipantIngress(server,"BANK-A",new ParticipantAuthenticator(dbA),0,1,1,100);
            var gateB=new ParticipantIngress(server,"BANK-B",new ParticipantAuthenticator(dbB),0,1,1,100)){
            Signed first=signed("BANK-A",a);
            check(send(clientA,gateA.port(),first)==1,"TLS admission");
            check(send(clientA,gateA.port(),first)==0,"replay");
            check(count(first.m().requestId())==1,"durable exact inbox");
            Signed unsupported=command("BANK-A",a,"iso8583.reserve","synthetic");
            check(send(clientA,gateA.port(),unsupported)==0,"retired protocol rejected at signed admission");
            check(claimCount(unsupported.m().requestId())==0,"retired protocol never enters inbox");
            check(denied(clientB,gateA.port(),signed("BANK-B",b)),"wrong participant certificate");
            check(denied(foreign,gateA.port(),signed("BANK-A",a)),"untrusted certificate");
            check(denied(anonymous,gateA.port(),signed("BANK-A",a)),"missing certificate");
            System.out.println("PASS: real TLS 1.3 mutual authentication and durable inbox");
            // Occupy A's single worker with an incomplete handshake. B has separate capacity.
            try(var slow=new java.net.Socket(InetAddress.getLoopbackAddress(),gateA.port())){
                check(slow.isConnected(),"slow connection");
                check(send(clientB,gateB.port(),signed("BANK-B",b))==1,"B unaffected by A slow client");
            }
            System.out.println("PASS: separate participant listeners and bounded worker pools");
            // V037: a slow-drip client is cut off at the absolute connection deadline and frees A's only worker.
            try(var drip=(SSLSocket)clientA.getSocketFactory().createSocket(InetAddress.getLoopbackAddress(),gateA.port())){
                drip.setEnabledProtocols(new String[]{"TLSv1.3"});drip.startHandshake();
                var dripOut=drip.getOutputStream();dripOut.write(new byte[]{0,0,0,32});dripOut.flush();
                var dripper=Thread.ofPlatform().start(()->{
                    try{for(int i=0;i<12;i++){Thread.sleep(1500);dripOut.write('A');dripOut.flush();}}catch(Exception closed){/* cut off */}
                });
                Thread.sleep(ParticipantIngress.connectionDeadlineMs()+1500);
                check(send(clientA,gateA.port(),signed("BANK-A",a))==1,"worker freed after the absolute deadline");
                dripper.interrupt();
            }
            // An out-of-range timestamp is refused without disturbing the listener.
            check(sendWithEpoch(clientA,gateA.port(),signed("BANK-A",a),Long.MAX_VALUE)!=1,"out-of-range timestamp refused");
            check(send(clientA,gateA.port(),signed("BANK-A",a))==1,"listener healthy after malformed timestamp");
            System.out.println("PASS: absolute connection deadline and malformed timestamp fail closed");
            // Database failure must roll back both the claim and the body.
            Signed broken=signed("BANK-B",b);
            execute("CREATE FUNCTION fixture_inbox_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture'; END; $$");
            execute("CREATE TRIGGER fixture_inbox_failure BEFORE INSERT ON ingress_inbox FOR EACH ROW EXECUTE FUNCTION fixture_inbox_failure()");
            try{
                check(denied(clientB,gateB.port(),broken),"failed inbox not acknowledged");
                check(claimCount(broken.m().requestId())==0,"claim rolled back");
            }finally{
                execute("DROP TRIGGER fixture_inbox_failure ON ingress_inbox");
                execute("DROP FUNCTION fixture_inbox_failure()");
            }
            check(send(clientB,gateB.port(),broken)==1,"retry after atomic rollback");
            System.out.println("PASS: replay claim and inbox commit or roll back together");
        }
    }
    private PGSimpleDataSource gatewayLogin(String login,String actor)throws Exception{
        // Disposable roles only; production credentials are supplied by the deployment secret manager.
        if(!login.matches("test_gateway_[ab]"))throw new IllegalArgumentException("fixture");
        execute("CREATE ROLE "+login+" LOGIN IN ROLE ipn_gateway NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 6 PASSWORD 'disposable-gateway-test-password'");
        // Other suites' fixtures (TestMandates) may hold the participant's single active login: retire it.
        try(var c=owner.getConnection();var p=c.prepareStatement("UPDATE gateway_principals SET disabled_at=clock_timestamp() WHERE participant=? AND disabled_at IS NULL")){
            p.setString(1,actor);p.executeUpdate();
        }
        try(var c=owner.getConnection();var p=c.prepareStatement("INSERT INTO gateway_principals VALUES(?::name,?)")){
            p.setString(1,login);p.setString(2,actor);p.executeUpdate();
        }
        var db=new PGSimpleDataSource();db.setURL(owner.getURL());db.setUser(login);
        db.setPassword("disposable-gateway-test-password");db.setConnectTimeout(5);db.setSocketTimeout(10);
        return db;
    }
    private void isolationChecks(PGSimpleDataSource dbA,PGSimpleDataSource dbB)throws Exception{
        GatewayIsolation.check(dbA,"BANK-A");GatewayIsolation.check(dbB,"BANK-B");
        // V036: a login with fewer connections than the gateway's workers is refused at startup.
        GatewayIsolation.check(dbA,"BANK-A",6);
        try{GatewayIsolation.check(dbA,"BANK-A",7);throw new AssertionError("undersized gateway login boot");}
        catch(IllegalStateException expected){/* refused */}
        try{GatewayIsolation.check(dbA,"BANK-B");throw new AssertionError("foreign gateway boot");}
        catch(IllegalStateException expected){/* fail closed */}
        try{GatewayIsolation.check(runtime,"BANK-A");throw new AssertionError("core gateway boot");}
        catch(IllegalStateException expected){/* fail closed */}
        UUID id=UUID.randomUUID();
        try(var c=dbA.getConnection();var st=c.createStatement()){
            st.execute("SET ipn.participant='BANK-B'");
            for(String query:List.of(
                "SELECT * FROM journal","SELECT * FROM positions","SELECT * FROM participant_certificates",
                "SELECT * FROM participant_signing_keys","SELECT * FROM ingress_inbox","SELECT * FROM gateway_principals",
                "SELECT * FROM iso_processing_results","SELECT * FROM participant_event","SELECT * FROM native_cop_answers",
                "UPDATE positions SET available=available","SET ROLE ipn_app","CREATE TABLE public.gateway_escape(id int)",
                "SELECT * FROM native_locked_dispatch('BANK-A','"+id+"')",
                "SELECT claim_native_dispatch('BANK-A')",
                "SELECT * FROM gateway_status('BANK-B','"+id+"')",
                "SELECT * FROM gateway_events('BANK-B',0)",
                "SELECT * FROM gateway_delivery('BANK-B','"+id+"')",
                "SELECT * FROM gateway_cop_status('BANK-B','"+id+"')",
                "SELECT * FROM gateway_cop_pending('BANK-B')",
                "SELECT * FROM gateway_liquidity('BANK-B')",
                "SELECT gateway_directory('BANK-B','BANK-C')",
                "SELECT * FROM gateway_credentials('BANK-B','tls-test','"+"0".repeat(64)+"')",
                "SELECT gateway_claim('BANK-B','"+id+"','tls-test','"+"0".repeat(64)+"','pacs.008',decode('00','hex'),now()::text,now(),decode('00','hex'),decode('00','hex'),decode('00','hex'))")){
                try{st.execute(query);throw new AssertionError("gateway privilege escape: "+query);}
                catch(java.sql.SQLException denied){check("42501".equals(denied.getSQLState()),denied.toString());}
            }
            try(var rows=st.executeQuery("SELECT gateway_bound_actor()")){rows.next();check("BANK-A".equals(rows.getString(1)),"database identity cannot be overridden");}
            try(var rows=st.executeQuery("SELECT * FROM gateway_liquidity('BANK-A')")){check(rows.next(),"own balance readable");}
        }
        // Exhaust A's database login connection budget, then verify B still has capacity.
        var occupied=new ArrayList<java.sql.Connection>();
        try{
            for(int i=0;i<6;i++)occupied.add(dbA.getConnection());
            try(var excess=dbA.getConnection()){throw new AssertionError("connection limit exceeded: "+excess);}
            catch(java.sql.SQLException denied){check("53300".equals(denied.getSQLState()),denied.toString());}
            GatewayIsolation.check(dbB,"BANK-B");
        }finally{for(var connection:occupied)connection.close();}
        System.out.println("PASS: separate participant SQL identities, cross-bank denial, no ledger access, independent login connection budgets");
    }
    private void nativeHttps(SSLContext server,SSLContext clientA,SSLContext clientB,Signing a,Signing b,PGSimpleDataSource dbA,PGSimpleDataSource dbB,
                             SSLContext unregisteredContext,X509Certificate unregisteredCert)throws Exception{
        Signing outbound=signing(),outboundB=signing();
        registerResponse("BANK-A","test_gateway_a","switch-test",outbound);
        registerResponse("BANK-B","test_gateway_b","switch-test",outboundB);
        var responseSigner=new NativeResponseSigner(dbA,"BANK-A","switch-test",ResponseSigningBackend.software(outbound.pq().getPrivate(),outbound.ec().getPrivate()));
        var responseSignerB=new NativeResponseSigner(dbB,"BANK-B","switch-test",ResponseSigningBackend.software(outboundB.pq().getPrivate(),outboundB.ec().getPrivate()));
        for(String actor:List.of("BANK-A","BANK-B")){
            try{registerResponse(actor,actor.equals("BANK-A")?"test_gateway_a":"test_gateway_b","reused",outbound);throw new AssertionError("reused outbound key");}
            catch(java.sql.SQLException denied){check("23505".equals(denied.getSQLState()),denied.toString());}
        }
        try{registerResponse("BANK-A","test_gateway_a","ingress-reuse",a);throw new AssertionError("ingress key reused");}
        catch(java.sql.SQLException denied){check("23505".equals(denied.getSQLState()),denied.toString());}
        try{registerResponse("BANK-A","test_gateway_b","wrong-binding",signing());throw new AssertionError("foreign key binding");}
        catch(java.sql.SQLException denied){check("23514".equals(denied.getSQLState()),denied.toString());}
        try(var c=dbA.getConnection();var st=c.createStatement()){
            try{st.execute("SELECT * FROM gateway_response_key('BANK-B','switch-test')");throw new AssertionError("foreign response registry");}
            catch(java.sql.SQLException denied){check("42501".equals(denied.getSQLState()),denied.toString());}
        }
        var failureBackend=new ResponseSigningBackend(){
            public byte[] signPq(byte[] input)throws java.security.GeneralSecurityException{throw new java.security.GeneralSecurityException("test token offline");}
            public byte[] signEc(byte[] input){throw new AssertionError("must not fall back");}
        };
        try{new NativeResponseSigner(dbA,"BANK-A","switch-test",failureBackend);throw new AssertionError("unavailable token accepted");}
        catch(java.security.GeneralSecurityException expected){/* fail closed */}
        try{new NativeResponseSigner(dbA,"BANK-A","switch-test",ResponseSigningBackend.software(outboundB.pq().getPrivate(),outboundB.ec().getPrivate()));throw new AssertionError("wrong private keys");}
        catch(java.security.GeneralSecurityException expected){/* fail closed */}
        try{responseSigner.sign(command("BANK-B",b,"ipn.liquidity","0").m(),200,new byte[]{1});throw new AssertionError("foreign response signer");}
        catch(java.security.GeneralSecurityException expected){/* fail closed */}
        try(var wakeA=new com.elepay.ipn.kernel.DatabaseWakeups("test-a",dbA,c->channel(c,"BANK-A"));
            var wakeB=new com.elepay.ipn.kernel.DatabaseWakeups("test-b",dbB,c->channel(c,"BANK-B"));
            var gateway=new NativeParticipantGateway(server,"BANK-A",new ParticipantAuthenticator(dbA),new NativeParticipantApi(dbA,wakeA,1),responseSigner,0,2,8);
            var gatewayB=new NativeParticipantGateway(server,"BANK-B",new ParticipantAuthenticator(dbB),new NativeParticipantApi(dbB,wakeB,1),responseSignerB,0,2,8);
            var client=java.net.http.HttpClient.newBuilder().sslContext(clientA).version(java.net.http.HttpClient.Version.HTTP_1_1)
                .connectTimeout(java.time.Duration.ofSeconds(5)).build();
            var wrong=java.net.http.HttpClient.newBuilder().sslContext(clientB).version(java.net.http.HttpClient.Version.HTTP_1_1)
                .connectTimeout(java.time.Duration.ofSeconds(5)).build()){
            Signed submit=signed("BANK-A",a);
            var accepted=client.send(http(gateway.port(),"/v1/messages",submit),java.net.http.HttpResponse.BodyHandlers.ofString());
            check(accepted.statusCode()==202&&accepted.body().contains(submit.m().requestId().toString()),"HTTPS durable admission");
            verifyReply(outbound,submit,accepted);
            Signed retired=command("BANK-A",a,"iso8583.reserve","synthetic");
            check(client.send(http(gateway.port(),"/v1/messages",retired),java.net.http.HttpResponse.BodyHandlers.ofString()).statusCode()==400,"retired protocol rejected on HTTPS");
            check(claimCount(retired.m().requestId())==0,"retired HTTPS request not admitted");
            var recovered=client.send(http(gateway.port(),"/v1/messages",submit),java.net.http.HttpResponse.BodyHandlers.ofString());
            check(recovered.statusCode()==202&&recovered.body().equals(accepted.body()),"exact native retry recovers original admission receipt");
            verifyReply(outbound,submit,recovered);
            check(claimCount(submit.m().requestId())==1,"retry did not claim twice");
            var changed=new HybridVerifier.Message(submit.m().participant(),submit.m().keyId(),submit.m().operation(),submit.m().requestId(),submit.m().timestamp(),"different instruction".getBytes(StandardCharsets.UTF_8));
            var conflicting=new Signed(changed,sign("ML-DSA-65",a.pq(),changed),sign("SHA256withECDSA",a.ec(),changed));
            check(client.send(http(gateway.port(),"/v1/messages",conflicting),java.net.http.HttpResponse.BodyHandlers.ofString()).statusCode()==403,"different signed input cannot reuse request ID");
            var valid=IsoChecks.receiptRetryCredit("tls-test");
            var validSigned=new Signed(valid,sign("ML-DSA-65",a.pq(),valid),sign("SHA256withECDSA",a.ec(),valid));
            var httpRequest=http(gateway.port(),"/v1/messages",validSigned);
            var firstCall=client.sendAsync(httpRequest,java.net.http.HttpResponse.BodyHandlers.ofString());
            var secondCall=client.sendAsync(httpRequest,java.net.http.HttpResponse.BodyHandlers.ofString());
            var firstReceipt=firstCall.get(15,java.util.concurrent.TimeUnit.SECONDS);
            var secondReceipt=secondCall.get(15,java.util.concurrent.TimeUnit.SECONDS);
            check(firstReceipt.statusCode()==202&&secondReceipt.statusCode()==202,"concurrent exact native retries return admission receipts");
            verifyReply(outbound,validSigned,firstReceipt);verifyReply(outbound,validSigned,secondReceipt);
            check(claimCount(valid.requestId())==1,"one durable claim for concurrent retries");
            check(query("SELECT count(*) FROM debit_mandates WHERE request_id=?",valid.requestId())==1,"one debit mandate for concurrent retries");
            check(query("SELECT count(*) FROM transfers WHERE source_request=?",valid.requestId())==0,"admission is not settlement");
            Signed foreign=signed("BANK-B",b);
            check(wrong.send(http(gateway.port(),"/v1/messages",foreign),java.net.http.HttpResponse.BodyHandlers.ofString()).statusCode()==403,"HTTPS wrong participant");
            // V049: a certificate the TLS layer trusts, naming BANK-A, but not registered to BANK-A, is refused right after
            // the handshake. A request with no IPN headers at all gets 403, not 400: nothing was parsed.
            try(var unregistered=java.net.http.HttpClient.newBuilder().sslContext(unregisteredContext).version(java.net.http.HttpClient.Version.HTTP_1_1)
                    .connectTimeout(java.time.Duration.ofSeconds(5)).build()){
                var bare=java.net.http.HttpRequest.newBuilder(java.net.URI.create("https://localhost:"+gateway.port()+"/v1/messages"))
                    .timeout(java.time.Duration.ofSeconds(8)).POST(java.net.http.HttpRequest.BodyPublishers.ofString("x")).build();
                check(unregistered.send(bare,java.net.http.HttpResponse.BodyHandlers.ofString()).statusCode()==403,"unregistered certificate refused before the request is parsed");
                check(client.send(bare,java.net.http.HttpResponse.BodyHandlers.ofString()).statusCode()==400,"registered certificate reaches request parsing");
                Signed viaUnregistered=signed("BANK-A",a);
                check(unregistered.send(http(gateway.port(),"/v1/messages",viaUnregistered),java.net.http.HttpResponse.BodyHandlers.ofString()).statusCode()==403
                    &&claimCount(viaUnregistered.m().requestId())==0,"validly signed message over an unregistered certificate is not admitted");
                String fp=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(unregisteredCert.getEncoded()));
                try(var c=owner.getConnection();var p=c.prepareStatement("INSERT INTO participant_certificates(fingerprint,participant,valid_from,valid_until) VALUES(?,'BANK-A',now()-interval '1 hour',now()+interval '1 hour')")){
                    p.setString(1,fp);p.executeUpdate();}
                Signed registeredNow=signed("BANK-A",a);
                check(unregistered.send(http(gateway.port(),"/v1/messages",registeredNow),java.net.http.HttpResponse.BodyHandlers.ofString()).statusCode()==202,"same certificate admitted once registered");
                try(var c=owner.getConnection();var p=c.prepareStatement("UPDATE participant_certificates SET revoked_at=now() WHERE fingerprint=?")){p.setString(1,fp);p.executeUpdate();}
                check(unregistered.send(bare,java.net.http.HttpResponse.BodyHandlers.ofString()).statusCode()==403,"revoked certificate refused before the request is parsed");
            }
            try(var c=dbA.getConnection();var st=c.createStatement()){
                try{st.execute("SELECT gateway_certificate_active('BANK-B',repeat('a',64))");throw new AssertionError("foreign certificate registry");}
                catch(java.sql.SQLException denied){check("42501".equals(denied.getSQLState()),denied.toString());}
            }
            var m=new HybridVerifier.Message("BANK-A","tls-test","ipn.directory",UUID.randomUUID(),Instant.now(),"BANK-B".getBytes(StandardCharsets.US_ASCII));
            var read=new Signed(m,sign("ML-DSA-65",a.pq(),m),sign("SHA256withECDSA",a.ec(),m));
            check(client.send(http(gateway.port(),"/v1/messages",read),java.net.http.HttpResponse.BodyHandlers.ofString()).statusCode()==400,"path operation binding");
            var directory=client.send(http(gateway.port(),"/v1/participants/resolve",read),java.net.http.HttpResponse.BodyHandlers.ofString());
            check(directory.statusCode()==200&&directory.body().contains("\"available\":true"),"signed HTTPS directory");
            verifyReply(outbound,read,directory);
            check(client.send(http(gateway.port(),"/v1/participants/resolve",read),java.net.http.HttpResponse.BodyHandlers.ofString()).statusCode()==403,"non-native replay still denied");
            var lookup=command("BANK-A",a,"ipn.cop.request","BANK-B|1234567890");
            var requested=client.send(http(gateway.port(),"/v1/cop/request",lookup),java.net.http.HttpResponse.BodyHandlers.ofString());
            check(requested.statusCode()==202&&requested.body().contains("QUEUED"),"queued payee lookup: "+requested.statusCode()+" "+requested.body());
            var cop=new VerifiedCopDispatch(runtime);
            check(cop.runOnce("BANK-A"),"independent lookup verification");
            verifyReply(outbound,lookup,requested);
            var pending=command("BANK-B",b,"ipn.cop.pending","0");
            var inbox=wrong.send(http(gatewayB.port(),"/v1/cop/pending",pending),java.net.http.HttpResponse.BodyHandlers.ofString());
            check(inbox.statusCode()==200&&inbox.body().contains("1234567890"),"receiver lookup queue");
            verifyReply(outboundB,pending,inbox);
            UUID lookupId;
            try(var c=owner.getConnection();var p=c.prepareStatement("SELECT lookup_id FROM native_cop_queries WHERE requester='BANK-A' AND request_id=?")){
                p.setObject(1,lookup.m().requestId());try(var result=p.executeQuery()){result.next();lookupId=result.getObject(1,UUID.class);}
            }
            var wrongAnswer=command("BANK-A",a,"ipn.cop.answer",lookupId+"|NOT_FOUND|-");
            check(client.send(http(gateway.port(),"/v1/cop/answer",wrongAnswer),java.net.http.HttpResponse.BodyHandlers.ofString()).statusCode()==202,"foreign answer queued");
            check(cop.runOnce("BANK-A"),"foreign answer processed");
            check(copOutcome("BANK-A",wrongAnswer.m().requestId()).equals("DENIED"),"foreign lookup answer denied");
            var answer=command("BANK-B",b,"ipn.cop.answer",lookupId+"|FOUND|"+java.util.Base64.getEncoder().encodeToString("Synthetic Customer".getBytes(StandardCharsets.UTF_8)));
            check(wrong.send(http(gatewayB.port(),"/v1/cop/answer",answer),java.net.http.HttpResponse.BodyHandlers.ofString()).statusCode()==202,"payee answer queued");
            check(cop.runOnce("BANK-B"),"independent answer verification");
            check(copOutcome("BANK-B",answer.m().requestId()).equals("ACCEPTED"),"payee answered by owning participant");
            var checkStatus=command("BANK-A",a,"ipn.cop.status",lookup.m().requestId().toString());
            var status=client.send(http(gateway.port(),"/v1/cop/status",checkStatus),java.net.http.HttpResponse.BodyHandlers.ofString());
            check(status.statusCode()==200&&status.body().contains("Synthetic Customer"),"requester receives payee name");
            verifyReply(outbound,checkStatus,status);
            var foreignRead=command("BANK-B",b,"ipn.cop.status",lookup.m().requestId().toString());
            check(wrong.send(http(gatewayB.port(),"/v1/cop/status",foreignRead),java.net.http.HttpResponse.BodyHandlers.ofString()).statusCode()==404,"name not visible to foreign requester");
            var conflict=command("BANK-B",b,"ipn.cop.answer",lookupId+"|NOT_FOUND|-");
            check(wrong.send(http(gatewayB.port(),"/v1/cop/answer",conflict),java.net.http.HttpResponse.BodyHandlers.ofString()).statusCode()==202,"conflicting answer queued");
            check(cop.runOnce("BANK-B"),"conflicting answer processed");
            check(copOutcome("BANK-B",conflict.m().requestId()).equals("DENIED"),"immutable answer");
            check(!status.body().contains("Status")&&status.body().contains("\"institution\":\"Synthetic Bank B\"")
                &&status.body().contains("\"answeredAt\":\"20"),"name enquiry returns the name and institution only");
            var list=command("BANK-A",a,"ipn.directory.list","0");
            var listed=client.send(http(gateway.port(),"/v1/participants",list),java.net.http.HttpResponse.BodyHandlers.ofString());
            check(listed.statusCode()==200&&listed.body().contains("{\"id\":\"BANK-B\",\"name\":\"Synthetic Bank B\",\"type\":\"BANK\"}")
                &&listed.body().contains("\"type\":\"MOBILE_MONEY\"")&&!listed.body().contains("\"BANK-A\""),"receiving bank and wallet directory");
            verifyReply(outbound,list,listed);
            portalTransport(gateway.port(),gatewayB.port(),clientA,clientB,a,b,outbound,outboundB,submit.m().requestId());
            var withStatus=command("BANK-B",b,"ipn.cop.answer",lookupId+"|FOUND|"+java.util.Base64.getEncoder().encodeToString("Synthetic Customer".getBytes(StandardCharsets.UTF_8))+"|ACTIVE");
            check(wrong.send(http(gatewayB.port(),"/v1/cop/answer",withStatus),java.net.http.HttpResponse.BodyHandlers.ofString()).statusCode()==400,"answers carry the name only, no account status");
            nameBinding();
            // Push: bank B's core waits on /v1/cop/pending; the lookup reaches it as soon as clearing creates it.
            var waitPending=command("BANK-B",b,"ipn.cop.pending","10");
            var pendingCall=java.util.concurrent.CompletableFuture.supplyAsync(()->send(wrong,http(gatewayB.port(),"/v1/cop/pending",waitPending)));
            Thread.sleep(300);
            check(!pendingCall.isDone(),"empty pending call waits for a push");
            var pushed=command("BANK-A",a,"ipn.cop.request","BANK-B|1234567893");
            check(client.send(http(gateway.port(),"/v1/cop/request",pushed),java.net.http.HttpResponse.BodyHandlers.ofString()).statusCode()==202,"pushed lookup queued");
            long pushStart=System.nanoTime();
            check(cop.runOnce("BANK-A"),"pushed lookup verified");
            var woke=pendingCall.get(5,java.util.concurrent.TimeUnit.SECONDS);
            long pushMs=(System.nanoTime()-pushStart)/1_000_000;
            check(woke.statusCode()==200&&woke.body().contains("1234567893")&&pushMs<2000,"lookup pushed to the waiting receiver in "+pushMs+" ms: "+woke.body());
            verifyReply(outboundB,waitPending,woke);
            // Push the other way: bank A waits on /v1/cop/status; B's answer wakes it.
            UUID pushedId=lookupIdFor(pushed.m().requestId());
            var waitStatus=command("BANK-A",a,"ipn.cop.status",pushed.m().requestId()+"|10");
            var statusCall=java.util.concurrent.CompletableFuture.supplyAsync(()->send(client,http(gateway.port(),"/v1/cop/status",waitStatus)));
            Thread.sleep(300);
            check(!statusCall.isDone(),"unanswered status call waits for a push");
            var pushedAnswer=command("BANK-B",b,"ipn.cop.answer",pushedId+"|FOUND|"+java.util.Base64.getEncoder().encodeToString("Pushed Customer".getBytes(StandardCharsets.UTF_8)));
            check(wrong.send(http(gatewayB.port(),"/v1/cop/answer",pushedAnswer),java.net.http.HttpResponse.BodyHandlers.ofString()).statusCode()==202,"pushed answer queued");
            pushStart=System.nanoTime();
            check(cop.runOnce("BANK-B"),"pushed answer verified");
            var answered=statusCall.get(5,java.util.concurrent.TimeUnit.SECONDS);
            pushMs=(System.nanoTime()-pushStart)/1_000_000;
            check(answered.statusCode()==200&&answered.body().contains("Pushed Customer")&&pushMs<2000,"name pushed to the waiting sender in "+pushMs+" ms");
            System.out.println("PASS: name enquiry pushed both ways to waiting gateway calls (private notification channels)");
            // A connection that never finishes its request is closed at GATEWAY_REQUEST_DEADLINE_SECONDS, TLS handshake included.
            long stallStart=System.nanoTime();
            try(var stall=new java.net.Socket(java.net.InetAddress.getLoopbackAddress(),gateway.port())){
                stall.setSoTimeout((int)((com.elepay.ipn.kernel.Settings.get(com.elepay.ipn.kernel.Settings.Key.GATEWAY_REQUEST_DEADLINE_SECONDS)+15)*1000));
                stall.getOutputStream().write(new byte[]{0x16,0x03,0x01});      // the first bytes of a TLS hello, then nothing
                int r;    // the server may send a TLS alert before closing; read through to end of stream
                try{var in=stall.getInputStream();do{r=in.read();}while(r!=-1);}catch(java.net.SocketException reset){r=-1;}
                long stalled=(System.nanoTime()-stallStart)/1_000_000;
                check(r==-1&&stalled<=(com.elepay.ipn.kernel.Settings.get(com.elepay.ipn.kernel.Settings.Key.GATEWAY_REQUEST_DEADLINE_SECONDS)+12)*1000,
                    "stalled connection closed by the gateway after "+stalled+" ms (read "+r+")");
                System.out.println("PASS: a stalled bank connection is closed after "+stalled+" ms (request deadline)");
            }
            // Simulate a compromised gateway SQL login submitting forged signature evidence.
            UUID forged=UUID.randomUUID();String cert;
            try(var c=owner.getConnection();var st=c.createStatement();var rows=st.executeQuery("SELECT fingerprint FROM participant_certificates WHERE participant='BANK-A' AND revoked_at IS NULL ORDER BY valid_from DESC LIMIT 1")){
                rows.next();cert=rows.getString(1);
            }
            try(var c=dbA.getConnection();var p=c.prepareStatement("SELECT gateway_claim('BANK-A',?,'tls-test',?,'ipn.cop.request',decode(repeat('00',32),'hex'),clock_timestamp()::text,clock_timestamp(),convert_to('BANK-B|1234567899','UTF8'),decode(repeat('00',3309),'hex'),decode(repeat('00',8),'hex'))")){
                p.setObject(1,forged);p.setString(2,cert);try(var rows=p.executeQuery()){rows.next();check(rows.getBoolean(1),"forged gateway evidence queued");}
            }
            check(cop.runOnce("BANK-A"),"forged lookup independently inspected");
            check(copOutcome("BANK-A",forged).equals("DENIED"),"forged lookup denied");
            try(var c=owner.getConnection();var p=c.prepareStatement("SELECT count(*) FROM native_cop_queries WHERE request_id=?")){
                p.setObject(1,forged);try(var rows=p.executeQuery()){rows.next();check(rows.getInt(1)==0,"forged lookup no side effect");}
            }
            execute("INSERT INTO native_request_limits VALUES('BANK-A',200,1)");
            try{
                var denied=command("BANK-A",a,"ipn.cop.request","BANK-B|1234567891");
                // Seed the current minute so the test is deterministic across minute rollover.
                execute("INSERT INTO native_request_budget VALUES('BANK-A','COP',floor(extract(epoch FROM clock_timestamp())/60)::bigint,1),('BANK-A','COP',floor(extract(epoch FROM clock_timestamp())/60)::bigint+1,1) ON CONFLICT DO NOTHING");
                check(client.send(http(gateway.port(),"/v1/cop/request",denied),java.net.http.HttpResponse.BodyHandlers.ofString()).statusCode()==429,"database payee rate limit");
                check(claimCount(denied.m().requestId())==0,"quota denial rolls back replay claim");
            }finally{execute("DELETE FROM native_request_limits WHERE participant='BANK-A'");}
            harvesting(client,wrong,gateway.port(),gatewayB.port(),a,b,cop);
            retention();
            var liq=command("BANK-A",a,"ipn.liquidity","0");
            var balances=client.send(http(gateway.port(),"/v1/liquidity",liq),java.net.http.HttpResponse.BodyHandlers.ofString());
            check(balances.statusCode()==200&&balances.body().contains("reserved"),"own liquidity view");
            verifyReply(outbound,liq,balances);
            // Scheduled overlapping rotation; fresh keys are never shared between gateways.
            Signing next=signing();registerResponse("BANK-A","test_gateway_a","switch-next",next);
            var rotated=new NativeResponseSigner(dbA,"BANK-A","switch-next",ResponseSigningBackend.software(next.pq().getPrivate(),next.ec().getPrivate()));
            var proof=rotated.sign(liq.m(),200,new byte[]{1});
            check("switch-next".equals(proof.keyId()),"new configured key");
            check(NativeResponseSigner.verifyBound("BANK-A","switch-next",next.pq().getPublic(),next.ec().getPublic(),
                Instant.now().minusSeconds(60),Instant.now().plusSeconds(60),false,Instant.now(),liq.m(),200,new byte[]{1},proof),"bound rotated key");
            check(!NativeResponseSigner.verifyBound("BANK-A","switch-next",next.pq().getPublic(),next.ec().getPublic(),
                Instant.now().minusSeconds(60),Instant.now().plusSeconds(60),false,Instant.now().plusSeconds(31),liq.m(),200,new byte[]{1},proof),"stale response rejected");
            execute("UPDATE gateway_response_keys SET revoked_at=clock_timestamp() WHERE participant='BANK-A' AND key_id='switch-test'");
            var after=command("BANK-A",a,"ipn.liquidity","0");
            var refused=client.send(http(gateway.port(),"/v1/liquidity",after),java.net.http.HttpResponse.BodyHandlers.ofString());
            check(refused.statusCode()==503&&refused.headers().firstValue("X-IPN-Response-PQ").isEmpty(),"revoked key fails closed");
            var stillHealthy=command("BANK-B",b,"ipn.liquidity","0");
            var healthy=wrong.send(http(gatewayB.port(),"/v1/liquidity",stillHealthy),java.net.http.HttpResponse.BodyHandlers.ofString());
            check(healthy.statusCode()==200,"other participant signing unaffected");
            verifyReply(outboundB,stillHealthy,healthy);
        }
        System.out.println("PASS: native HTTPS mTLS, signed admission, replay, path binding and directory");
    }
    /** Exercise the actual bank-side SDK and portal helper against the existing real mTLS listeners. */
    private static void portalTransport(int portA,int portB,SSLContext tlsA,SSLContext tlsB,
            Signing a,Signing b,Signing outboundA,Signing outboundB,UUID requestA)throws Exception{
        var clock=java.time.Clock.systemUTC();
        var clientA=portalClient(portA,"BANK-A",tlsA,a,outboundA,clock);
        var clientB=portalClient(portB,"BANK-B",tlsB,b,outboundB,clock);
        var portalA=com.elepay.ipn.portal.PortalReads.forClient(clientA,clock);
        var portalB=com.elepay.ipn.portal.PortalReads.forClient(clientB,clock);
        var scopeA=UUID.randomUUID().toString();var scopeB=UUID.randomUUID().toString();
        for(var section:com.elepay.ipn.portal.PortalReads.Read.values()){
            String envelope=portalA.section(section,scopeA,"0");
            check(envelope.contains("\"scope\":\""+scopeA+"\""),"portal session scope preserved");
            String nativeBody=portalBody(envelope);
            String field=switch(section){
                case LIQUIDITY -> "available";
                case EVENTS -> "events";
                case RISK,LIQUIDITY_ALERTS -> "alerts";
                case DIRECTORY -> "participants";
            };
            check(nativeBody.contains("\""+field+"\""),"native portal read: "+section);
            if(section==com.elepay.ipn.portal.PortalReads.Read.DIRECTORY)
                check(nativeBody.contains("\"BANK-B\"")&&!nativeBody.contains("\"BANK-A\""),"native portal directory is participant scoped");
        }
        var status=portalA.inquiry(com.elepay.ipn.portal.PortalReads.Inquiry.REQUEST,scopeA,requestA.toString());
        check(status.contains("\"reference\":\""+requestA+"\"")&&portalBody(status).contains("\"processing\""),"own admitted request visible through native portal client");
        var foreign=portalB.inquiry(com.elepay.ipn.portal.PortalReads.Inquiry.REQUEST,scopeB,requestA.toString());
        check(foreign.contains("\"outcome\":\"absent\"")&&!foreign.contains("nativeBodyBase64"),"foreign request invisible through real gateway");
        var absent=portalA.inquiry(com.elepay.ipn.portal.PortalReads.Inquiry.FINALITY,scopeA,UUID.randomUUID().toString());
        check(absent.contains("\"outcome\":\"absent\""),"missing evidence not reported as settled");
        // Same participant and certificate but wrong pinned response keys: no verified read is returned.
        var wrongTrust=com.elepay.ipn.portal.PortalReads.forClient(portalClient(portA,"BANK-A",tlsA,a,outboundB,clock),clock);
        try{
            wrongTrust.section(com.elepay.ipn.portal.PortalReads.Read.LIQUIDITY,scopeA,"0");
            throw new AssertionError("portal accepted foreign response keys");
        }catch(java.security.GeneralSecurityException expected){/* fail closed */}
        System.out.println("PASS: portal read helper against real mTLS IPN gateways; own reads, foreign request isolation and response key rejection");
        if("1".equals(System.getenv("IPN_TEST_REAL_PORTAL_BROWSER"))) PortalBrowserCheck.run(portalA,requestA);
    }
    private static String portalBody(String envelope){
        String marker="\"nativeBodyBase64\":\"";
        int start=envelope.indexOf(marker);check(start>=0,"native portal envelope");
        start+=marker.length();int end=envelope.indexOf('"',start);check(end>start,"native portal body");
        return new String(java.util.Base64.getDecoder().decode(envelope.substring(start,end)),StandardCharsets.UTF_8);
    }
    private static com.elepay.ipn.proof.ParticipantClient portalClient(int port,String actor,SSLContext tls,
            Signing ingress,Signing outbound,java.time.Clock clock){
        var now=clock.instant();
        var trust=new com.elepay.ipn.proof.ParticipantClient.ResponseKey("switch-test",outbound.pq().getPublic(),outbound.ec().getPublic(),
            now.minusSeconds(300),now.plusSeconds(300),false);
        return new com.elepay.ipn.proof.ParticipantClient(java.net.URI.create("https://localhost:"+port),actor,"tls-test",
            com.elepay.ipn.kernel.SigningDomain.development(),clock,tls,
            new com.elepay.ipn.proof.ParticipantClient.Signer(){
                public byte[] pq(byte[] input)throws java.security.GeneralSecurityException{return signPortal("ML-DSA-65",ingress.pq(),input);}
                public byte[] ec(byte[] input)throws java.security.GeneralSecurityException{return signPortal("SHA256withECDSA",ingress.ec(),input);}
            },id->"switch-test".equals(id)?trust:null,java.time.Duration.ofSeconds(8));
    }
    private static byte[] signPortal(String algorithm,KeyPair key,byte[] input)throws java.security.GeneralSecurityException{
        var s=Signature.getInstance(algorithm);s.initSign(key.getPrivate());s.update(input);return s.sign();
    }
    private static Signed command(String actor,Signing keys,String operation,String body)throws Exception{
        var m=new HybridVerifier.Message(actor,"tls-test",operation,UUID.randomUUID(),Instant.now(),body.getBytes(StandardCharsets.US_ASCII));
        return new Signed(m,sign("ML-DSA-65",keys.pq(),m),sign("SHA256withECDSA",keys.ec(),m));
    }
    private String copOutcome(String actor,UUID id)throws Exception{
        try(var c=owner.getConnection();var p=c.prepareStatement("SELECT outcome FROM verified_cop_receipts WHERE participant=? AND request_id=?")){
            p.setString(1,actor);p.setObject(2,id);try(var r=p.executeQuery()){r.next();return r.getString(1);}
        }
    }
    private void registerResponse(String actor,String login,String id,Signing signing)throws Exception{
        try(var c=owner.getConnection();var p=c.prepareStatement("""
            INSERT INTO gateway_response_keys(participant,login,key_id,ml_dsa,ecdsa,valid_from,valid_until)
            VALUES(?,?::name,?,?,?,now()-interval '1 hour',now()+interval '1 hour')
            """)){
            p.setString(1,actor);p.setString(2,login);p.setString(3,id);p.setBytes(4,signing.pq().getPublic().getEncoded());
            p.setBytes(5,signing.ec().getPublic().getEncoded());p.executeUpdate();
        }
    }
    private static void verifyReply(Signing keys,Signed request,java.net.http.HttpResponse<String> reply)throws Exception{
        var headers=reply.headers();var b64=java.util.Base64.getDecoder();
        var proof=new NativeResponseSigner.Proof(headers.firstValue("X-IPN-Response-Key").orElseThrow(),
            Instant.parse(headers.firstValue("X-IPN-Response-Time").orElseThrow()),
            b64.decode(headers.firstValue("X-IPN-Response-PQ").orElseThrow()),
            b64.decode(headers.firstValue("X-IPN-Response-EC").orElseThrow()));
        var m=request.m();
        byte[] input=NativeResponseSigner.input(m.participant(),m.requestId(),m.operation(),reply.statusCode(),proof.keyId(),proof.time(),reply.body().getBytes(StandardCharsets.UTF_8));
        check(NativeResponseSigner.verify(keys.pq().getPublic(),keys.ec().getPublic(),input,proof),"dual signed reply");
        check(NativeResponseSigner.verifyBound(m.participant(),proof.keyId(),keys.pq().getPublic(),keys.ec().getPublic(),
            Instant.now().minusSeconds(60),Instant.now().plusSeconds(60),false,Instant.now(),m,reply.statusCode(),reply.body().getBytes(StandardCharsets.UTF_8),proof),"trusted bound reply");
        check(!NativeResponseSigner.verifyBound("BANK-C",proof.keyId(),keys.pq().getPublic(),keys.ec().getPublic(),
            Instant.now().minusSeconds(60),Instant.now().plusSeconds(60),false,Instant.now(),m,reply.statusCode(),reply.body().getBytes(StandardCharsets.UTF_8),proof),"foreign response rejected");
        input[input.length-1]^=1;
        check(!NativeResponseSigner.verify(keys.pq().getPublic(),keys.ec().getPublic(),input,proof),"tampered reply rejected");
    }
    private static java.net.http.HttpRequest http(int port,String path,Signed s){
        var m=s.m();var b64=java.util.Base64.getEncoder();
        return java.net.http.HttpRequest.newBuilder(java.net.URI.create("https://localhost:"+port+path))
            .timeout(java.time.Duration.ofSeconds(8)).header("X-IPN-Operation",m.operation())
            .header("X-IPN-Key",m.keyId()).header("X-IPN-Request",m.requestId().toString())
            .header("X-IPN-Time",m.timestamp().toString()).header("X-IPN-PQ",b64.encodeToString(s.pq()))
            .header("X-IPN-EC",b64.encodeToString(s.ec()))
            .POST(java.net.http.HttpRequest.BodyPublishers.ofByteArray(m.body())).build();
    }
    private static void generate(Path dir,String alias,String san,String eku)throws Exception{
        keytool("-genkeypair","-alias",alias,"-keyalg","EC","-groupname","secp256r1",
                "-dname","CN="+alias,"-validity","2","-ext",san,"-ext",eku,"-storetype","PKCS12",
                "-keystore",dir.resolve(alias+".p12").toString(),"-storepass",PASS,"-noprompt");
        keytool("-exportcert","-alias",alias,"-keystore",dir.resolve(alias+".p12").toString(),
                "-storepass",PASS,"-file",dir.resolve(alias+".cer").toString());
    }
    private static void trust(Path dir,String store,String... aliases)throws Exception{
        for(String a:aliases)keytool("-importcert","-alias",a,"-file",dir.resolve(a+".cer").toString(),
                "-keystore",dir.resolve(store+".p12").toString(),"-storetype","PKCS12","-storepass",PASS,"-noprompt");
    }
    private static void keytool(String... args)throws Exception{
        var command=new ArrayList<String>();command.add(Path.of(System.getProperty("java.home"),"bin","keytool").toString());
        command.addAll(Arrays.asList(args));
        Process p=new ProcessBuilder(command).redirectErrorStream(true).start();
        byte[] output=p.getInputStream().readAllBytes();
        if(p.waitFor()!=0)throw new IOException(new String(output,StandardCharsets.UTF_8));
    }
    private static KeyStore store(Path dir,String name)throws Exception{
        var ks=KeyStore.getInstance("PKCS12");
        try(var in=Files.newInputStream(dir.resolve(name+".p12"))){ks.load(in,PASS.toCharArray());}return ks;
    }
    private static X509Certificate certificate(Path dir,String name)throws Exception{return (X509Certificate)store(dir,name).getCertificate(name);}
    private static SSLContext context(Path dir,String identity,String trust)throws Exception{
        javax.net.ssl.KeyManager[] managers=new javax.net.ssl.KeyManager[0];
        if(identity!=null){var km=KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            km.init(store(dir,identity),PASS.toCharArray());managers=km.getKeyManagers();}
        var tm=TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());tm.init(store(dir,trust));
        var c=SSLContext.getInstance("TLSv1.3");c.init(managers,tm.getTrustManagers(),null);return c;
    }
    private static Signing signing()throws Exception{
        var ec=KeyPairGenerator.getInstance("EC");ec.initialize(new ECGenParameterSpec("secp256r1"));
        return new Signing(KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair(),ec.generateKeyPair());
    }
    private void register(String actor,X509Certificate cert,Signing signing)throws Exception{
        String fp=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(cert.getEncoded()));
        try(var c=owner.getConnection();var p=c.prepareStatement("""
            INSERT INTO participant_certificates(fingerprint,participant,valid_from,valid_until)
            VALUES(?,?,now()-interval '1 hour',now()+interval '1 hour')
            """)){p.setString(1,fp);p.setString(2,actor);p.executeUpdate();}
        try(var c=owner.getConnection();var p=c.prepareStatement("""
            INSERT INTO participant_signing_keys(participant,key_id,ml_dsa,ecdsa,valid_from,valid_until)
            VALUES(?,'tls-test',?,?,now()-interval '1 hour',now()+interval '1 hour')
            """)){p.setString(1,actor);p.setBytes(2,signing.pq().getPublic().getEncoded());
            p.setBytes(3,signing.ec().getPublic().getEncoded());p.executeUpdate();}
    }
    private static Signed signed(String actor,Signing signing)throws Exception{
        var m=new HybridVerifier.Message(actor,"tls-test","pacs.008",UUID.randomUUID(),Instant.now(),"synthetic".getBytes(StandardCharsets.UTF_8));
        return new Signed(m,sign("ML-DSA-65",signing.pq(),m),sign("SHA256withECDSA",signing.ec(),m));
    }
    private static byte[] sign(String alg,KeyPair key,HybridVerifier.Message m)throws Exception{
        var s=Signature.getInstance(alg);s.initSign(key.getPrivate());s.update(HybridVerifier.signingInput(m));return s.sign();
    }
    private static void field(DataOutputStream o,byte[] b)throws IOException{o.writeInt(b.length);o.write(b);}
    private static int send(SSLContext context,int port,Signed s)throws Exception{
        try(var socket=(SSLSocket)context.getSocketFactory().createSocket(InetAddress.getLoopbackAddress(),port)){
            socket.setSoTimeout(6000);socket.setEnabledProtocols(new String[]{"TLSv1.3"});
            var params=socket.getSSLParameters();params.setEndpointIdentificationAlgorithm("HTTPS");socket.setSSLParameters(params);
            socket.startHandshake();
            check(socket.getSession().getProtocol().equals("TLSv1.3"),"TLS version");
            var out=new DataOutputStream(socket.getOutputStream());var m=s.m();
            for(String value:List.of(m.participant(),m.keyId(),m.operation()))field(out,value.getBytes(StandardCharsets.US_ASCII));
            out.writeLong(m.requestId().getMostSignificantBits());out.writeLong(m.requestId().getLeastSignificantBits());
            out.writeLong(m.timestamp().getEpochSecond());out.writeInt(m.timestamp().getNano());
            field(out,m.body());field(out,s.pq());field(out,s.ec());out.flush();
            return new DataInputStream(socket.getInputStream()).read();
        }
    }
    private static int sendWithEpoch(SSLContext context,int port,Signed s,long epochSecond)throws Exception{
        try(var socket=(SSLSocket)context.getSocketFactory().createSocket(InetAddress.getLoopbackAddress(),port)){
            socket.setSoTimeout(6000);socket.setEnabledProtocols(new String[]{"TLSv1.3"});socket.startHandshake();
            var out=new DataOutputStream(socket.getOutputStream());var m=s.m();
            for(String value:List.of(m.participant(),m.keyId(),m.operation()))field(out,value.getBytes(StandardCharsets.US_ASCII));
            out.writeLong(m.requestId().getMostSignificantBits());out.writeLong(m.requestId().getLeastSignificantBits());
            out.writeLong(epochSecond);out.writeInt(0);
            field(out,m.body());field(out,s.pq());field(out,s.ec());out.flush();
            return new DataInputStream(socket.getInputStream()).read();
        }catch(IOException closed){return -1;}
    }
    private static boolean denied(SSLContext c,int port,Signed s)throws Exception{
        try{return send(c,port,s)!=1;}catch(IOException expected){return true;}
    }
    private long count(UUID id)throws Exception{return query("SELECT count(*) FROM ingress_inbox WHERE request_id=? AND body=convert_to('synthetic','UTF8')",id);}
    private long claimCount(UUID id)throws Exception{return query("SELECT count(*) FROM authenticated_requests WHERE request_id=?",id);}
    private long query(String sql,UUID id)throws Exception{
        try(var c=owner.getConnection();var p=c.prepareStatement(sql)){p.setObject(1,id);try(var r=p.executeQuery()){r.next();return r.getLong(1);}}
    }
    private long count(String sql)throws Exception{
        try(var c=owner.getConnection();var st=c.createStatement();var r=st.executeQuery(sql)){r.next();return r.getLong(1);}
    }
    private void execute(String sql)throws Exception{try(var c=owner.getConnection();var s=c.createStatement()){s.execute(sql);}}
    private static void check(boolean ok,String message){if(!ok)throw new AssertionError(message);}
}
