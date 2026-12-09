package com.elepay.ipn.verification;

import com.elepay.ipn.kernel.ParticipantProtocol;
import com.elepay.ipn.kernel.ProtocolLimits;
import com.elepay.ipn.kernel.SigningDomain;
import com.elepay.ipn.proof.ParticipantClient;
import com.elepay.ipn.portal.PlatformPayoutClient;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsExchange;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import javax.net.ssl.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import static org.junit.jupiter.api.Assertions.*;
import static com.elepay.ipn.proof.ParticipantClient.Operation.*;

final class PartnerAppClientAdversarialTest {
    private static final String PASS="disposable-partner-secret";
    @TempDir Path tmp;

    @Test void signedClaimOperationsKeepCorrectPathsAndLimits()throws Exception{
        var signerCalls=new AtomicInteger();
        var client=new ParticipantClient(URI.create("https://127.0.0.1"),"BANK-A","demo",SigningDomain.development(),
            Clock.systemUTC(),SSLContext.getDefault(),new ParticipantClient.Signer(){
                public byte[] pq(byte[] message){signerCalls.incrementAndGet();return new byte[]{1};}
                public byte[] ec(byte[] message){signerCalls.incrementAndGet();return new byte[]{2};}
            },key->null,Duration.ofSeconds(1));
        assertEquals("/v1/claims/lookup",CLAIM_LOOKUP.path());
        assertEquals("/v1/claims/redeem",CLAIM_REDEEM.path());
        assertEquals("/v1/claims/credit",CLAIM_CREDIT.path());
        assertEquals("/v1/claims/result",CLAIM_RESULT.path());
        assertEquals("/v1/claims/local-dispatch",CLAIM_LOCAL_DISPATCH.path());
        var lookup=String.join("|",java.util.Collections.nCopies(ProtocolLimits.CLAIM_LOOKUP_FIELDS,"x"))
            +"x".repeat(ProtocolLimits.MAX_COMMAND_BYTES);
        var redeem=String.join("|",java.util.Collections.nCopies(ProtocolLimits.CLAIM_REDEEM_FIELDS,"x"));
        var credit="LOCAL|" + String.join("|",java.util.Collections.nCopies(ProtocolLimits.CLAIM_LOCAL_CREDIT_FIELDS-1,"x"));
        assertEquals("ipn.claim.lookup",client.prepare(CLAIM_LOOKUP,bytes(lookup)).message().operation());
        assertEquals("ipn.claim.redeem",client.prepare(CLAIM_REDEEM,bytes(redeem)).message().operation());
        assertEquals("ipn.claim.credit.submit",client.prepare(CLAIM_CREDIT,bytes(credit)).message().operation());
        assertEquals("ipn.claim.result",client.prepare(CLAIM_RESULT,bytes(UUID.randomUUID().toString())).message().operation());
        assertEquals("ipn.claim.local.dispatch",client.prepare(CLAIM_LOCAL_DISPATCH,bytes(UUID.randomUUID().toString())).message().operation());
        assertEquals(10,signerCalls.get());
        assertThrows(IllegalArgumentException.class,()->client.prepare(CLAIM_LOOKUP,
            bytes(lookup+"x".repeat(ProtocolLimits.MAX_CLAIM_EVIDENCE_BYTES))));
        assertThrows(IllegalArgumentException.class,()->client.prepare(CLAIM_REDEEM,bytes("bad")));
        assertThrows(IllegalArgumentException.class,()->client.prepare(CLAIM_RESULT,bytes("short")));
        assertThrows(IllegalArgumentException.class,()->client.prepare(STATUS,bytes(lookup)));
        assertEquals(10,signerCalls.get(),"invalid claim bodies must not reach the signer");
        assertTrue(ParticipantProtocol.CLAIM_SUBMISSIONS.contains(CLAIM_CREDIT.code()));
    }

    @Test void platformIntakeAndMonitoringUseSeparateRoutesAndCorrelateReceiptsOverMutualTls()throws Exception{
        tlsFiles();
        var server=HttpsServer.create(new InetSocketAddress("127.0.0.1",0),4);
        var ssl=context("server","server-trust");
        server.setHttpsConfigurator(new HttpsConfigurator(ssl){
            @Override public void configure(HttpsParameters p){
                var v=ssl.getDefaultSSLParameters();v.setProtocols(new String[]{"TLSv1.3"});v.setNeedClientAuth(true);p.setSSLParameters(v);
            }
        });
        var calls=new AtomicInteger();
        var last=new AtomicReference<String>();
        var replyCode=new AtomicInteger(202);
        var ref=new PlatformPayoutClient.Reference(UUID.randomUUID(),UUID.randomUUID(),new BigDecimal("60.00"),
            Instant.parse("2099-01-01T00:00:00Z"));
        String correct="{\"claimId\":\""+ref.claimId()+"\",\"amount\":\"60.0000\",\"currency\":\"GHS\","
            +"\"expiresAt\":\"2099-01-01T00:00:00Z\",\"status\":\"PENDING_FUNDING\"}";
        var response=new AtomicReference<>(correct);
        server.createContext("/",raw->{
            try(var request=(HttpsExchange)raw){
                calls.incrementAndGet();
                last.set(request.getSSLSession().getProtocol()+" "+request.getSSLSession().getPeerPrincipal().getName()+" "
                    +request.getRequestMethod()+" "+request.getRequestURI()+" "+request.getRequestHeaders().getFirst("Content-Type")+" "
                    +new String(request.getRequestBody().readNBytes(2049),StandardCharsets.US_ASCII));
                request.getResponseHeaders().set("Content-Type","application/json; charset=utf-8");
                byte[] content=bytes(response.get());
                request.sendResponseHeaders(replyCode.get(),content.length);
                request.getResponseBody().write(content);
            }
        });
        server.start();
        try{
            var trust=context("client","client-trust");
            var origin=URI.create("https://localhost:"+server.getAddress().getPort());
            var intake=PlatformPayoutClient.intake(origin,trust,Duration.ofSeconds(8));
            var monitoring=PlatformPayoutClient.monitoring(origin,trust,Duration.ofSeconds(8));
            var intent=new PlatformPayoutClient.Instruction(ref,"GHA-000000001-0",PlatformPayoutClient.Purpose.CREATOR_EARNINGS,null);
            assertFalse(intent.toString().contains("GHA-"));
            var sent=intake.submit(intent);
            var prefix="TLSv1.3 CN=client POST ";
            assertEquals(prefix+"/v1/payouts text/plain; charset=us-ascii "+ref.claimId()+"\n"+ref.platformReference()
                +"\nGHA-000000001-0\n60.0000\nCREATOR_EARNINGS\n2099-01-01T00:00:00Z\n-",last.get());
            assertEquals(PlatformPayoutClient.Status.PENDING_FUNDING,sent.status());
            assertFalse(sent.status().beneficiaryCreditConfirmed());
            assertThrows(IllegalStateException.class,()->monitoring.submit(intent));
            assertThrows(IllegalStateException.class,()->intake.status(ref));
            assertEquals(1,calls.get());
            replyCode.set(200);response.set(correct.replace("PENDING_FUNDING","INTERBANK_SETTLED"));
            assertFalse(monitoring.status(ref).orElseThrow().status().beneficiaryCreditConfirmed());
            assertEquals(prefix+"/v1/payouts/status text/plain; charset=us-ascii "+ref.platformReference(),last.get());
            response.set(correct.replace("PENDING_FUNDING","BENEFICIARY_CREDIT_ATTESTED"));
            assertTrue(monitoring.status(ref).orElseThrow().status().beneficiaryCreditConfirmed());
            response.set(correct.replace(ref.claimId().toString(),UUID.randomUUID().toString()));
            assertThrows(IOException.class,()->monitoring.status(ref));
            response.set(correct.replace("60.0000","60.0001"));
            assertThrows(IOException.class,()->monitoring.status(ref));
            response.set(correct.replace("2099-01-01","2099-01-02"));
            assertThrows(IOException.class,()->monitoring.status(ref));
            replyCode.set(404);response.set("{\"error\":\"not_found\"}");
            assertTrue(monitoring.status(ref).isEmpty());
            replyCode.set(503);
            assertThrows(IOException.class,()->intake.submit(intent));
            assertEquals(8,calls.get(),"client makes one request per explicit call");
        }finally{server.stop(0);}
    }

    private static byte[] bytes(String value){return value.getBytes(StandardCharsets.US_ASCII);}
    private void tlsFiles()throws Exception{
        keytool("-genkeypair","-alias","server","-dname","CN=localhost","-keyalg","EC","-ext","SAN=DNS:localhost","-keystore","server.p12");
        keytool("-genkeypair","-alias","client","-dname","CN=client","-keyalg","EC","-keystore","client.p12");
        keytool("-exportcert","-alias","server","-file","server.der","-keystore","server.p12");
        keytool("-exportcert","-alias","client","-file","client.der","-keystore","client.p12");
        keytool("-importcert","-noprompt","-alias","server","-file","server.der","-keystore","client-trust.p12");
        keytool("-importcert","-noprompt","-alias","client","-file","client.der","-keystore","server-trust.p12");
    }
    private void keytool(String... args)throws Exception{
        var command=new java.util.ArrayList<String>();
        command.add(Path.of(System.getProperty("java.home"),"bin","keytool").toString());
        command.addAll(java.util.List.of(args));
        command.addAll(java.util.List.of("-storetype","PKCS12","-storepass",PASS));
        var process=new ProcessBuilder(command).directory(tmp.toFile()).redirectErrorStream(true)
            .redirectOutput(ProcessBuilder.Redirect.DISCARD).start();
        if(!process.waitFor(15,TimeUnit.SECONDS)){process.destroyForcibly();fail("keytool timed out");}
        assertEquals(0,process.exitValue(),"disposable TLS fixture");
    }
    private SSLContext context(String key,String trusted)throws Exception{
        var km=KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        km.init(store(key),PASS.toCharArray());
        var tm=TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tm.init(store(trusted));
        var ctx=SSLContext.getInstance("TLSv1.3");
        ctx.init(km.getKeyManagers(),tm.getTrustManagers(),null);
        return ctx;
    }
    private KeyStore store(String key)throws Exception{
        var store=KeyStore.getInstance("PKCS12");
        try(var in=Files.newInputStream(tmp.resolve(key+".p12"))){store.load(in,PASS.toCharArray());}
        return store;
    }
}
