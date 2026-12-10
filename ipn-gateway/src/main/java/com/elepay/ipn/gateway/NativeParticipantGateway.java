package com.elepay.ipn.gateway;

import com.elepay.ipn.kernel.ProtocolLimits;
import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.kernel.HybridVerifier;
import com.elepay.ipn.kernel.NativeResponseSigner;
import com.elepay.ipn.kernel.ParticipantProtocol;

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsExchange;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.sql.SQLException;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.Base64;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLContext;

/**
 * Participant HTTPS API over mutual TLS 1.3, one bounded listener per participant (each with its own gateway
 * database login). The development constructor binds loopback; {@link ProductionGatewayService} binds a real
 * interface. Either way the client certificate must name the participant and be registered to it (checked right
 * after the handshake, before the request is parsed), then every message is hybrid-signature authenticated.
 */
public final class NativeParticipantGateway implements AutoCloseable {
    private final HttpsServer server;
    private final ThreadPoolExecutor workers;
    private final String actor;
    private final ParticipantAuthenticator auth;
    private final NativeParticipantApi api;
    private final NativeResponseSigner signer;
    private long window=System.nanoTime(), circuitUntil;
    private int used,failures;

    public NativeParticipantGateway(SSLContext context,String actor,ParticipantAuthenticator auth,
                                    NativeParticipantApi api,NativeResponseSigner signer,int port,int concurrency,int queue)throws IOException{
        this(context,actor,auth,api,signer,development(port),concurrency,queue);
    }
    private static InetSocketAddress development(int port){
        com.elepay.ipn.kernel.Settings.requireMode(com.elepay.ipn.kernel.RuntimeMode.DEVELOPMENT);
        return new InetSocketAddress(InetAddress.getLoopbackAddress(),port);
    }
    /** Binds {@code bind}. Used by the production entry point, which has already refused loopback binds. */
    public NativeParticipantGateway(SSLContext context,String actor,ParticipantAuthenticator auth,
                                    NativeParticipantApi api,NativeResponseSigner signer,InetSocketAddress bind,int concurrency,int queue)throws IOException{
        Objects.requireNonNull(bind);
        if(com.elepay.ipn.kernel.RuntimeMode.isProduction()&&(bind.isUnresolved()||bind.getAddress().isLoopbackAddress()||bind.getAddress().isAnyLocalAddress()))
            throw new IllegalStateException("production gateway requires an explicit non-loopback interface");
        ParticipantProtocol.validateActor(actor);
        if(concurrency<Settings.Key.GATEWAY_WORKERS.min()||concurrency>Settings.Key.GATEWAY_WORKERS.max()
                ||queue<Settings.Key.GATEWAY_QUEUE.min()||queue>Settings.Key.GATEWAY_QUEUE.max())
            throw new IllegalArgumentException("bounds");
        this.actor=actor;this.auth=Objects.requireNonNull(auth);this.api=Objects.requireNonNull(api);this.signer=Objects.requireNonNull(signer);
        Objects.requireNonNull(context);
        applyDeadlines();
        server=HttpsServer.create(bind,queue);
        workers=new ThreadPoolExecutor(concurrency,concurrency,0,TimeUnit.SECONDS,new ArrayBlockingQueue<>(queue),
            Thread.ofPlatform().name("ipn-https-"+actor+"-",0).factory(),(task,exec)->{
                com.elepay.ipn.kernel.AuditLog.event("gateway.request",actor,null,null,"503",System.nanoTime(),"queue_full");
                throw new java.util.concurrent.RejectedExecutionException("gateway queue full");
            });
        server.setHttpsConfigurator(new HttpsConfigurator(context){
            @Override public void configure(HttpsParameters p){
                var settings=context.getDefaultSSLParameters();
                settings.setProtocols(new String[]{"TLSv1.3"});settings.setNeedClientAuth(true);p.setSSLParameters(settings);
            }
        });
        server.setExecutor(workers);server.createContext("/",x->handle((HttpsExchange)x));server.start();
    }
    public int port(){return server.getAddress().getPort();}
    /** The JDK HTTPS server reads these once, when its first server is created, and by default sets no request
     * deadline: a half-sent request stays open indefinitely. Applied from settings before any server exists. */
    static synchronized void applyDeadlines(){
        long request=Settings.get(Settings.Key.GATEWAY_REQUEST_DEADLINE_SECONDS),response=Settings.get(Settings.Key.GATEWAY_RESPONSE_DEADLINE_SECONDS);
        if(response<=Settings.get(Settings.Key.GATEWAY_WAIT_MAX_SECONDS))
            throw new IllegalStateException("IPN_GATEWAY_RESPONSE_DEADLINE_SECONDS must exceed IPN_GATEWAY_WAIT_MAX_SECONDS");
        System.setProperty("sun.net.httpserver.maxReqTime",Long.toString(request));
        System.setProperty("sun.net.httpserver.maxRspTime",Long.toString(response));
        System.setProperty("sun.net.httpserver.idleInterval",Long.toString(Settings.get(Settings.Key.GATEWAY_IDLE_SECONDS)));
        System.setProperty("sun.net.httpserver.maxReqHeaders",Long.toString(Settings.get(Settings.Key.GATEWAY_MAX_HEADERS)));
    }
    private void handle(HttpsExchange x)throws IOException{
        long started=System.nanoTime();
        UUID auditRequest=null,auditUetr=null; String auditOperation=null;
        boolean interruptedResponse=false;
        try(x){
            if(!"POST".equals(x.getRequestMethod())||x.getRequestURI().getRawQuery()!=null){
                reply(x,405,"{\"error\":\"invalid_method\"}");return;
            }
            try{
                var peer=(X509Certificate)x.getSSLSession().getPeerCertificates()[0];
                peer.checkValidity();
                if(!ParticipantIngress.identityMatches(peer,actor)||!auth.certificateRegistered(actor,peer)){denied(x);return;}
                if(!allow()){reply(x,429,"{\"error\":\"temporarily_limited\"}");return;}
                String op=header(x,"X-IPN-Operation",64);
                if(!NativeParticipantApi.matches(x.getRequestURI().getRawPath(),op)){
                    reply(x,400,"{\"error\":\"invalid_operation\"}");return;
                }
                auditOperation=op;
                String key=header(x,"X-IPN-Key",64);
                String request=header(x,"X-IPN-Request",36);
                UUID id=UUID.fromString(request);
                if(!id.toString().equals(request))throw new IllegalArgumentException("request");
                auditRequest=id;
                Instant signed=Instant.parse(header(x,"X-IPN-Time",64));
                byte[] pq=Base64.getDecoder().decode(header(x,"X-IPN-PQ",4412));
                byte[] ec=Base64.getDecoder().decode(header(x,"X-IPN-EC",96));
                if(pq.length!=ProtocolLimits.ML_DSA_65_SIGNATURE_BYTES||ec.length<ProtocolLimits.ECDSA_MIN_SIGNATURE_BYTES||ec.length>ProtocolLimits.ECDSA_MAX_SIGNATURE_BYTES)throw new IllegalArgumentException("signature");
                byte[] body=x.getRequestBody().readNBytes(ProtocolLimits.MAX_MESSAGE_BYTES+1);
                if(body.length==0||body.length>ProtocolLimits.MAX_MESSAGE_BYTES){
                    reply(x,413,"{\"error\":\"invalid_size\"}");return;
                }
                ParticipantProtocol.validateBody(op,body);
                var message=new HybridVerifier.Message(actor,key,op,id,signed,body);
                if(!auth.authenticateForHttp(actor,peer,message,pq,ec)){denied(x);return;}
                var result=api.respond(message);
                auditUetr=result.uetr();
                if(auditUetr==null&&java.util.Set.of("ipn.delivery","ipn.finality","ipn.settlement.proof").contains(op))
                    auditUetr=UUID.fromString(new String(body,StandardCharsets.US_ASCII));
                signedReply(x,message,result);
                succeeded();
            }catch(java.security.cert.CertificateException|javax.net.ssl.SSLPeerUnverifiedException e){denied(x);}
             catch(IllegalArgumentException|DateTimeParseException e){reply(x,400,"{\"error\":\"invalid_request\"}");}
             catch(SQLException e){
                if("P1701".equals(e.getSQLState()))reply(x,429,"{\"error\":\"rate_limit\"}");
                else if("P1704".equals(e.getSQLState()))reply(x,429,"{\"error\":\"name_enquiry_suspended\"}");
                else if("P1702".equals(e.getSQLState()))reply(x,400,"{\"error\":\"lookup_unavailable\"}");
                else{failed();reply(x,503,"{\"error\":\"temporarily_unavailable\"}");}
             }catch(java.security.GeneralSecurityException e){reply(x,503,"{\"error\":\"signature_unavailable\"}");}
        }catch(IOException|RuntimeException|Error failure){
            interruptedResponse=true;throw failure;
        }finally{
            int status=x.getResponseCode();
            com.elepay.ipn.kernel.AuditLog.event("gateway.request",actor,auditRequest,auditUetr,
                interruptedResponse?"response_incomplete":status<0?"no_response":Integer.toString(status),started,auditOperation);
        }
    }
    private synchronized boolean allow(){
        long now=System.nanoTime();
        if(circuitUntil!=0&&now-circuitUntil<0)return false;
        if(now-window>=TimeUnit.SECONDS.toNanos(1)){window=now;used=0;}
        if(used>=Settings.get(Settings.Key.GATEWAY_REQUESTS_PER_SECOND))return false;used++;return true;
    }
    private synchronized void failed(){
        if(++failures>=Settings.get(Settings.Key.CIRCUIT_FAILURES)){circuitUntil=System.nanoTime()+TimeUnit.MILLISECONDS.toNanos(Settings.get(Settings.Key.CIRCUIT_OPEN_MS));failures=0;}
    }
    private synchronized void succeeded(){failures=0;}
    private void signedReply(HttpsExchange x,HybridVerifier.Message request,NativeParticipantApi.Reply result)
            throws IOException,java.security.GeneralSecurityException,SQLException{
        var proof=signer.sign(request,result.status(),result.json().getBytes(StandardCharsets.UTF_8));
        var b64=Base64.getEncoder();
        x.getResponseHeaders().set("X-IPN-Response-Key",proof.keyId());
        x.getResponseHeaders().set("X-IPN-Response-Time",proof.time().toString());
        x.getResponseHeaders().set("X-IPN-Response-PQ",b64.encodeToString(proof.pq()));
        x.getResponseHeaders().set("X-IPN-Response-EC",b64.encodeToString(proof.ec()));
        reply(x,result.status(),result.json());
    }
    private static String header(HttpsExchange x,String name,int max){
        var values=x.getRequestHeaders().get(name);
        if(values==null||values.size()!=1)throw new IllegalArgumentException("header");
        String value=values.getFirst();
        if(value.isEmpty()||value.length()>max)throw new IllegalArgumentException("header");
        return value;
    }
    private static void denied(HttpsExchange x)throws IOException{reply(x,403,"{\"error\":\"denied\"}");}
    private static void reply(HttpsExchange x,int status,String json)throws IOException{
        byte[] bytes=json.getBytes(StandardCharsets.UTF_8);
        x.getResponseHeaders().set("Content-Type","application/json; charset=utf-8");
        x.getResponseHeaders().set("Cache-Control","no-store");
        x.getResponseHeaders().set("X-Content-Type-Options","nosniff");
        x.sendResponseHeaders(status,bytes.length);x.getResponseBody().write(bytes);
    }
    @Override public void close(){
        int drainSeconds=Settings.getInt(Settings.Key.HTTP_SHUTDOWN_DRAIN_SECONDS);
        server.stop(drainSeconds);
        workers.shutdown();
        try{
            if(!workers.awaitTermination(drainSeconds,TimeUnit.SECONDS)){
                workers.shutdownNow();
            }
        }catch(InterruptedException e){
            workers.shutdownNow();
            Thread.currentThread().interrupt();
        }
    }
}
