package com.elepay.ipn.claims;

import com.elepay.ipn.kernel.*;
import com.elepay.ipn.proof.TrustAnchor;
import com.sun.net.httpserver.*;
import javax.net.ssl.*;
import java.net.*;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.security.cert.X509Certificate;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;

/** Private institutional ingress, one provisioned sponsor per service. No reservation or customer API. */
public final class SponsorFundingService {
    private SponsorFundingService(){}
    public static final String PATH="/v1/claims/funding";
    public static final String STATUS_PATH="/v1/claims/funding/status";
    public static final String FX_EXECUTION_PATH="/v1/claims/fx-execution";
    public static final int MAX_BODY=8192;

    public record FxSubmission(FxExecutionEvidence evidence,byte[] partnerPq,byte[] partnerEc,byte[] sponsorPq,byte[] sponsorEc){
        public FxSubmission{
            Objects.requireNonNull(evidence);
            partnerPq=Objects.requireNonNull(partnerPq).clone();partnerEc=Objects.requireNonNull(partnerEc).clone();
            sponsorPq=Objects.requireNonNull(sponsorPq).clone();sponsorEc=Objects.requireNonNull(sponsorEc).clone();
        }
        public byte[] partnerPq(){return partnerPq.clone();}
        public byte[] partnerEc(){return partnerEc.clone();}
        public byte[] sponsorPq(){return sponsorPq.clone();}
        public byte[] sponsorEc(){return sponsorEc.clone();}
    }

    public static ClaimFundingAuthorization.Request parse(byte[] body,String sponsor,String fingerprint){
        if(body.length>MAX_BODY)throw new IllegalArgumentException("funding body size");
        for(byte b:body)if(b<32||b>126)throw new IllegalArgumentException("funding body encoding");
        String[] f=new String(body,StandardCharsets.US_ASCII).split("\\|",-1);
        // The sponsor and certificate are derived from the authenticated TLS peer, not client-supplied fields.
        if(f.length!=7)throw new IllegalArgumentException("funding fields");
        Instant issued=Instant.parse(f[3]);
        if(!issued.toString().equals(f[3]))throw new IllegalArgumentException("canonical signing time required");
        var decoder=Base64.getDecoder();
        byte[] pq=decoder.decode(f[5]),ec=decoder.decode(f[6]);
        try{
            return new ClaimFundingAuthorization.Request(uuid(f[0]),uuid(f[1]),sponsor,f[2],fingerprint,issued,f[4],pq,ec);
        }finally{Arrays.fill(pq,(byte)0);Arrays.fill(ec,(byte)0);}
    }
    public static byte[] encode(ClaimFundingAuthorization.Request r){
        return String.join("|",r.claim().toString(),r.request().toString(),r.keyId(),r.issued().toString(),r.intentDigest(),
            Base64.getEncoder().encodeToString(r.pq()),Base64.getEncoder().encodeToString(r.ec())).getBytes(StandardCharsets.US_ASCII);
    }
    public static FxSubmission parseFxExecution(byte[] body,String sponsor){
        if(body.length>ProtocolLimits.MAX_CLAIM_EVIDENCE_BYTES)throw new IllegalArgumentException("fx execution body size");
        for(byte b:body)if(b<33||b>126)throw new IllegalArgumentException("fx execution body encoding");
        String[] f=new String(body,StandardCharsets.US_ASCII).split("\\|",-1);
        if(f.length!=ProtocolLimits.CLAIM_FX_EXECUTION_FIELDS)throw new IllegalArgumentException("fx execution fields");
        var req=new ClaimFxQuote.Request(uuid(f[0]),uuid(f[1]),f[2],uuid(f[3]),sponsor,f[4],decimal(f[5]));
        var price=new ClaimFxQuote.Price(decimal(f[9]),decimal(f[11]),decimal(f[12]),Integer.parseInt(f[10]));
        var evidence=new FxExecutionEvidence(req,f[6],uuid(f[7]),decimal(f[8]),price,f[13],f[14],f[15],
            uuid(f[16]),uuid(f[17]),uuid(f[18]),uuid(f[19]),instant(f[20]),instant(f[21]),instant(f[22]));
        var decoder=Base64.getDecoder();
        byte[] ppq=decoder.decode(f[23]),pec=decoder.decode(f[24]),spq=decoder.decode(f[25]),sec=decoder.decode(f[26]);
        try{return new FxSubmission(evidence,ppq,pec,spq,sec);}
        finally{Arrays.fill(ppq,(byte)0);Arrays.fill(pec,(byte)0);Arrays.fill(spq,(byte)0);Arrays.fill(sec,(byte)0);}
    }
    public static byte[] encodeFxExecution(FxExecutionEvidence e,byte[] partnerPq,byte[] partnerEc,byte[] sponsorPq,byte[] sponsorEc){
        var r=e.request();var b64=Base64.getEncoder();
        return String.join("|",r.quote().toString(),r.claim().toString(),r.platform(),r.platformReference().toString(),
            r.currency(),r.sourceAmount().toPlainString(),e.partner(),e.partnerReference().toString(),e.rate().toPlainString(),
            e.price().gross().toPlainString(),Integer.toString(e.price().markupBps()),e.price().markup().toPlainString(),
            e.price().net().toPlainString(),e.intentDigest(),e.partnerKey(),e.sponsorKey(),e.executionReference().toString(),
            e.allocationReference().toString(),e.partnerProof().toString(),e.sponsorProof().toString(),e.executedAt().toString(),
            e.allocatedAt().toString(),e.signedAt().toString(),b64.encodeToString(partnerPq),b64.encodeToString(partnerEc),
            b64.encodeToString(sponsorPq),b64.encodeToString(sponsorEc)).getBytes(StandardCharsets.US_ASCII);
    }
    public static UUID[] parseStatus(byte[] body){
        if(body.length!=73)throw new IllegalArgumentException("status body size");
        String[] parts=new String(body,StandardCharsets.US_ASCII).split("\\|",-1);
        if(parts.length!=2)throw new IllegalArgumentException("status fields");
        return new UUID[]{uuid(parts[0]),uuid(parts[1])};
    }
    private static UUID uuid(String s){UUID id=UUID.fromString(s);if(!id.toString().equals(s))throw new IllegalArgumentException("canonical UUID required");return id;}
    private static Instant instant(String s){Instant t=Instant.parse(s);if(!t.toString().equals(s))throw new IllegalArgumentException("canonical instant required");return t;}
    private static java.math.BigDecimal decimal(String s){if(!s.matches("[0-9]{1,16}(\\.[0-9]{1,8})?"))throw new IllegalArgumentException("decimal required");return new java.math.BigDecimal(s);}
    public static void main(String[] args)throws Exception{
        Settings.requireMode(RuntimeMode.PRODUCTION);RuntimeMode.requireProductionReady(System.getenv());
        if(args.length!=1)throw new IllegalArgumentException("sponsor-funding-production PRIVATE_CONFIG");
        String prefix="IPN_AUTHORITY_DB";
        if(System.getenv().keySet().stream().anyMatch(k->((k.endsWith("_DB_URL")||k.endsWith("_DB_USER")||
            k.endsWith("_DB_PASSWORD")||k.endsWith("_DB_PASSWORD_FILE"))&&!k.startsWith(prefix+"_"))||k.startsWith("IPN_OWNER_")))
            throw new IllegalStateException("isolated funding authority host required");
        Path config=Path.of(args[0]);SecretFiles.requirePrivate(config);var p=new Properties();
        try(var in=Files.newInputStream(config,LinkOption.NOFOLLOW_LINKS)){p.load(in);}
        String sponsor=PlatformClaimService.req(p,"sponsor.id"),pin=PlatformClaimService.req(p,"sponsor.certificate.sha256");
        ParticipantProtocol.validateActor(sponsor);
        if(!pin.matches("[0-9a-f]{64}"))throw new IllegalArgumentException("certificate pin");
        var domain=SigningDomain.current();
        var anchor=TrustAnchor.load(PlatformClaimService.req(p,"anchor.key.id"),Path.of(PlatformClaimService.req(p,"anchor.pq.file")),
            Path.of(PlatformClaimService.req(p,"anchor.ec.file")));
        String bind=PlatformClaimService.req(p,"bind.host");
        if(!bind.matches("[0-9a-fA-F:.]+"))throw new IllegalArgumentException("literal private bind required");
        InetAddress address=InetAddress.getByName(bind);
        if(!HealthServer.isNonLoopbackPrivateBind(address))
            throw new IllegalArgumentException("explicit private interface required");
        int port=PlatformClaimService.integer(p,"bind.port",1,65535);
        int workers=PlatformClaimService.integerOrDefault(p,"workers",Settings.getInt(Settings.Key.SPONSOR_WORKERS),
            (int)Settings.Key.SPONSOR_WORKERS.min(),(int)Settings.Key.SPONSOR_WORKERS.max());
        int queue=PlatformClaimService.integerOrDefault(p,"queue",Settings.getInt(Settings.Key.GATEWAY_QUEUE),
            (int)Settings.Key.GATEWAY_QUEUE.min(),(int)Settings.Key.GATEWAY_QUEUE.max());
        int rate=PlatformClaimService.integerOrDefault(p,"requests.per.second",Settings.getInt(Settings.Key.GATEWAY_REQUESTS_PER_SECOND),
            (int)Settings.Key.GATEWAY_REQUESTS_PER_SECOND.min(),(int)Settings.Key.GATEWAY_REQUESTS_PER_SECOND.max());
        System.setProperty("sun.net.httpserver.maxReqTime",Long.toString(Settings.get(Settings.Key.GATEWAY_REQUEST_DEADLINE_SECONDS)));
        System.setProperty("sun.net.httpserver.maxRspTime",Long.toString(Settings.get(Settings.Key.GATEWAY_RESPONSE_DEADLINE_SECONDS)));
        System.setProperty("sun.net.httpserver.idleInterval",Long.toString(Settings.get(Settings.Key.GATEWAY_IDLE_SECONDS)));
        System.setProperty("sun.net.httpserver.maxReqHeaders",Long.toString(Settings.get(Settings.Key.GATEWAY_MAX_HEADERS)));
        var tls=PlatformClaimService.tls(p);
        var stop=new CountDownLatch(1);
        Runtime.getRuntime().addShutdownHook(new Thread(stop::countDown));
        try(var db=Database.pooled(prefix,"sponsor-funding",workers)){
            checkAuthorityRole(db,domain);
            var authority=new ClaimFundingAuthority(db,domain,anchor);
            var fxExecution=new FxExecutionAuthority(db,domain,anchor);
            var reads=new SponsorFundingReads(db,domain);
            var server=HttpsServer.create(new InetSocketAddress(address,port),queue);
            server.setHttpsConfigurator(new HttpsConfigurator(tls){
                @Override public void configure(HttpsParameters params){
                    var v=tls.getDefaultSSLParameters();v.setProtocols(new String[]{"TLSv1.3"});v.setNeedClientAuth(true);params.setSSLParameters(v);
                }
            });
            var executor=new ThreadPoolExecutor(workers,workers,0,TimeUnit.SECONDS,new ArrayBlockingQueue<>(queue),new ThreadPoolExecutor.AbortPolicy());
            server.setExecutor(executor);
            var limiter=new Rate(rate);
            server.createContext("/",e->handle(e,sponsor,pin,limiter,authority,fxExecution,reads));
            server.start();
            try(var health=HealthServer.startIfConfigured("sponsor-funding",Map.of(
                "database",HealthServer.database(db),"privileges",()->checkAuthorityRole(db,domain)),()->Database.poolMetrics(db))){
                if(health!=null)System.out.println("Sponsor funding health endpoint active on port "+health.port());
                try{stop.await();}
                catch(InterruptedException interrupted){Thread.currentThread().interrupt();}
                finally{
                    int drain=Settings.getInt(Settings.Key.HTTP_SHUTDOWN_DRAIN_SECONDS);
                    server.stop(drain);
                    executor.shutdown();
                    try{if(!executor.awaitTermination(drain,TimeUnit.SECONDS))executor.shutdownNow();}
                    catch(InterruptedException interrupted){executor.shutdownNow();Thread.currentThread().interrupt();}
                }
            }
        }
    }
    private static void checkAuthorityRole(javax.sql.DataSource db,SigningDomain domain)throws java.sql.SQLException{
        try(var c=db.getConnection();var s=c.createStatement()){
            domain.requireDatabase(c);s.setQueryTimeout(Settings.queryTimeoutSeconds());
            try(var r=s.executeQuery("SELECT authority_role_ok() AND NOT has_schema_privilege(session_user,'public','CREATE')")){
                if(!r.next()||!r.getBoolean(1))throw new IllegalStateException("independent authority role required");
            }
        }
    }
    private static void handle(HttpExchange e,String sponsor,String pin,Rate limiter,ClaimFundingAuthority authority,
            FxExecutionAuthority fxExecution,SponsorFundingReads reads)throws IOException{
        try(e){
            e.getResponseHeaders().set("Cache-Control","no-store");
            e.getResponseHeaders().set("X-Content-Type-Options","nosniff");
            try{
                if(!(e instanceof HttpsExchange secure)||!"TLSv1.3".equals(secure.getSSLSession().getProtocol())){
                    error(e,403,"forbidden");return;
                }
                var cert=(X509Certificate)secure.getSSLSession().getPeerCertificates()[0];cert.checkValidity();
                String fingerprint=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(cert.getEncoded()));
                if(!MessageDigest.isEqual(fingerprint.getBytes(StandardCharsets.US_ASCII),pin.getBytes(StandardCharsets.US_ASCII))){
                    error(e,403,"forbidden");return;
                }
                if(!limiter.allow()){error(e,429,"rate_limited");return;}
                String path=e.getRequestURI().getRawPath();
                if(!"POST".equals(e.getRequestMethod())||!Set.of(PATH,STATUS_PATH,FX_EXECUTION_PATH).contains(path)||e.getRequestURI().getRawQuery()!=null){
                    error(e,404,"not_found");return;
                }
                var types=e.getRequestHeaders().get("Content-Type");
                if(types==null||types.size()!=1||!"text/plain; charset=us-ascii".equalsIgnoreCase(types.getFirst())){
                    error(e,415,"unsupported_media_type");return;
                }
                int maxBody=STATUS_PATH.equals(path)?73:FX_EXECUTION_PATH.equals(path)?ProtocolLimits.MAX_CLAIM_EVIDENCE_BYTES:MAX_BODY;
                byte[] bytes=e.getRequestBody().readNBytes(maxBody+1);
                try{
                    if(STATUS_PATH.equals(path)){
                        var ids=parseStatus(bytes);
                        var status=reads.status(sponsor,fingerprint,ids[0],ids[1]);
                        if(status.isEmpty())error(e,404,"not_found");else respond(e,200,status.orElseThrow().json());
                        return;
                    }
                    if(FX_EXECUTION_PATH.equals(path)){
                        var fx=parseFxExecution(bytes,sponsor);
                        UUID recorded=fxExecution.confirm(fx.evidence(),fx.partnerPq(),fx.partnerEc(),fx.sponsorPq(),fx.sponsorEc());
                        if(!fx.evidence().request().claim().equals(recorded))throw new IllegalStateException("fx execution receipt mismatch");
                        respond(e,200,fxExecutionReceipt(fx.evidence()));
                        return;
                    }
                    var request=parse(bytes,sponsor,fingerprint);
                    var receipt=authority.authorize(request);
                    if(!request.claim().equals(receipt.claim())||!"AUTHORIZED_NOT_RESERVED".equals(receipt.state()))
                        throw new IllegalStateException("funding receipt mismatch");
                    respond(e,200,receipt(request));
                }finally{Arrays.fill(bytes,(byte)0);}
            }catch(GeneralSecurityException|SSLPeerUnverifiedException denied){error(e,403,"forbidden");}
            catch(IllegalArgumentException|DateTimeException malformed){error(e,400,"invalid_request");}
            catch(Exception unavailable){error(e,503,"unavailable");}
        }
    }
    static String receipt(ClaimFundingAuthorization.Request r){
        return "{\"claimId\":\""+r.claim()+"\",\"requestId\":\""+r.request()+"\",\"state\":\"AUTHORIZED_NOT_RESERVED\"}";
    }
    static String fxExecutionReceipt(FxExecutionEvidence e){
        return "{\"claimId\":\""+e.request().claim()+"\",\"quoteId\":\""+e.request().quote()+"\",\"state\":\"FX_EXECUTION_RECORDED\"}";
    }
    private static void error(HttpExchange e,int status,String code)throws IOException{respond(e,status,"{\"error\":\""+code+"\"}");}
    private static void respond(HttpExchange e,int status,String body)throws IOException{
        byte[] b=body.getBytes(StandardCharsets.US_ASCII);e.getResponseHeaders().set("Content-Type","application/json; charset=utf-8");
        e.sendResponseHeaders(status,b.length);try(var out=e.getResponseBody()){out.write(b);}
    }
    private static final class Rate{
        final int limit;long second;int used;
        Rate(int limit){this.limit=limit;}
        synchronized boolean allow(){long now=System.nanoTime()/1_000_000_000L;if(now!=second){second=now;used=0;}if(used>=limit)return false;used++;return true;}
    }
}
