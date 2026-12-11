package com.elepay.ipn.claims;

import com.elepay.ipn.kernel.*;
import java.net.URI;
import java.net.http.*;
import java.nio.file.*;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.sql.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import javax.net.ssl.SSLParameters;
import javax.sql.DataSource;

/** At-least-once notification delivery. No claim or money operations. */
public final class ClaimWebhookWorker{
    private final DataSource db;private final SigningDomain domain;private final ResponseSigningBackend signer;
    private final String platform,sponsor,key;private final int leaseSeconds,retryBase,retryMax;
    public ClaimWebhookWorker(DataSource db,SigningDomain domain,ResponseSigningBackend signer,String platform,String sponsor,String key,
            int leaseSeconds,int retryBase,int retryMax){
        this.db=Objects.requireNonNull(db);this.domain=Objects.requireNonNull(domain);this.signer=Objects.requireNonNull(signer);
        ParticipantProtocol.validateActor(platform);ParticipantProtocol.validateActor(sponsor);
        if(key==null||!key.matches("[A-Za-z0-9_-]{1,64}")||leaseSeconds<Settings.Key.WEBHOOK_LEASE_SECONDS.min()||leaseSeconds>Settings.Key.WEBHOOK_LEASE_SECONDS.max()||retryBase<1||retryMax<retryBase||retryMax>Settings.Key.WEBHOOK_RETRY_MAX_SECONDS.max())
            throw new IllegalArgumentException("webhook settings");
        if(domain.isProduction()&&!signer.tokenBacked())throw new IllegalArgumentException("hardware signing required");
        this.platform=platform;this.sponsor=sponsor;this.key=key;this.leaseSeconds=leaseSeconds;this.retryBase=retryBase;this.retryMax=retryMax;
    }
    private record Lease(ClaimWebhook event,UUID token,long attempts,Instant at,Instant until,Instant keyUntil,PublicKey pq,PublicKey ec){}
    @FunctionalInterface public interface Delivery{boolean send(ClaimWebhook event,NativeResponseSigner.Proof proof)throws Exception;}
    public enum Result{EMPTY,ACKNOWLEDGED,RETRY,LEASE_LOST}
    public Result runOnce(Delivery delivery)throws Exception{
        var l=lease();if(l==null)return Result.EMPTY;
        boolean ok=false;
        try{
            byte[] input=l.event().signingInput(key,l.at(),domain);
            var proof=new NativeResponseSigner.Proof(key,l.at(),signer.signPq(input),signer.signEc(input));
            Instant now=Instant.now();
            if(!now.isBefore(l.until())||!now.isBefore(l.keyUntil())||
                Duration.between(l.at(),now).abs().compareTo(ProtocolLimits.MAX_SIGNATURE_SKEW)>0||
                !NativeResponseSigner.verify(l.pq(),l.ec(),input,proof))throw new GeneralSecurityException("webhook signing proof unavailable");
            ok=delivery.send(l.event(),proof);
        }catch(InterruptedException stop){Thread.currentThread().interrupt();throw stop;}
        catch(Exception failure){
            ok=false;
            System.err.println("Webhook delivery failed for "+l.event().event()+": "+AuditLog.failureCode(failure));
        }
        int delay=(int)Math.min(retryMax,(long)retryBase*(1L<<Math.min(20,Math.max(0,l.attempts()-1))));
        return finish(l,ok,delay)?(ok?Result.ACKNOWLEDGED:Result.RETRY):Result.LEASE_LOST;
    }
    private Lease lease()throws Exception{
        try(var c=db.getConnection()){
            c.setAutoCommit(false);
            try{
                Settings.applyTransactionTimeouts(c);domain.requireDatabase(c);
                Lease result=null;
                try(var p=c.prepareStatement("SELECT * FROM public.claim_webhook_lease(?)")){
                    p.setInt(1,leaseSeconds);p.setQueryTimeout(Settings.queryTimeoutSeconds());
                    try(var r=p.executeQuery()){
                        if(r.next()){
                            if(!platform.equals(r.getString("platform"))||!sponsor.equals(r.getString("sponsor"))||!key.equals(r.getString("key_id")))
                                throw new GeneralSecurityException("webhook principal mismatch");
                            var event=new ClaimWebhook(r.getObject("event_id",UUID.class),platform,sponsor,r.getObject("claim_id",UUID.class),
                                r.getObject("platform_reference",UUID.class),r.getBigDecimal("amount"),ClaimWebhook.Kind.valueOf(r.getString("kind")),instant(r,"occurred_at"));
                            result=new Lease(event,r.getObject("lease_token",UUID.class),r.getLong("attempts"),instant(r,"checked_at"),
                                instant(r,"lease_until"),instant(r,"key_until"),KeyFactory.getInstance("ML-DSA-65").generatePublic(new X509EncodedKeySpec(r.getBytes("ml_dsa"))),
                                KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(r.getBytes("ecdsa"))));
                        }
                    }
                }
                c.commit();return result;
            }catch(Exception e){try{c.rollback();}catch(SQLException failure){e.addSuppressed(failure);}throw e;}
        }
    }
    private boolean finish(Lease l,boolean ok,int retry)throws SQLException{
        try(var c=db.getConnection()){
            c.setAutoCommit(false);
            try{
                Settings.applyTransactionTimeouts(c);domain.requireDatabase(c);
                boolean accepted;
                try(var p=c.prepareStatement("SELECT public.claim_webhook_finish(?,?,?,?)")){
                    p.setObject(1,l.event().event());p.setObject(2,l.token());p.setBoolean(3,ok);p.setInt(4,retry);p.setQueryTimeout(Settings.queryTimeoutSeconds());
                    try(var r=p.executeQuery()){accepted=r.next()&&r.getBoolean(1);}
                }
                c.commit();return accepted;
            }catch(SQLException|RuntimeException e){try{c.rollback();}catch(SQLException failure){e.addSuppressed(failure);}throw e;}
        }
    }
    private static Instant instant(ResultSet r,String column)throws SQLException{return r.getObject(column,OffsetDateTime.class).toInstant();}
    public static void main(String[] args)throws Exception{
        Settings.requireMode(RuntimeMode.PRODUCTION);RuntimeMode.requireProductionReady(System.getenv());
        if(args.length!=1)throw new IllegalArgumentException("platform-webhook-production PRIVATE_CONFIG");
        if(System.getenv().keySet().stream().anyMatch(k->k.endsWith("_DB_URL")&&!k.equals("IPN_CLAIM_WEBHOOK_DB_URL"))||
            System.getenv().containsKey("IPN_OWNER_URL"))throw new IllegalStateException("isolated webhook host required");
        Path config=Path.of(args[0]);SecretFiles.requirePrivate(config);var p=new Properties();
        try(var in=Files.newInputStream(config,LinkOption.NOFOLLOW_LINKS)){p.load(in);}
        String actor=PlatformClaimService.req(p,"platform.id"),sponsor=PlatformClaimService.req(p,"sponsor.id"),
            key=PlatformClaimService.req(p,"signing.key.id");
        char[] pin=SecretFiles.readChars(Path.of(PlatformClaimService.req(p,"signing.pin.file")));
        final ResponseSigningBackend signer;
        try{
            signer=ResponseSigningBackend.provider(PlatformClaimService.req(p,"signing.provider"),PlatformClaimService.req(p,"signing.keystore.type"),
                pin,PlatformClaimService.req(p,"signing.pq.alias"),PlatformClaimService.req(p,"signing.ec.alias"));
        }finally{Arrays.fill(pin,'\0');}
        int minLease=(int)Settings.Key.WEBHOOK_LEASE_SECONDS.min(),maxLease=(int)Settings.Key.WEBHOOK_LEASE_SECONDS.max();
        int lease=PlatformClaimService.integerOrDefault(p,"lease.seconds",Settings.getInt(Settings.Key.WEBHOOK_LEASE_SECONDS),minLease,maxLease);
        int timeout=PlatformClaimService.integerOrDefault(p,"delivery.timeout.seconds",Settings.getInt(Settings.Key.WEBHOOK_TIMEOUT_SECONDS),
            (int)Settings.Key.WEBHOOK_TIMEOUT_SECONDS.min(),(int)Settings.Key.WEBHOOK_TIMEOUT_SECONDS.max());
        int poll=PlatformClaimService.integerOrDefault(p,"poll.millis",Settings.getInt(Settings.Key.CLAIM_GATEWAY_POLL_MS),
            (int)Settings.Key.CLAIM_GATEWAY_POLL_MS.min(),(int)Settings.Key.CLAIM_GATEWAY_POLL_MS.max());
        if(lease<=timeout+5)throw new IllegalArgumentException("lease must exceed callback deadline");
        int retryBase=PlatformClaimService.integerOrDefault(p,"retry.base.seconds",Settings.getInt(Settings.Key.WEBHOOK_RETRY_BASE_SECONDS),
            (int)Settings.Key.WEBHOOK_RETRY_BASE_SECONDS.min(),(int)Settings.Key.WEBHOOK_RETRY_BASE_SECONDS.max());
        int retryMax=PlatformClaimService.integerOrDefault(p,"retry.max.seconds",Settings.getInt(Settings.Key.WEBHOOK_RETRY_MAX_SECONDS),
            retryBase,(int)Settings.Key.WEBHOOK_RETRY_MAX_SECONDS.max());
        URI endpoint=URI.create(PlatformClaimService.req(p,"callback.endpoint"));
        if(!"https".equalsIgnoreCase(endpoint.getScheme())||endpoint.getHost()==null||endpoint.getUserInfo()!=null||
            endpoint.getFragment()!=null||endpoint.getQuery()!=null)throw new IllegalArgumentException("fixed HTTPS callback required");
        var tls=new SSLParameters();tls.setProtocols(new String[]{"TLSv1.3"});tls.setEndpointIdentificationAlgorithm("HTTPS");
        int poolSize=Settings.getInt(Settings.Key.POOL_CLAIM_WEBHOOK);
        Thread main=Thread.currentThread();
        Runtime.getRuntime().addShutdownHook(new Thread(main::interrupt));
        try(var db=Database.pooled("IPN_CLAIM_WEBHOOK_DB","claim-webhook",poolSize);
            var health=HealthServer.startIfConfigured("claim-webhook",Map.of("database",HealthServer.database(db)),()->Database.poolMetrics(db));
            var client=HttpClient.newBuilder().sslContext(PlatformClaimService.tls(p)).sslParameters(tls)
                .followRedirects(HttpClient.Redirect.NEVER).connectTimeout(Duration.ofSeconds(timeout)).build()){
            if(health!=null)System.out.println("Claim webhook health endpoint active on port "+health.port());
            var worker=new ClaimWebhookWorker(db,SigningDomain.current(),signer,actor,sponsor,key,lease,retryBase,retryMax);
            while(!Thread.currentThread().isInterrupted()){
                try{
                    var result=worker.runOnce((event,proof)->{
                        var request=HttpRequest.newBuilder(endpoint).timeout(Duration.ofSeconds(timeout)).header("Content-Type","application/json")
                            .header("X-ELEPAY-Event",event.event().toString()).header("X-ELEPAY-Key",proof.keyId())
                            .header("X-ELEPAY-Time",proof.time().toString()).header("X-ELEPAY-PQ",Base64.getEncoder().encodeToString(proof.pq()))
                            .header("X-ELEPAY-EC",Base64.getEncoder().encodeToString(proof.ec()))
                            .POST(HttpRequest.BodyPublishers.ofByteArray(event.body())).build();
                        var future=client.sendAsync(request,HttpResponse.BodyHandlers.discarding());
                        try{
                            var response=future.get(timeout,TimeUnit.SECONDS);
                            return response.statusCode()==204&&response.sslSession().map(s->"TLSv1.3".equals(s.getProtocol())).orElse(false)
                                &&response.headers().firstValue("X-ELEPAY-Event").filter(event.event().toString()::equals).isPresent();
                        }catch(InterruptedException e){future.cancel(true);Thread.currentThread().interrupt();throw e;}
                        catch(TimeoutException e){future.cancel(true);return false;}
                    });
                    if(result==Result.EMPTY||result==Result.RETRY||result==Result.LEASE_LOST)Thread.sleep(poll);
                }catch(InterruptedException stop){Thread.currentThread().interrupt();break;}
                catch(Exception e){
                    System.err.println("webhook delivery unavailable: "+AuditLog.failureCode(e));
                    try{Thread.sleep(poll);}
                    catch(InterruptedException stop){Thread.currentThread().interrupt();break;}
                }
            }
        }
    }
}
