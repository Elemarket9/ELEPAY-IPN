package com.elepay.ipn.claims;

import com.elepay.ipn.kernel.*;
import com.elepay.ipn.proof.TrustAnchor;
import javax.sql.DataSource;
import java.net.URI;
import java.nio.file.*;
import java.time.Duration;
import java.util.*;

/** Quote-only worker. Re-reads durable pending requests on each pass. No execution or funding is called. */
public final class PlatformFxWorker{
    private final DataSource db;private final SigningDomain domain;private final ClaimFxAuthority authority;
    public PlatformFxWorker(DataSource db,SigningDomain domain,TrustAnchor anchor){
        this.db=Objects.requireNonNull(db);this.domain=Objects.requireNonNull(domain);this.authority=new ClaimFxAuthority(db,domain,anchor);
    }
    public record Result(int examined,int recorded,int unavailable){}
    public Result runOnce(String partnerId,ClaimFxQuote.Partner partner,int limit)throws Exception{
        if(partnerId==null||!partnerId.matches("FXP-[A-Z0-9-]{1,28}")||limit<1||limit>Settings.Key.CLAIM_FX_BATCH.max())throw new IllegalArgumentException("FX worker scope");
        var requests=new ArrayList<ClaimFxQuote.Request>();
        try(var c=db.getConnection()){
            domain.requireDatabase(c);
            try(var p=c.prepareStatement("SELECT * FROM public.claim_platform_fx_pending(?,?)")){
                p.setString(1,partnerId);p.setInt(2,limit);p.setQueryTimeout(Settings.queryTimeoutSeconds());
                try(var r=p.executeQuery()){
                    while(r.next())requests.add(new ClaimFxQuote.Request(r.getObject("quote_id",UUID.class),r.getObject("claim_id",UUID.class),
                        r.getString("platform"),r.getObject("platform_reference",UUID.class),r.getString("sponsor"),r.getString("currency"),r.getBigDecimal("source_amount")));
                }
            }
        }
        int recorded=0,unavailable=0;
        for(var r:requests){
            try{
                authority.quote(r,request->{var offer=partner.fetch(request);
                    if(!partnerId.equals(offer.partner()))throw new java.security.GeneralSecurityException("FX partner mismatch");return offer;});
                recorded++;
            }catch(InterruptedException stop){Thread.currentThread().interrupt();throw stop;}
            catch(Exception failure){
                unavailable++;
                System.err.println("FX quote unavailable for "+r.quote()+": "+AuditLog.failureCode(failure));
            }
        }
        return new Result(requests.size(),recorded,unavailable);
    }
    public static void main(String[] args)throws Exception{
        Settings.requireMode(RuntimeMode.PRODUCTION);RuntimeMode.requireProductionReady(System.getenv());
        if(args.length!=1)throw new IllegalArgumentException("platform-fx-production PRIVATE_CONFIG");
        if(System.getenv().keySet().stream().anyMatch(k->k.endsWith("_DB_URL")&&!k.equals("IPN_AUTHORITY_DB_URL"))||
            System.getenv().containsKey("IPN_OWNER_URL"))throw new IllegalStateException("isolated authority host required");
        Path config=Path.of(args[0]);SecretFiles.requirePrivate(config);var p=new Properties();
        try(var in=Files.newInputStream(config,LinkOption.NOFOLLOW_LINKS)){p.load(in);}
        var domain=SigningDomain.current();
        var anchor=TrustAnchor.load(PlatformClaimService.req(p,"anchor.key.id"),Path.of(PlatformClaimService.req(p,"anchor.pq.file")),
            Path.of(PlatformClaimService.req(p,"anchor.ec.file")));
        String partner=PlatformClaimService.req(p,"partner.id");
        int maxLimit=(int)Settings.Key.CLAIM_FX_BATCH.max();
        int limit=PlatformClaimService.integerOrDefault(p,"page.size",Settings.getInt(Settings.Key.CLAIM_FX_BATCH),1,maxLimit);
        int poll=PlatformClaimService.integerOrDefault(p,"poll.millis",Settings.getInt(Settings.Key.CLAIM_FX_POLL_MS),
            (int)Settings.Key.CLAIM_FX_POLL_MS.min(),(int)Settings.Key.CLAIM_FX_POLL_MS.max());
        int timeout=PlatformClaimService.integerOrDefault(p,"partner.timeout.seconds",Settings.getInt(Settings.Key.CLAIM_FX_TIMEOUT_SECONDS),
            (int)Settings.Key.CLAIM_FX_TIMEOUT_SECONDS.min(),(int)Settings.Key.CLAIM_FX_TIMEOUT_SECONDS.max());
        Thread main=Thread.currentThread();
        Runtime.getRuntime().addShutdownHook(new Thread(main::interrupt));
        try(var db=Database.pooled("IPN_AUTHORITY_DB","platform-fx",Settings.getInt(Settings.Key.POOL_AUTHORITY));
            var health=HealthServer.startIfConfigured("platform-fx",Map.of("database",HealthServer.database(db)),()->Database.poolMetrics(db));
            var http=new HttpClaimFxPartner(URI.create(PlatformClaimService.req(p,"partner.endpoint")),partner,PlatformClaimService.tls(p),Duration.ofSeconds(timeout),domain)){
            if(health!=null)System.out.println("Platform FX health endpoint active on port "+health.port());
            var worker=new PlatformFxWorker(db,domain,anchor);
            while(!Thread.currentThread().isInterrupted()){
                try{var result=worker.runOnce(partner,http,limit);if(result.examined()>0)System.out.println("FX quote pass: "+result);}
                catch(InterruptedException e){Thread.currentThread().interrupt();break;}
                catch(Exception e){System.err.println("FX quote pass unavailable: "+AuditLog.failureCode(e));}
                try{Thread.sleep(poll);}
                catch(InterruptedException e){Thread.currentThread().interrupt();break;}
            }
        }
    }
}
