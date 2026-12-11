package com.elepay.ipn.claims;

import com.elepay.ipn.kernel.*;
import com.elepay.ipn.proof.TrustAnchor;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.GeneralSecurityException;
import java.sql.*;
import java.time.*;
import java.util.*;
import javax.sql.DataSource;

/**
 * Claim gateway authority (V089). Takes partner submissions the participant gateway admitted (lookup, redemption,
 * credit receipt), re-verifies the participant's own signature from the immutable inbox, then hands the embedded
 * evidence to the existing independent verifiers. The submitting participant is always the authenticated sender:
 * a body can never name another institution. Runs with the isolated authority login; it holds no private keys and
 * cannot reserve, move or release money.
 */
public final class ClaimGatewayWorker{
    private final DataSource db;
    private final SigningDomain domain;
    private final ClaimDiscovery discovery;
    private final ClaimRedemptionAuthority redemption;
    private final ClaimCreditAuthority credit;
    private final LocalClaimCreditAuthority local;
    private final LocalNoncreditAuthority noncredit;
    public record Result(int examined,int completed,int rejected,int deferred){}
    /** The outcome was already committed together with the verification (claim lookup). */
    private static final class RecordedInTransaction extends Exception{
        private static final long serialVersionUID=1L;
        RecordedInTransaction(){super("recorded");}
    }
    /** A refusal the partner should see. Anything else is treated as transient and retried. */
    private static final class Rejected extends Exception{
        private static final long serialVersionUID=1L;
        final String code;
        Rejected(String code,Throwable cause){super(code,cause);this.code=code;}
    }
    public ClaimGatewayWorker(DataSource db,SigningDomain domain,TrustAnchor anchor){
        this.db=Objects.requireNonNull(db);
        this.domain=Objects.requireNonNull(domain);
        this.discovery=new ClaimDiscovery(db,domain,anchor);this.redemption=new ClaimRedemptionAuthority(db,domain,anchor);
        this.credit=new ClaimCreditAuthority(db,domain,anchor);this.local=new LocalClaimCreditAuthority(db,domain,anchor);
        this.noncredit=new LocalNoncreditAuthority(db,domain,anchor);
    }
    public void checkReady()throws SQLException{
        try(var c=db.getConnection();var s=c.createStatement()){
            domain.requireDatabase(c);
            s.setQueryTimeout(Settings.queryTimeoutSeconds());
            try(var r=s.executeQuery("""
                SELECT authority_role_ok() AND NOT has_schema_privilege(session_user,'public','CREATE')
                AND NOT has_function_privilege(session_user,'public.ipn_reserve(text,text,uuid,numeric,text,uuid)','EXECUTE')
                AND NOT has_function_privilege(session_user,'public.ipn_claim_reserve(uuid)','EXECUTE')
                """)){if(!r.next()||!r.getBoolean(1))throw new IllegalStateException("independent authority role required");}
        }
    }
    public long backlog()throws SQLException{
        try(var c=db.getConnection();var p=c.prepareStatement("SELECT claim_gateway_backlog()")){
            p.setQueryTimeout(Settings.queryTimeoutSeconds());
            try(var r=p.executeQuery()){r.next();return r.getLong(1);}
        }
    }
    public Result runOnce(int limit)throws SQLException{
        if(limit<1||limit>Settings.Key.CLAIM_GATEWAY_BATCH.max())throw new IllegalArgumentException("claim gateway page");
        record Item(String actor,UUID request,String operation){}
        var items=new ArrayList<Item>();
        try(var c=db.getConnection();var p=c.prepareStatement("SELECT * FROM public.claim_gateway_pending(?)")){
            domain.requireDatabase(c);
            p.setInt(1,limit);p.setQueryTimeout(Settings.queryTimeoutSeconds());
            try(var r=p.executeQuery()){while(r.next())items.add(new Item(r.getString(1),r.getObject(2,UUID.class),r.getString(3)));}
        }
        int completed=0,rejected=0,deferred=0;
        for(var item:items){
            long started=System.nanoTime();
            try{
                try{process(item.actor(),item.request(),item.operation());}
                catch(RecordedInTransaction done){
                    completed++;AuditLog.event("claim.gateway",item.actor(),item.request(),null,"COMPLETED",started,item.operation());continue;
                }
                catch(Rejected refusal){
                    record(item.actor(),item.request(),"REJECTED",refusal.code,null);rejected++;
                    AuditLog.event("claim.gateway",item.actor(),item.request(),null,"REJECTED",started,refusal.code);continue;
                }
            }catch(SQLException|RuntimeException transientFailure){
                // Keep the lease: the item is retried after claim_gateway_lease_seconds, so a submission that keeps
                // failing cannot spin or hold up the rest of the queue.
                deferred++;
                AuditLog.event("claim.gateway",item.actor(),item.request(),null,AuditLog.failureCode(transientFailure),started,item.operation());
            }
        }
        return new Result(items.size(),completed,rejected,deferred);
    }
    private void process(String actor,UUID request,String queued)throws Rejected,RecordedInTransaction,SQLException{
        HybridVerifier.Message message;
        try(var c=db.getConnection()){
            c.setAutoCommit(false);
            try{
                Settings.applyTransactionTimeouts(c);
                var entry=VerifiedInbox.read(c,actor,request);
                c.commit();
                if(!entry.valid())throw new Rejected("signature_invalid",null);
                message=entry.message();
            }catch(SQLException|RuntimeException e){try{c.rollback();}catch(SQLException rollback){e.addSuppressed(rollback);}throw e;}
        }
        if(!actor.equals(message.participant())||!queued.equals(message.operation()))throw new Rejected("operation_mismatch",null);
        String[] f=new String(message.body(),StandardCharsets.US_ASCII).split("\\|",-1);
        try{
            switch(queued){
                case "ipn.claim.lookup" -> {lookup(actor,request,f);throw new RecordedInTransaction();}
                case "ipn.claim.redeem" -> {redeem(actor,request,f);throw new RecordedInTransaction();}
                case "ipn.claim.credit.submit" -> {creditReceipt(actor,request,f);throw new RecordedInTransaction();}
                default -> throw new Rejected("unsupported_operation",null);
            }
        }catch(Rejected|RecordedInTransaction r){throw r;}
        catch(GeneralSecurityException e){throw new Rejected("evidence_rejected",e);}
        catch(IllegalArgumentException|DateTimeException|ArrayIndexOutOfBoundsException e){throw new Rejected("malformed",e);}
        catch(SQLException e){
            String code=refusal(e.getSQLState());
            if(code==null)throw e;
            throw new Rejected(code,e);
        }catch(Exception e){throw new IllegalStateException("claim gateway verification unavailable",e);}
    }
    /** Business refusals from the claim functions, as the code the partner sees; null means retry after the
     * lease (connection, lock, timeout, recovery fence, pause or role failures are never the partner's fault). */
    public static String refusal(String state){
        if(state==null)return null;
        return switch(state){
            case "23505" -> "conflict";
            case "P3407" -> "claim_busy";
            case "P3503" -> "evidence_expired";
            case "P3501" -> "unavailable";
            // Not the partner's fault: a recovery fence (P3001), a paused participant (P1xxx) or a misconfigured
            // worker role (42501) must never permanently reject a valid submission. Retry after the lease.
            case "P3001","42501" -> null;
            default -> state.startsWith("P3")||state.startsWith("22")||state.equals("23514")?"rejected":null;
        };
    }
    /** One-use proof references are consumed by the lookup, so its result is recorded in the same transaction:
     * a crash can never consume the person's biometric proof without the institution receiving the page. */
    private void lookup(String actor,UUID request,String[] f)throws Exception{
        var proof=new ClaimDiscoveryProof(uuid(f[0]),actor,f[1],f[2],f[3],new ClaimIdentity.Tag(Integer.parseInt(f[4]),f[5]),
            "START".equals(f[6])?null:uuid(f[6]),"ANY".equals(f[7])?null:uuid(f[7]),instant(f[8]),instant(f[9]),uuid(f[10]),uuid(f[11]));
        discovery.discover(actor,proof,b64(f[12]),b64(f[13]),b64(f[14]),b64(f[15]),(c,page)->record(c,actor,request,"COMPLETED",null,pageJson(page)));
    }
    private static String pageJson(ClaimDiscovery.Page page){
        var out=new StringBuilder("{\"lookupId\":").append(q(page.request().toString())).append(",\"claims\":[");
        boolean first=true;
        for(var s:page.claims()){
            if(!first)out.append(',');first=false;
            out.append("{\"claimId\":").append(q(s.claim().toString())).append(",\"platform\":").append(q(s.platform()))
                .append(",\"amount\":").append(q(s.amount().toPlainString())).append(",\"currency\":").append(q(Settings.settlementCurrency())).append(",\"purpose\":").append(q(s.purpose().name()))
                .append(",\"expiresAt\":").append(q(s.expiresAt().toString())).append(",\"intentDigest\":").append(q(s.intentDigest())).append('}');
        }
        return out.append("],\"nextAfter\":").append(page.nextAfter()==null?"null":q(page.nextAfter().toString())).append('}').toString();
    }
    /** Records the gateway outcome in the same transaction as the authorization so a crash can never commit
     * an authorization and later report REJECTED when the evidence expires on retry. */
    private void redeem(String actor,UUID request,String[] f)throws Exception{
        var attempt=new RedemptionEvidence.Attempt(uuid(f[0]),uuid(f[1]),f[2],new ClaimIdentity.Tag(Integer.parseInt(f[3]),f[4]),actor,f[5]);
        var identity=new RedemptionEvidence.Signed(uuid(f[9]),instant(f[10]),b64(f[11]),b64(f[12]));
        var ownership=new RedemptionEvidence.Signed(uuid(f[13]),instant(f[14]),b64(f[15]),b64(f[16]));
        redemption.authorize(new ClaimRedemptionAuthority.Request(attempt,f[6],f[7],f[8],identity,ownership),
            (c,receipt)->record(c,actor,request,"COMPLETED",null,
                "{\"claimId\":"+q(receipt.claim().toString())+",\"attemptId\":"+q(receipt.attempt().toString())+
                ",\"state\":"+q(receipt.state())+",\"usableUntil\":"+q(receipt.usableUntil().toString())+"}"));
    }
    private void creditReceipt(String actor,UUID request,String[] f)throws Exception{
        if("INTERBANK".equals(f[0])){
            var r=new ClaimCreditReceipt(uuid(f[1]),uuid(f[2]),actor,f[3],uuid(f[4]),uuid(f[5]),f[6],f[7],amount(f[8]),f[9],f[10],instant(f[11]),instant(f[12]));
            credit.confirm(r,b64(f[13]),b64(f[14]),(c,receipt)->record(c,actor,request,"COMPLETED",null,
                "{\"claimId\":"+q(receipt.claim().toString())+",\"attemptId\":"+q(receipt.attempt().toString())+
                ",\"evidence\":"+q(receipt.evidence().toString())+",\"state\":"+q(receipt.state())+"}"));
            return;
        }
        if("LOCAL".equals(f[0])){
            var r=new LocalClaimCredit(uuid(f[1]),uuid(f[2]),actor,f[3],uuid(f[4]),uuid(f[5]),f[6],f[7],amount(f[8]),instant(f[9]),instant(f[10]));
            local.confirm(r,b64(f[11]),b64(f[12]),(c,evidence)->record(c,actor,request,"COMPLETED",null,
                "{\"claimId\":"+q(r.claim().toString())+",\"attemptId\":"+q(r.attempt().toString())+
                ",\"evidence\":"+q(evidence.toString())+",\"state\":\"LOCAL_CREDIT_ATTESTED\"}"));
            return;
        }
        if(!"LOCAL_NONCREDIT".equals(f[0]))throw new IllegalArgumentException("credit kind");
        var e=new LocalNoncreditEvidence(uuid(f[1]),uuid(f[2]),actor,f[3],f[4],uuid(f[5]),uuid(f[6]),uuid(f[7]),
            f[8],f[9],amount(f[10]),instant(f[11]),instant(f[12]));
        noncredit.confirm(e,b64(f[13]),b64(f[14]),b64(f[15]),b64(f[16]),(c,closure)->record(c,actor,request,"COMPLETED",null,
            "{\"claimId\":"+q(e.claim().toString())+",\"attemptId\":"+q(e.attempt().toString())+
            ",\"closure\":"+q(closure.toString())+",\"state\":\"LOCAL_NONCREDIT_ATTESTED\"}"));
    }
    private void record(String actor,UUID request,String outcome,String code,String json)throws SQLException{
        try(var c=db.getConnection()){record(c,actor,request,outcome,code,json);}
    }
    private static void record(Connection c,String actor,UUID request,String outcome,String code,String json)throws SQLException{
        try(var p=c.prepareStatement("SELECT public.claim_gateway_record(?,?,?,?,?)")){
            p.setString(1,actor);p.setObject(2,request);p.setString(3,outcome);p.setString(4,code);p.setString(5,json);
            p.setQueryTimeout(Settings.queryTimeoutSeconds());p.execute();
        }
    }
    private static UUID uuid(String s){
        UUID u=UUID.fromString(s);
        if(!u.toString().equals(s))throw new IllegalArgumentException("uuid");
        return u;
    }
    private static Instant instant(String s){
        Instant t=Instant.parse(s);
        if(!t.toString().equals(s))throw new IllegalArgumentException("instant");
        return t;
    }
    private static BigDecimal amount(String s){
        if(!s.matches("[0-9]{1,16}(\\.[0-9]{1,4})?"))throw new IllegalArgumentException("amount");
        return new BigDecimal(s);
    }
    private static byte[] b64(String s){return Base64.getDecoder().decode(s);}
    private static String q(String v){
        if(v==null)return "null";
        var b=new StringBuilder("\"");
        for(int i=0;i<v.length();i++){char ch=v.charAt(i);if(ch=='"'||ch=='\\')b.append('\\').append(ch);else if(ch<32)b.append(String.format(Locale.ROOT,"\\u%04x",(int)ch));else b.append(ch);}
        return b.append('"').toString();
    }
    /** claim-gateway-production PRIVATE_CONFIG: anchor.key.id, anchor.pq.file, anchor.ec.file, page.size, poll.millis. */
    public static void main(String[] args)throws Exception{
        Settings.requireMode(RuntimeMode.PRODUCTION);RuntimeMode.requireProductionReady(System.getenv());
        if(args.length!=1)throw new IllegalArgumentException("claim-gateway-production PRIVATE_CONFIG");
        if(System.getenv().keySet().stream().anyMatch(k->k.endsWith("_DB_URL")&&!k.equals("IPN_AUTHORITY_DB_URL"))||
            System.getenv().containsKey("IPN_OWNER_URL"))throw new IllegalStateException("isolated authority host required");
        Path config=Path.of(args[0]);SecretFiles.requirePrivate(config);var p=new Properties();
        try(var in=Files.newInputStream(config,LinkOption.NOFOLLOW_LINKS)){p.load(in);}
        var anchor=TrustAnchor.load(PlatformClaimService.req(p,"anchor.key.id"),Path.of(PlatformClaimService.req(p,"anchor.pq.file")),
            Path.of(PlatformClaimService.req(p,"anchor.ec.file")));
        int maxLimit=(int)Settings.Key.CLAIM_GATEWAY_BATCH.max();
        int limit=PlatformClaimService.integerOrDefault(p,"page.size",Settings.getInt(Settings.Key.CLAIM_GATEWAY_BATCH),1,maxLimit);
        int poll=PlatformClaimService.integerOrDefault(p,"poll.millis",Settings.getInt(Settings.Key.CLAIM_GATEWAY_POLL_MS),
            (int)Settings.Key.CLAIM_GATEWAY_POLL_MS.min(),(int)Settings.Key.CLAIM_GATEWAY_POLL_MS.max());
        Thread main=Thread.currentThread();
        Runtime.getRuntime().addShutdownHook(new Thread(main::interrupt));
        try(var db=Database.pooled("IPN_AUTHORITY_DB","claim-gateway",Settings.getInt(Settings.Key.POOL_AUTHORITY))){
            var worker=new ClaimGatewayWorker(db,SigningDomain.current(),anchor);
            worker.checkReady();
            try(var health=HealthServer.startIfConfigured("claim-gateway",Map.of(
                "database",HealthServer.database(db),"privileges",worker::checkReady),()->Database.poolMetrics(db))){
                if(health!=null)System.out.println("Claim gateway health endpoint active on port "+health.port());
                while(!Thread.currentThread().isInterrupted()){
                    try{
                        var result=worker.runOnce(limit);
                        if(result.examined()>0)System.out.println("Claim gateway pass: "+result);
                        if(result.examined()==limit&&result.deferred()==0)continue;
                    }catch(SQLException|RuntimeException e){System.err.println("Claim gateway pass unavailable: "+AuditLog.failureCode(e));}
                    try{Thread.sleep(poll);}
                    catch(InterruptedException interrupted){Thread.currentThread().interrupt();break;}
                }
            }
        }
    }
}
