package com.elepay.ipn.authority;

import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.iso.IsoEnvelope;
import com.elepay.ipn.iso.IsoProfile;
import com.elepay.ipn.kernel.Database;
import com.elepay.ipn.kernel.ParticipantProtocol;
import com.elepay.ipn.kernel.TransferInstruction;
import com.elepay.ipn.kernel.VerifiedInbox;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.nio.charset.StandardCharsets;
import javax.sql.DataSource;

/** Isolated verifier. No private bank keys, financial procedures or money table access. */
public final class IndependentAuthority {
    @FunctionalInterface
    interface EnvelopeVerifier{
        IsoProfile.Message verify(String operation,String actor,java.time.Instant signedAt,byte[] exactSignedBody)
            throws java.io.IOException,javax.xml.parsers.ParserConfigurationException;
    }
    private final DataSource db;
    private final EnvelopeVerifier verifier;
    private final boolean fixtureOperations;
    /** Scheme authority keys used to check identity providers' signed national ID results; null = cannot check. */
    private final com.elepay.ipn.proof.TrustAnchor identityAnchor;
    public IndependentAuthority(DataSource db,IsoProfile profile){this(db,profile,false);}
    public IndependentAuthority(DataSource db,IsoProfile profile,boolean fixtureOperations){this(db,profile,fixtureOperations,null);}
    public IndependentAuthority(DataSource db,IsoProfile profile,boolean fixtureOperations,com.elepay.ipn.proof.TrustAnchor identityAnchor){
        this(db,new IsoEnvelope(profile)::verify,fixtureOperations,identityAnchor);
    }
    IndependentAuthority(DataSource db,EnvelopeVerifier verifier,boolean fixtureOperations,com.elepay.ipn.proof.TrustAnchor identityAnchor){
        this.db=db;this.verifier=java.util.Objects.requireNonNull(verifier);this.fixtureOperations=fixtureOperations;this.identityAnchor=identityAnchor;
    }
    public void checkReady()throws SQLException{
        com.elepay.ipn.kernel.WorkerRecovery.check(db);
        try(var c=db.getConnection();var s=c.createStatement()){
            s.setQueryTimeout(Settings.queryTimeoutSeconds());
            try(var r=s.executeQuery("""
                SELECT authority_role_ok() AND NOT has_schema_privilege(session_user,'public','CREATE')
                AND NOT has_function_privilege(session_user,'public.ipn_reserve(text,text,uuid,numeric,text,uuid)','EXECUTE')
                AND NOT has_function_privilege(session_user,'public.ipn_decide(text,uuid,boolean)','EXECUTE')
                AND NOT EXISTS(SELECT 1 FROM pg_class t JOIN pg_namespace n ON n.oid=t.relnamespace
                WHERE n.nspname='public' AND t.relkind IN ('r','p','v','m','f') AND
                 (has_table_privilege(session_user,t.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
                 OR has_any_column_privilege(session_user,t.oid,'SELECT,INSERT,UPDATE,REFERENCES')))
                """)){if(!r.next()||!r.getBoolean(1))throw new IllegalStateException("independent authority role required");}
        }
    }
    /**
     * Verifies one admitted message and records the verdict, then wakes that bank's clearing worker after the
     * commit (V063). If verification fails the queue claim is released so another pass, or another authority
     * process, takes it at once.
     */
    public void verify(String actor,UUID request)throws SQLException{
        try{verifyOnce(actor,request);}
        catch(SQLException|RuntimeException failure){
            try(var c=db.getConnection();var p=c.prepareStatement("SELECT authority_release(?,?)")){
                p.setQueryTimeout(Settings.queryTimeoutSeconds());p.setString(1,actor);p.setObject(2,request);p.execute();
            }catch(SQLException release){failure.addSuppressed(release);}
            throw failure;
        }
    }
    private void verifyOnce(String actor,UUID request)throws SQLException{
        if(Settings.requireOperationalMode()==com.elepay.ipn.kernel.RuntimeMode.PRODUCTION&&fixtureOperations)throw new IllegalStateException("fixture authority forbidden in production");
        long started=System.nanoTime();
        try(var c=db.getConnection()){
            c.setAutoCommit(false);
            try{
                Settings.applyTransactionTimeouts(c);
                try(var p=c.prepareStatement("SELECT authority_committed(?,?)")){
                    p.setString(1,actor);p.setObject(2,request);
                    try(var r=p.executeQuery()){if(r.next()&&r.getBoolean(1)){commitAndWake(c,actor);com.elepay.ipn.kernel.AuditLog.event("authority.request",actor,request,null,"replay",started,null);return;}}
                }
                var e=VerifiedInbox.read(c,actor,request);
                if(!e.valid()){
                    try(var p=c.prepareStatement("SELECT authority_ignore(?,?)")){p.setString(1,actor);p.setObject(2,request);p.execute();}
                    commitAndWake(c,actor);com.elepay.ipn.kernel.AuditLog.event("authority.request",actor,request,null,"IGNORED",started,null);return;
                }
                var m=e.message();Map<String,String> f=new LinkedHashMap<>();
                String kind=classify(actor,m,f);
                try(var p=c.prepareStatement("SELECT authority_record(?,?,?,?::jsonb)")){
                    p.setString(1,actor);p.setObject(2,request);p.setString(3,kind);p.setString(4,json(f));p.execute();
                }
                commitAndWake(c,actor);com.elepay.ipn.kernel.AuditLog.event("authority.request",actor,request,null,kind,started,m.operation());
            }catch(SQLException|RuntimeException|Error bad){try{c.rollback();}catch(SQLException rollback){bad.addSuppressed(rollback);}throw bad;}
        }catch(SQLException|RuntimeException|Error failure){
            com.elepay.ipn.kernel.AuditLog.event("authority.attempt",actor,request,null,com.elepay.ipn.kernel.AuditLog.failureCode(failure),started,null);throw failure;
        }
    }
    String classify(String actor,com.elepay.ipn.kernel.HybridVerifier.Message m,Map<String,String> f){
        f.put("operation",m.operation());
        String kind="IGNORED";
        try{
            if("ipn.customer.review".equals(m.operation())){
                ParticipantProtocol.validateBody(m.operation(),m.body());kind="REVIEW";
            }else if(fixtureOperations&&"ipn.transfer".equals(m.operation())){
                var t=TransferInstruction.parse(m.body());
                if(t!=null&&actor.equals(t.sender())){kind="DEBIT";f.put("receiver",t.receiver());f.put("transfer",t.id().toString());f.put("amount",t.amount().toPlainString());}
            }else if(fixtureOperations&&"ipn.decision".equals(m.operation())){
                String[] p=new String(m.body(),StandardCharsets.US_ASCII).split("\\|",-1);
                if(p.length==2&&UUID.fromString(p[0]).toString().equals(p[0])&&java.util.Set.of("ACCEPT","REJECT").contains(p[1])){
                    kind=p[1];f.put("transfer",p[0]);
                }
            }else{
                var parsed=verifier.verify(m.operation(),actor,m.timestamp(),m.body());
                if(parsed instanceof IsoProfile.Credit x){
                    kind="DEBIT";f.put("receiver",x.receiver());f.put("transfer",x.uetr().toString());f.put("amount",x.amount().toPlainString());
                    f.put("debtorAgent",x.debtorAgent());f.put("creditorAgent",x.creditorAgent());
                    f.put("digest",IsoProfile.digest(m.body()));f.put("message",x.messageId());f.put("end",x.endToEnd());f.put("transaction",x.transactionId());
                    var ctx=x.customerContext();f.put("payer",x.debtorAccount());f.put("payee",x.creditorAccount());f.put("channel",ctx.channel());
                    f.put("added",str(ctx.payeeAdded()));f.put("verification",str(ctx.verificationRef()));f.put("verified",str(ctx.verifiedAt()));
                    if("BRANCH".equals(ctx.channel()))identity(f,actor,x,ctx);
                }else if(parsed instanceof IsoProfile.PaymentReturn x){
                    kind="DEBIT";f.put("receiver",x.receiver());f.put("amount",x.amount().toPlainString());f.put("digest",IsoProfile.digest(m.body()));
                    f.put("message",x.messageId());f.put("returnId",x.returnId());f.put("original",x.uetr().toString());
                    f.put("originalAmount",x.originalAmount().toPlainString());f.put("originalMessage",x.original().messageId());
                    f.put("originalEnd",x.original().endToEnd());f.put("originalTransaction",x.original().transactionId());
                }else if(parsed instanceof IsoProfile.Status x&&java.util.Set.of("ACSP","RJCT").contains(x.code())){
                    kind="ACSP".equals(x.code())?"ACCEPT":"REJECT";var o=x.original();
                    f.put("originalVersion",o.version());f.put("transfer",str(o.uetr()));f.put("message",o.messageId());f.put("end",o.endToEnd());f.put("transaction",o.transactionId());
                }
            }
        }catch(IllegalStateException misconfigured){
            // Process misconfiguration (e.g. missing IPN_ISO_BIZ_SVC) must propagate and never be committed as IGNORED.
            throw misconfigured;
        }catch(RuntimeException|java.io.IOException|javax.xml.parsers.ParserConfigurationException bad){
            // Anything the verifier cannot fully parse is evidence of nothing: record IGNORED (fail closed)
            // instead of leaving it pending, where it would be retried forever at the head of the queue.
            kind="IGNORED";f.clear();f.put("operation",m.operation());
        }
        return kind;
    }
    private static void commitAndWake(java.sql.Connection c,String actor)throws SQLException{
        c.commit();
        // Reuse the connection only after the verdict is durable; NOTIFY remains its own transaction.
        Database.wakeAfterCommit(c,"SELECT authority_wake(?)",actor);
    }
    /**
     * Branch payments: the identity provider's signed result must verify against the scheme authority, be issued
     * to this sending bank, match the supplement's reference, time and document, and be bound to exactly this
     * payment. The outcome goes into the authorization terms; the database refuses anything but VERIFIED
     * (branch_identity_attestation_required) and uses the subject for account-holder checks.
     */
    private void identity(Map<String,String> f,String actor,IsoProfile.Credit x,com.elepay.ipn.iso.CustomerPaymentControl.Context ctx){
        String encoded=ctx.identityAttestation();
        if(encoded==null){f.put("identity","ABSENT");return;}
        if(identityAnchor==null){f.put("identity","UNCHECKED");return;}
        String why;com.elepay.ipn.proof.IdentityVerification v=null;
        String version=null;
        try{
            v=com.elepay.ipn.proof.IdentityVerification.decode(encoded);
            why=v.verify(identityAnchor);
            if(why==null&&!v.bank().equals(actor))why="issued to another bank";
            if(why==null&&(!v.reference().equals(ctx.verificationRef())||!v.verifiedAt().equals(ctx.verifiedAt())||!v.document().equals(ctx.document())))
                why="does not match the payment's verification reference, time or document";
            if(why==null){
                String v2=com.elepay.ipn.proof.IdentityVerification.challengeV2(
                    actor,x.receiver(),x.debtorAgent(),x.creditorAgent(),x.uetr(),x.amount(),x.debtorAccount(),x.creditorAccount());
                boolean sponsored=!actor.equals(x.debtorAgent())||!x.receiver().equals(x.creditorAgent());
                if(v.challenge().equals(v2)){
                    version="V2";
                }else if(!sponsored&&v.challenge().equals(
                        com.elepay.ipn.proof.IdentityVerification.challenge(actor,x.uetr(),x.amount(),x.receiver(),x.debtorAccount(),x.creditorAccount()))){
                    version="V1";
                }else{
                    why="was made for a different payment";
                }
            }
        }catch(RuntimeException e){why="unreadable";}
        if(why==null){
            f.put("identity","VERIFIED");f.put("identityProvider",v.provider());f.put("identitySubject",v.subject());
            f.put("identityChallengeVersion",version);
        }
        else{f.put("identity","INVALID");f.put("identityError",why);}
    }
    private static String str(Object v){return v==null?null:v.toString();}
    private static String json(Map<String,String> fields){
        var b=new StringBuilder("{");
        for(var e:fields.entrySet()){if(b.length()>1)b.append(',');b.append(quote(e.getKey())).append(':').append(quote(e.getValue()));}
        return b.append('}').toString();
    }
    private static String quote(String v){
        if(v==null)return "null";
        var b=new StringBuilder("\"");
        for(int i=0;i<v.length();i++){char ch=v.charAt(i);if(ch=='"'||ch=='\\')b.append('\\').append(ch);else if(ch<32)b.append(String.format(java.util.Locale.ROOT,"\\u%04x",(int)ch));else b.append(ch);}
        return b.append('"').toString();
    }
    public static void main(String[] args)throws Exception{
        Settings.requireMode(com.elepay.ipn.kernel.RuntimeMode.DEVELOPMENT);
        run(args);
    }
    public static void productionMain(String[] args)throws Exception{
        Settings.requireMode(com.elepay.ipn.kernel.RuntimeMode.PRODUCTION);
        com.elepay.ipn.kernel.RuntimeMode.requireProductionReady(System.getenv());
        run(args);
    }
    private static void run(String[] args)throws Exception{
        Settings.requireOperationalMode();
        if(args.length!=0)throw new IllegalArgumentException("takes no arguments");
        // Production is not ready unless the independent authority can verify branch identity evidence.
        String anchorId=System.getenv("IPN_AUTHORITY_ANCHOR_KEY_ID");
        var anchor=anchorId==null||anchorId.isBlank()?null:com.elepay.ipn.proof.TrustAnchor.load(anchorId,
            java.nio.file.Path.of(System.getenv("IPN_AUTHORITY_ANCHOR_PQ")),java.nio.file.Path.of(System.getenv("IPN_AUTHORITY_ANCHOR_EC")));
        if(anchor==null&&com.elepay.ipn.kernel.RuntimeMode.isProduction())
            throw new IllegalStateException("IPN_AUTHORITY_ANCHOR_KEY_ID and pinned scheme authority public keys are required in production");
        if(anchor==null)System.err.println("Authority: no IPN_AUTHORITY_ANCHOR_KEY_ID; branch identity verifications cannot be checked and branch payments will be refused");
        int threads=Settings.getInt(Settings.Key.AUTHORITY_VERIFY_THREADS);
        if(threads+1>Settings.getInt(Settings.Key.POOL_AUTHORITY))
            throw new IllegalStateException("IPN_AUTHORITY_VERIFY_THREADS must be below IPN_POOL_AUTHORITY (one connection fetches work)");
        try(var db=Database.pooled("IPN_AUTHORITY_DB","authority",Settings.getInt(Settings.Key.POOL_AUTHORITY))){
        var service=new IndependentAuthority(db,new IsoProfile(),false,anchor);service.checkReady();
        // Share only the precompiled, pinned schemas. Each validation still creates its own hardened
        // parser and each verification opens its own database transaction.
        var executorWait=new com.elepay.ipn.kernel.WorkerTelemetry.ExecutorWait();
        try(var health=com.elepay.ipn.kernel.HealthServer.startIfConfigured("authority",java.util.Map.of(
            "database",com.elepay.ipn.kernel.HealthServer.database(db),"privileges",service::checkReady),()->Database.poolMetrics(db)+executorWait.export())){
        if(health!=null)System.out.println("Authority health endpoint active on port "+health.port());
        // V062: admitted financial messages notify the authority's private channel, so it starts at once; the
        // poll interval is only a fallback for a lost notification. Notifications carry no data: work is still
        // taken from authority_pending() with all its checks.
        try(var wakeups=new com.elepay.ipn.kernel.DatabaseWakeups("authority",Database.dataSource("IPN_AUTHORITY_DB"),c->{
                try(var p=c.prepareStatement("SELECT authority_notify_channel()");var r=p.executeQuery()){r.next();return r.getString(1);}});
            var pool=java.util.concurrent.Executors.newFixedThreadPool(threads,Thread.ofPlatform().name("ipn-authority-verify-",0).factory())){
        var inFlight=new java.util.concurrent.atomic.AtomicInteger();
        var slot=new Object();
        while(!Thread.currentThread().isInterrupted()){
            synchronized(slot){
                while(inFlight.get()>=threads&&!Thread.currentThread().isInterrupted()){
                    try{slot.wait();}
                    catch(InterruptedException interrupted){Thread.currentThread().interrupt();break;}
                }
            }
            if(Thread.currentThread().isInterrupted())break;
            long seen=wakeups.generation();
            var pending=new java.util.ArrayList<Map.Entry<String,UUID>>();
            try(var c=db.getConnection();var p=c.prepareStatement("SELECT * FROM authority_pending()")){
                p.setQueryTimeout(Settings.queryTimeoutSeconds());
                try(var r=p.executeQuery()){while(r.next())pending.add(Map.entry(r.getString(1),r.getObject(2,UUID.class)));}
            }catch(SQLException|RuntimeException failure){
                System.err.println("Authority poll deferred: "+com.elepay.ipn.kernel.AuditLog.failureCode(failure));
                try{wakeups.awaitAfter(seen,Settings.get(Settings.Key.AUTHORITY_POLL_MS));}
                catch(InterruptedException interrupted){Thread.currentThread().interrupt();break;}
                continue;
            }
            if(pending.isEmpty()){
                try{wakeups.awaitAfter(seen,Settings.get(Settings.Key.AUTHORITY_POLL_MS));}
                catch(InterruptedException e){Thread.currentThread().interrupt();break;}
                continue;
            }
            for(var next:pending){
                long submitted=System.nanoTime();
                inFlight.incrementAndGet();
                pool.submit(()->{
                    long started=System.nanoTime();executorWait.record(started-submitted);
                    try{service.verify(next.getKey(),next.getValue());
                        com.elepay.ipn.kernel.AuditLog.event("authority.verify",next.getKey(),next.getValue(),null,"VERIFIED",started,null);}
                    catch(SQLException e){System.err.println("Authority deferred: "+e.getSQLState());}
                    catch(RuntimeException e){System.err.println("Authority deferred: "+e.getClass().getSimpleName());} // one message must not stop verification for every bank
                    finally{
                        if(inFlight.decrementAndGet()<threads){synchronized(slot){slot.notifyAll();}}
                    }
                });
            }
        }
        }
        }
        }
    }
}
