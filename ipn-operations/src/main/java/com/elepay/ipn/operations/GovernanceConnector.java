package com.elepay.ipn.operations;

import com.elepay.ipn.kernel.*;
import com.sun.net.httpserver.*;
import javax.net.ssl.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.*;
import java.security.cert.X509Certificate;
import java.sql.Connection;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;

/** Private, one named human / one governance database role. No browser TLS or staff password accepted here. */
public final class GovernanceConnector {
    private GovernanceConnector(){}
    static final class RateLimiter {
        private final int limit;
        private long windowStart;
        private int used;
        RateLimiter(int limit){
            if(limit<1)throw new IllegalArgumentException("requestsPerSecond");
            this.limit=limit;this.windowStart=System.nanoTime();
        }
        synchronized boolean allow(){return allow(System.nanoTime());}
        synchronized boolean allow(long nowNanos){
            if(nowNanos-windowStart>=TimeUnit.SECONDS.toNanos(1)){windowStart=nowNanos;used=0;}
            if(used>=limit)return false;
            used++;return true;
        }
    }
    static void shutdown(HttpsServer server,ExecutorService exec,int drainSeconds){
        int seconds=Math.max(1,drainSeconds);
        server.stop(seconds);
        exec.shutdown();
        try{
            if(!exec.awaitTermination(seconds,TimeUnit.SECONDS))exec.shutdownNow();
        }catch(InterruptedException interrupted){
            exec.shutdownNow();
            Thread.currentThread().interrupt();
        }
    }
    private static final Set<String> READS=Set.of("review","recovery-status","lifecycle-status","fee-schedule","fee-statement","daily-statistics","tiered-participation");
    private static final Set<String> FEE_KEYS=Set.of("scheme_fee_fixed_ghs","scheme_fee_basis_points","scheme_fee_cap_ghs");
    private static final Map<String,Set<String>> ALLOWED=Map.of(
        "ipn_emergency",Set.of("pause","disable-gateway","revoke-ingress","revoke-response","recovery-begin","recovery-status","lifecycle-status","fee-schedule"),
        "ipn_maker",Set.of("propose-resume","propose-default","propose-exit","propose-fee","recovery-propose","recovery-status","lifecycle-status","fee-schedule","fee-statement","daily-statistics","tiered-participation"),
        "ipn_checker",Set.of("review","approve","recovery-approve","recovery-status","lifecycle-status","fee-schedule","fee-statement","daily-statistics","tiered-participation"));
    public static void main(String[] args)throws Exception{
        Settings.requireMode(RuntimeMode.PRODUCTION);RuntimeMode.requireProductionReady(System.getenv());Settings.validate();
        if(args.length!=1)throw new IllegalArgumentException("private configuration file required");
        var cfg=new Properties();Path file=Path.of(args[0]);SecretFiles.requirePrivate(file);
        try(var in=Files.newInputStream(file,LinkOption.NOFOLLOW_LINKS)){cfg.load(in);}
        String role=get(cfg,"operator.role"),staff=get(cfg,"operator.user"),staffPin=get(cfg,"operator.fingerprint"),
            portalPin=get(cfg,"portal.client.fingerprint"),login=get(cfg,"operator.db.login");
        if(!ALLOWED.containsKey(role)||!staff.matches("[A-Za-z0-9._@-]{1,100}")||!staffPin.matches("[0-9a-f]{64}")||!portalPin.matches("[0-9a-f]{64}"))
            throw new IllegalArgumentException("invalid operator binding");
        if(!login.equals(System.getenv("IPN_GOVERNANCE_DB_USER")))throw new IllegalArgumentException("named database login mismatch");
        for(String k:System.getenv().keySet())if(k.endsWith("_DB_URL")&&!k.equals("IPN_GOVERNANCE_DB_URL")||k.equals("IPN_OWNER_URL"))
            throw new IllegalArgumentException("unrelated database credential forbidden");
        Path journal=Path.of(get(cfg,"journal.directory"));
        if(!Files.isDirectory(journal,LinkOption.NOFOLLOW_LINKS)||!Files.getPosixFilePermissions(journal).equals(PosixFilePermissions.fromString("rwx------")))
            throw new IllegalArgumentException("private durable journal directory required");
        var source=Database.dataSource("IPN_GOVERNANCE_DB");
        try(var c=source.getConnection()){SigningDomain.current().requireDatabase(c);identity(c,login,role);}
        String authority=get(cfg,"host.authority");
        var address=InetAddress.getByName(get(cfg,"bind.address"));if(address.isAnyLocalAddress())throw new IllegalArgumentException("explicit bind required");
        int port=number(cfg,"bind.port",1,65535);
        int workers=number(cfg,"workers",1,Math.toIntExact(Settings.Key.PLATFORM_WORKERS.max()));
        int queue=number(cfg,"queue",1,Math.toIntExact(Settings.Key.GATEWAY_QUEUE.max()));
        int requestsPerSecond=optionalNumber(cfg,"requestsPerSecond",Settings.getInt(Settings.Key.GATEWAY_REQUESTS_PER_SECOND),
            Math.toIntExact(Settings.Key.GATEWAY_REQUESTS_PER_SECOND.min()),Math.toIntExact(Settings.Key.GATEWAY_REQUESTS_PER_SECOND.max()));
        int maxCommandBytes=optionalNumber(cfg,"maxCommandBytes",2048,512,ProtocolLimits.MAX_MESSAGE_BYTES);
        int maxReplyBytes=optionalNumber(cfg,"maxReplyBytes",Settings.getInt(Settings.Key.EVIDENCE_MAX_PAYLOAD_BYTES),
            Math.toIntExact(Settings.Key.EVIDENCE_MAX_PAYLOAD_BYTES.min()),Math.toIntExact(Settings.Key.EVIDENCE_MAX_PAYLOAD_BYTES.max()));
        var limiter=new RateLimiter(requestsPerSecond);
        for(String name:List.of("maxReqTime","maxRspTime","maxReqHeaders","maxConnections"))
            System.setProperty("sun.net.httpserver."+name,Integer.toString(number(cfg,name,1,4096)));
        var server=HttpsServer.create(new InetSocketAddress(address,port),queue);
        var tls=tls(cfg);server.setHttpsConfigurator(new HttpsConfigurator(tls){
            @Override public void configure(HttpsParameters p){var a=getSSLContext().getDefaultSSLParameters();
                a.setProtocols(new String[]{"TLSv1.3"});a.setNeedClientAuth(true);p.setSSLParameters(a);}
        });
        var exec=new ThreadPoolExecutor(workers,workers,0,TimeUnit.SECONDS,new ArrayBlockingQueue<>(queue),new ThreadPoolExecutor.AbortPolicy());
        server.setExecutor(exec);server.createContext("/action/governance",exchange->{
            try{
                var x=(HttpsExchange)exchange;
                if(!"TLSv1.3".equals(x.getSSLSession().getProtocol())){send(x,403,"{}");return;}
                var cert=(X509Certificate)x.getSSLSession().getPeerCertificates()[0];cert.checkValidity();
                String pin=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(cert.getEncoded()));
                if(!MessageDigest.isEqual(portalPin.getBytes(StandardCharsets.US_ASCII),pin.getBytes(StandardCharsets.US_ASCII))
                    ||!authority.equalsIgnoreCase(x.getRequestHeaders().getFirst("Host"))||
                    !"POST".equals(x.getRequestMethod())||!"/action/governance".equals(x.getRequestURI().getRawPath())||
                    x.getRequestURI().getRawQuery()!=null||!"text/plain".equals(x.getRequestHeaders().getFirst("Content-Type"))){
                    send(x,403,"{}");return;
                }
                if(!limiter.allow()){send(x,429,"{}");return;}
                byte[] raw=x.getRequestBody().readNBytes(maxCommandBytes+1);if(raw.length>maxCommandBytes){send(x,400,"{}");return;}
                String[] a=new String(raw,StandardCharsets.US_ASCII).split("\\|",-1);
                if(a.length!=8||!staff.equals(a[1])
                    ||!MessageDigest.isEqual(staffPin.getBytes(StandardCharsets.US_ASCII),a[2].getBytes(StandardCharsets.US_ASCII))
                    ||!ALLOWED.get(role).contains(a[3])){send(x,403,"{}");return;}
                String scope=uuid(a[0]).toString(),op=a[3],request=uuid(a[4]).toString();
                String reference=a[5],target=a[6],detail=a[7];validate(op,reference,target,detail);
                boolean write=!READS.contains(op);
                if(write&&!reserve(journal,request,login,op)){send(x,200,result(scope,op,request,"UNKNOWN","Previously attempted. Reconcile the durable governance record; do not repeat."));return;}
                try(var c=source.getConnection()){
                    c.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);c.setAutoCommit(false);
                    try{
                        Settings.applyTransactionTimeouts(c);SigningDomain.current().requireDatabase(c);identity(c,login,role);
                        Object value=execute(c,op,reference,target,detail);
                        String output=ReportRows.supports(op)?ReportRows.encode(op,(List<?>)value):String.valueOf(value);
                        if(output.getBytes(StandardCharsets.UTF_8).length>maxReplyBytes)throw new IOException("result too large; narrow report period");
                        c.commit();
                        System.out.println("GOVERNANCE_PORTAL "+Instant.now()+" login="+login+" operation="+op+" request="+request);
                        send(x,200,result(scope,op,request,write?"COMMITTED":"READ",output));
                    }catch(Exception failure){
                        try{c.rollback();}catch(java.sql.SQLException rollback){failure.addSuppressed(rollback);}
                        System.err.println("Governance action failed ("+op+"): "+com.elepay.ipn.kernel.AuditLog.failureCode(failure));
                        send(x,200,result(scope,op,request,"UNKNOWN","No verified result. Inspect existing governance records before repeating an action."));
                    }
                }
            }catch(IllegalArgumentException bad){send(exchange,400,"{}");}
            catch(Exception unavailable){
                System.err.println("Governance connector error: "+com.elepay.ipn.kernel.AuditLog.failureCode(unavailable));
                send(exchange,503,"{}");
            }
            finally{exchange.close();}
        });
        Runtime.getRuntime().addShutdownHook(new Thread(()->shutdown(server,exec,Settings.getInt(Settings.Key.HTTP_SHUTDOWN_DRAIN_SECONDS)),"governance-connector-shutdown"));
        server.start();
        System.out.println("Private named governance connector listening");
    }
    static void validate(String op,String ref,String target,String detail){
        switch(op){
            case "pause","disable-gateway","revoke-ingress","revoke-response" -> {
                empty(ref);scope(target,op.equals("pause"));ticket(detail);
            }
            case "propose-resume","propose-default","propose-exit" -> {
                uuid(ref);scope(target,op.equals("propose-resume"));ticket(detail);
            }
            case "propose-fee" -> {
                uuid(ref);feeTarget(target);ticket(detail);
            }
            case "review" -> {uuid(ref);empty(target);empty(detail);}
            case "approve" -> {uuid(ref);empty(target);digest(detail);}
            case "recovery-begin" -> {empty(ref);empty(target);ticket(detail);}
            case "recovery-propose","recovery-approve" -> {
                if(!ref.matches("[1-9][0-9]{0,18}")||Long.parseLong(ref)<1)throw new IllegalArgumentException("epoch");
                empty(target);digest(detail);
            }
            case "recovery-status","lifecycle-status","tiered-participation","fee-schedule" -> {empty(ref);empty(target);empty(detail);}
            case "fee-statement","daily-statistics" -> {
                var from=LocalDate.parse(ref);var to=LocalDate.parse(target);
                if(to.isBefore(from)||java.time.temporal.ChronoUnit.DAYS.between(from,to)>Settings.get(Settings.Key.STATISTICS_MAX_PERIOD_DAYS))throw new IllegalArgumentException("report period");
                empty(detail);
            }
            default -> throw new IllegalArgumentException("unknown action");
        }
    }
    private static Object execute(Connection c,String op,String ref,String target,String detail)throws Exception{
        return switch(op){
            case "pause" -> Governance.pause(c,target,detail);
            case "disable-gateway" -> Governance.disableGateway(c,target,detail);
            case "revoke-ingress" -> Governance.revokeParticipantCredentials(c,target,detail);
            case "revoke-response" -> Governance.revokeResponseKeys(c,target,detail);
            case "propose-resume" -> Governance.resume(c,uuid(ref),target,detail);
            case "propose-default" -> Governance.declareDefault(c,uuid(ref),target,detail);
            case "propose-exit" -> Governance.exit(c,uuid(ref),target,detail);
            case "propose-fee" -> {String[] parts=feeTarget(target);yield Governance.proposeFee(c,uuid(ref),parts[0],new java.math.BigDecimal(parts[1]),detail);}
            case "review" -> Governance.review(c,uuid(ref));
            case "approve" -> {Governance.approve(c,uuid(ref),detail);yield "approved";}
            case "recovery-begin" -> Governance.beginRecovery(c,detail);
            case "recovery-propose" -> {Governance.proposeRecovery(c,Long.parseLong(ref),detail);yield "recorded";}
            case "recovery-approve" -> {Governance.approveRecovery(c,Long.parseLong(ref),detail);yield "recorded";}
            case "recovery-status" -> Governance.recoveryStatus(c);
            case "lifecycle-status" -> Governance.lifecycle(c);
            case "tiered-participation" -> ReportRows.tiered(c);
            case "fee-schedule" -> Governance.feeSchedule(c);
            case "fee-statement" -> Governance.feeStatement(c,LocalDate.parse(ref),LocalDate.parse(target));
            case "daily-statistics" -> Governance.dailyStatistics(c,LocalDate.parse(ref),LocalDate.parse(target));
            default -> throw new IllegalArgumentException("unknown action");
        };
    }
    private static String[] feeTarget(String s){
        int sep=s.indexOf(':');
        if(sep<=0||sep!=s.lastIndexOf(':'))throw new IllegalArgumentException("fee target must be KEY:VALUE");
        String key=s.substring(0,sep),val=s.substring(sep+1);
        if(!FEE_KEYS.contains(key)||!val.matches("[0-9]{1,8}(?:\\.[0-9]{1,4})?"))throw new IllegalArgumentException("invalid fee target");
        return new String[]{key,val};
    }
    static void identity(Connection c,String login,String role)throws java.sql.SQLException{
        // Refuse shared, elevated, inherited multi-role or impersonated sessions.
        try(var p=c.prepareStatement("""
            SELECT session_user::text,current_user::text,rolsuper,rolcreaterole,rolcreatedb,rolreplication,rolbypassrls,
                pg_has_role(session_user,'ipn_maker','MEMBER'),pg_has_role(session_user,'ipn_checker','MEMBER'),
                pg_has_role(session_user,'ipn_emergency','MEMBER'),
                pg_has_role(session_user,'ipn_app','MEMBER'),
                EXISTS(SELECT 1 FROM pg_database WHERE datname=current_database() AND datdba=(SELECT oid FROM pg_roles WHERE rolname=session_user))
            FROM pg_roles WHERE rolname=session_user
            """);var r=p.executeQuery()){
            if(!r.next()||!login.equals(r.getString(1))||!login.equals(r.getString(2))||
                r.getBoolean(3)||r.getBoolean(4)||r.getBoolean(5)||r.getBoolean(6)||r.getBoolean(7)||
                r.getBoolean(11)||r.getBoolean(12)||
                r.getBoolean(8)!=role.equals("ipn_maker")||r.getBoolean(9)!=role.equals("ipn_checker")||
                r.getBoolean(10)!=role.equals("ipn_emergency"))throw new java.sql.SQLException("governance login isolation check failed","42501");
        }
    }
    private static boolean reserve(Path dir,String id,String login,String op)throws IOException{
        try(var channel=java.nio.channels.FileChannel.open(dir.resolve(id+".attempt"),
            Set.of(StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE,LinkOption.NOFOLLOW_LINKS),
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))){
            var b=StandardCharsets.UTF_8.encode(login+"|"+op+"|"+Instant.now()+"\n");while(b.hasRemaining())channel.write(b);channel.force(true);
        }catch(FileAlreadyExistsException used){return false;}
        try(var channel=java.nio.channels.FileChannel.open(dir,StandardOpenOption.READ)){channel.force(true);}return true;
    }
    private static UUID uuid(String s){var id=UUID.fromString(s);if(!id.toString().equals(s))throw new IllegalArgumentException("UUID");return id;}
    private static void empty(String s){if(!s.isEmpty())throw new IllegalArgumentException("unexpected field");}
    private static void scope(String s,boolean global){if(global&&"*".equals(s))return;ParticipantProtocol.validateActor(s);}
    private static void digest(String s){if(!s.matches("[0-9a-f]{64}"))throw new IllegalArgumentException("digest");}
    private static void ticket(String s){if(!s.matches("[A-Za-z0-9._:@-]{1,128}"))throw new IllegalArgumentException("ticket identifier");}
    private static String result(String scope,String op,String id,String state,String output){
        return "{\"schema\":\"ipn-portal-governance-v1\",\"scope\":\""+scope+"\",\"operation\":\""+op+
            "\",\"requestId\":\""+id+"\",\"state\":\""+state+"\",\"outputBase64\":\""+
            Base64.getEncoder().encodeToString(output.getBytes(StandardCharsets.UTF_8))+"\"}";
    }
    private static void send(HttpExchange x,int code,String body)throws IOException{
        byte[] bytes=body.getBytes(StandardCharsets.UTF_8);x.getResponseHeaders().set("Content-Type","application/json");
        x.getResponseHeaders().set("Cache-Control","no-store");x.getResponseHeaders().set("X-Content-Type-Options","nosniff");
        x.sendResponseHeaders(code,bytes.length);x.getResponseBody().write(bytes);
    }
    private static String get(Properties p,String key){String v=p.getProperty(key);if(v==null||v.isBlank())throw new IllegalArgumentException("missing "+key);return v;}
    private static int number(Properties p,String key,int min,int max){int n=Integer.parseInt(get(p,key));if(n<min||n>max)throw new IllegalArgumentException(key);return n;}
    private static int optionalNumber(Properties p,String key,int defaultValue,int min,int max){
        String v=p.getProperty(key);
        if(v==null||v.isBlank())return defaultValue;
        int n=Integer.parseInt(v.strip());if(n<min||n>max)throw new IllegalArgumentException(key);return n;
    }
    private static SSLContext tls(Properties p)throws Exception{
        char[] kp=SecretFiles.readChars(Path.of(get(p,"tls.key.password.file"))),tp=SecretFiles.readChars(Path.of(get(p,"tls.trust.password.file")));
        try{
            Path keyFile=Path.of(get(p,"tls.keystore"));SecretFiles.requirePrivate(keyFile);
            var ks=KeyStore.getInstance("PKCS12");try(var in=Files.newInputStream(keyFile,LinkOption.NOFOLLOW_LINKS)){ks.load(in,kp);}
            var ts=KeyStore.getInstance("PKCS12");try(var in=Files.newInputStream(Path.of(get(p,"tls.truststore")),LinkOption.NOFOLLOW_LINKS)){ts.load(in,tp);}
            var km=KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());km.init(ks,kp);
            var tm=TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());tm.init(ts);
            var ctx=SSLContext.getInstance("TLSv1.3");ctx.init(km.getKeyManagers(),tm.getTrustManagers(),null);return ctx;
        }finally{Arrays.fill(kp,'\0');Arrays.fill(tp,'\0');}
    }
}
