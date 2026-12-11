package com.elepay.ipn.portal;

import com.elepay.ipn.proof.*;

import com.elepay.ipn.kernel.ParticipantProtocol;
import com.elepay.ipn.kernel.ResponseSigningBackend;
import com.elepay.ipn.kernel.RuntimeMode;
import com.elepay.ipn.kernel.SecretFiles;
import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.kernel.SigningDomain;
import com.sun.net.httpserver.*;
import javax.net.ssl.*;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.io.*;
import java.net.*;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.security.cert.X509Certificate;
import java.security.spec.X509EncodedKeySpec;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.regex.Pattern;

/** Institutional presentation roles only. No SQL, ledger, money movement or governance authority.
 * The portal and read connector must run as different OS identities on separate trust boundaries.
 */
public final class PortalService {
    private PortalService(){}
    private static final int MAX_COMMAND=2048;
    private static final int MIN_KDF=600_000;
    static final String CONTENT_SECURITY_POLICY=
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "+
        "img-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
    private static int maxReplyBytes(){
        return Settings.getInt(Settings.Key.PORTAL_MAX_REPLY_BYTES);
    }
    private static int maxBatchBytes(){
        return Math.max(65536,PlatformPayoutClient.maxBatchItems()*656);
    }
    private static final Map<String,String> ASSETS=Map.of("/","index.html","/index.html","index.html",
        "/portal.css","portal.css","/portal.js","portal.js","/portal-model.mjs","portal-model.mjs");
    private static final Map<String,PortalReads.Read> READS=Map.of("liquidity",PortalReads.Read.LIQUIDITY,
        "events",PortalReads.Read.EVENTS,"risk",PortalReads.Read.RISK,"liquidityAlerts",PortalReads.Read.LIQUIDITY_ALERTS,
        "directory",PortalReads.Read.DIRECTORY);
    private static final Map<String,PortalReads.Inquiry> INQUIRIES=Map.of("request",PortalReads.Inquiry.REQUEST,
        "review",PortalReads.Inquiry.REVIEW,"finality",PortalReads.Inquiry.FINALITY,"claimStatus",PortalReads.Inquiry.CLAIM_STATUS,"claimResult",PortalReads.Inquiry.CLAIM_RESULT,"claimLocalDispatch",PortalReads.Inquiry.CLAIM_LOCAL_DISPATCH);
    private static final Pattern REQUEST=Pattern.compile("\\{\"kind\":\"([a-zA-Z]+)\",\"reference\":\"([0-9a-f-]{36})\"\\}");
    private static final Pattern REVIEW_REQUEST=Pattern.compile("\\{\"transferId\":\"([0-9a-f-]{36})\",\"decision\":\"(APPROVE|DENY)\",\"grantId\":\"([0-9a-f-]{36})\"\\}");
    private static final Pattern FINGERPRINT=Pattern.compile("[0-9a-f]{64}");
    private static final Pattern USER=Pattern.compile("[A-Za-z0-9._@-]{1,100}");
    private static final SecureRandom RANDOM=new SecureRandom();

    public static void main(String[] args)throws Exception{
        if(args.length==1&&"password-hash".equals(args[0])){
            var console=System.console();if(console==null)throw new IllegalStateException("interactive console required");
            char[] password=console.readPassword("Staff password: ");
            try{
                if(password==null||password.length<16)throw new IllegalArgumentException("minimum 16 characters");
                byte[] salt=new byte[32];RANDOM.nextBytes(salt);
                System.out.println(MIN_KDF+"|"+Base64.getEncoder().encodeToString(salt)+"|"+
                    Base64.getEncoder().encodeToString(derive(password,salt,MIN_KDF)));
            }finally{if(password!=null)Arrays.fill(password,'\0');}
            return;
        }
        RuntimeMode.require(RuntimeMode.PRODUCTION);
        RuntimeMode.requireProductionReady(System.getenv());
        if(args.length!=2||!Set.of("portal","connector","review-connector","claim-submission-connector","developer-connector","platform-connector","platform-fx-connector","platform-payout-connector","platform-batch-connector").contains(args[0]))
            throw new IllegalArgumentException("Usage: PortalService portal|connector|review-connector|claim-submission-connector|developer-connector|platform-connector|platform-fx-connector|platform-payout-connector|platform-batch-connector PRIVATE_CONFIG_FILE, or password-hash");
        var config=new Config(Path.of(args[1]));
        // A portal role is never allowed to inherit a core, gateway or signer credential environment.
        for(String key:System.getenv().keySet())if(key.endsWith("_DB_URL")||key.endsWith("_DB_USER")||key.endsWith("_DB_PASSWORD")||
            key.endsWith("_DB_PASSWORD_FILE")||key.startsWith("IPN_OWNER_"))
            throw new IllegalStateException("database credentials forbidden in presentation role");
        if("portal".equals(args[0]))startPortal(config);else if("platform-connector".equals(args[0]))startPlatformConnector(config);else if("platform-fx-connector".equals(args[0]))startPlatformFxConnector(config);else if("platform-payout-connector".equals(args[0]))startPlatformPayoutConnector(config);else if("platform-batch-connector".equals(args[0]))startPlatformBatchConnector(config);else startConnector(config,"review-connector".equals(args[0]),"developer-connector".equals(args[0]),"claim-submission-connector".equals(args[0]));
    }
    /** Reject inactive or conflicting mode-specific configuration before loading credentials or listening. */
    static void validatePortalMode(Properties p){
        if(p.stringPropertyNames().stream().anyMatch(k->k.startsWith("platform.payout.connector.")||k.startsWith("platform.batch.connector.")))
            throw new IllegalArgumentException("Raw identity payout intake is backend-only; configure platform monitoring instead.");

        var modeKeys=List.of("connector.origin","operator.connector.origin","publication.file",
            "onboarding.challenge.directory","developer.connector.origin","platform.connector.origin","platform.fx.connector.origin","platform.payout.connector.origin","platform.batch.connector.origin");
        if(modeKeys.stream().filter(p::containsKey).count()!=1)
            throw new IllegalArgumentException("exactly one portal deployment mode required");
        var allowed=new HashSet<String>();
        if(p.containsKey("connector.origin"))allowed.addAll(List.of("connector.","review.connector.","claim.connector."));
        if(p.containsKey("operator.connector.origin"))allowed.addAll(List.of("operator.connector.","network-telemetry.","durable-telemetry.","reconciliation.","incidents."));
        if(p.containsKey("publication.file"))allowed.addAll(List.of("publication.","reconciliation.","incidents."));
        if(p.containsKey("onboarding.challenge.directory"))allowed.add("onboarding.");
        if(p.containsKey("developer.connector.origin"))allowed.add("developer.");
        if(p.containsKey("platform.connector.origin"))allowed.add("platform.connector.");
        if(p.containsKey("platform.fx.connector.origin"))allowed.add("platform.fx.connector.");
        if(p.containsKey("platform.payout.connector.origin"))allowed.add("platform.payout.connector.");
        if(p.containsKey("platform.batch.connector.origin"))allowed.add("platform.batch.connector.");
        var prefixes=List.of("connector.","review.connector.","claim.connector.","operator.connector.","publication.","onboarding.","developer.",
            "platform.","network-telemetry.","durable-telemetry.","reconciliation.","incidents.");
        for(String key:p.stringPropertyNames())
            if(prefixes.stream().anyMatch(key::startsWith)&&allowed.stream().noneMatch(key::startsWith))
                throw new IllegalArgumentException("inactive portal configuration: "+key);
        // These optional blocks must not silently ignore settings because their enabling key is absent.
        Map<String,String> optional=Map.of("review.connector.","review.connector.origin","claim.connector.","claim.connector.origin","network-telemetry.","network-telemetry.file",
            "durable-telemetry.","durable-telemetry.file","reconciliation.","reconciliation.file","incidents.","incidents.file",
            "developer.certification.","developer.certification.directory","onboarding.review.","onboarding.review.directory",
            "onboarding.tracking.","onboarding.tracking.directory");
        for(var entry:optional.entrySet())
            if(!p.containsKey(entry.getValue())&&p.stringPropertyNames().stream().anyMatch(k->k.startsWith(entry.getKey())))
                throw new IllegalArgumentException("incomplete optional portal configuration: "+entry.getKey());
    }
    private static void startPortal(Config c)throws Exception{
        validatePortalMode(c.p);
        URI origin=origin(c.get("public.origin"));
        boolean operator=c.p.containsKey("operator.connector.origin");
        boolean oversight=c.p.containsKey("publication.file");
        boolean registrar=c.p.containsKey("onboarding.challenge.directory");
        boolean developer=c.p.containsKey("developer.connector.origin");
        boolean platformFx=c.p.containsKey("platform.fx.connector.origin");
        boolean platformPayout=c.p.containsKey("platform.payout.connector.origin");
        boolean platformBatch=c.p.containsKey("platform.batch.connector.origin");
        boolean platform=platformFx||platformPayout||platformBatch||c.p.containsKey("platform.connector.origin");
        String platformPrefix=platformBatch?"platform.batch.connector":platformPayout?"platform.payout.connector":platformFx?"platform.fx.connector":"platform.connector";
        if(platform&&(operator||oversight||registrar||developer||c.p.containsKey("connector.origin")||c.p.containsKey("review.connector.origin")))
            throw new IllegalArgumentException("separate platform portal required");
        URI platformOrigin=platform?origin(c.get(platformPrefix+".origin")):null;
        Duration platformTimeout=platform?c.duration(platformPrefix+".timeout.seconds"):null;
        HttpClient platformClient=platform?client(c.tls(platformPrefix+".client"),platformTimeout):null;
        boolean certification=c.p.containsKey("developer.certification.directory");
        if(certification){
            if(!developer)throw new IllegalArgumentException("developer evidence requires separate developer portal");
            IntegrationEvidence.requireReadOnly(c.path("developer.certification.directory"));
            IntegrationEvidence.context(c.get("developer.certification.participant"),c.get("developer.certification.test.network"),
                c.get("developer.certification.build"),SigningDomain.current());
            c.path("developer.certification.trust.file");
            c.number("developer.certification.max.age.seconds",1,604800);
        }
        if(developer&&(operator||oversight||registrar||c.p.containsKey("connector.origin")||c.p.containsKey("review.connector.origin")))
            throw new IllegalArgumentException("separate developer portal required");
        URI developerOrigin=developer?origin(c.get("developer.connector.origin")):null;
        Duration developerTimeout=developer?c.duration("developer.connector.timeout.seconds"):null;
        HttpClient developerClient=developer?client(c.tls("developer.connector.client"),developerTimeout):null;
        boolean cases=c.p.containsKey("onboarding.cases.directory");
        boolean compliance=c.p.containsKey("onboarding.review.directory");
        boolean tracking=c.p.containsKey("onboarding.tracking.directory");
        if(tracking&&!compliance)throw new IllegalArgumentException("tracking requires compliance workspace");
        if(tracking){
            Path source=c.path("onboarding.tracking.directory");
            if(!Files.isDirectory(source,LinkOption.NOFOLLOW_LINKS)||!Files.getFileStore(source).isReadOnly())
                throw new IllegalArgumentException("read-only tracking evidence mount required");
            c.path("onboarding.scheme.trust.file");c.path("onboarding.lifecycle.trust.file");
            c.number("onboarding.lifecycle.max.age.seconds",1,604800);
        }
        if(compliance&&(!registrar||!cases))throw new IllegalArgumentException("compliance requires registrar case intake");
        if(compliance){
            Path artifacts=c.path("onboarding.artifacts.directory");
            if(!Files.isDirectory(artifacts,LinkOption.NOFOLLOW_LINKS)||!Files.getFileStore(artifacts).isReadOnly())
                throw new IllegalArgumentException("read-only independent onboarding artifact mount required");
        }
        if(compliance){OnboardingCases.requireDirectory(c.path("onboarding.review.directory"));if(Files.isSameFile(c.path("onboarding.review.directory"),c.path("onboarding.cases.directory")))throw new IllegalArgumentException("separate review directory required");}
        if(cases&&!registrar)throw new IllegalArgumentException("separate registrar required for cases");
        if(cases)OnboardingCases.requireDirectory(c.path("onboarding.cases.directory"));
        if(registrar&&(operator||oversight||c.p.containsKey("connector.origin")||c.p.containsKey("review.connector.origin")))throw new IllegalArgumentException("separate registrar portal required");
        if(registrar&&!Files.isDirectory(c.path("onboarding.challenge.directory"),LinkOption.NOFOLLOW_LINKS))throw new IllegalArgumentException("registrar challenge directory unavailable");
        boolean durableTelemetry=operator&&c.p.containsKey("durable-telemetry.file");
        if(durableTelemetry){
            Path file=c.path("durable-telemetry.file");
            if(!Files.isRegularFile(file,LinkOption.NOFOLLOW_LINKS)||!Files.getFileStore(file).isReadOnly())throw new IllegalArgumentException("read-only durable telemetry publication required");
            c.path("durable-telemetry.trust.file");c.number("durable-telemetry.max.age.seconds",1,604800);
        }
        boolean telemetry=operator&&c.p.containsKey("network-telemetry.file");
        if(telemetry){
            Path file=c.path("network-telemetry.file");
            if(!Files.isRegularFile(file,LinkOption.NOFOLLOW_LINKS)||!Files.getFileStore(file).isReadOnly())throw new IllegalArgumentException("read-only telemetry publication required");
            c.path("network-telemetry.trust.file");c.number("network-telemetry.max.age.seconds",1,604800);
        }
        boolean reconciliation=(operator||oversight)&&c.p.containsKey("reconciliation.file");
        boolean incidents=(operator||oversight)&&c.p.containsKey("incidents.file");
        if(operator&&oversight)throw new IllegalArgumentException("separate oversight portal required");
        URI connector=operator||oversight||registrar||developer||platform?null:origin(c.get("connector.origin"));
        Duration connectorTimeout=operator||oversight||registrar||developer||platform?null:c.duration("connector.timeout.seconds");
        var client=operator||oversight||registrar||developer||platform?null:client(c.tls("connector.client"),connectorTimeout);
        URI operatorOrigin=operator?origin(c.get("operator.connector.origin")):null;
        Duration operatorTimeout=operator?c.duration("operator.connector.timeout.seconds"):null;
        HttpClient operatorClient=operator?client(c.tls("operator.connector.client"),operatorTimeout):null;
        boolean reviewEnabled=!operator&&!oversight&&!registrar&&!developer&&!platform&&c.p.containsKey("review.connector.origin");
        URI reviewOrigin=reviewEnabled?origin(c.get("review.connector.origin")):null;
        Duration reviewTimeout=reviewEnabled?c.duration("review.connector.timeout.seconds"):null;
        HttpClient reviewClient=reviewEnabled?client(c.tls("review.connector.client"),reviewTimeout):null;
        boolean claimEnabled=!operator&&!oversight&&!registrar&&!developer&&!platform&&c.p.containsKey("claim.connector.origin");
        URI claimOrigin=claimEnabled?origin(c.get("claim.connector.origin")):null;
        Duration claimTimeout=claimEnabled?c.duration("claim.connector.timeout.seconds"):null;
        HttpClient claimClient=claimEnabled?client(c.tls("claim.connector.client"),claimTimeout):null;
        if(claimEnabled&&(claimOrigin.equals(connector)||claimOrigin.equals(reviewOrigin)))throw new IllegalArgumentException("separate claim submission connector required");
        long sessionTimeoutMs;
        if(platform)sessionTimeoutMs=(platformTimeout.toSeconds()+2L)*1000L;
        else if(developer)sessionTimeoutMs=(developerTimeout.toSeconds()+2L)*1000L;
        else if(operator)sessionTimeoutMs=(operatorTimeout.toSeconds()+2L)*1000L;
        else if(oversight||registrar)sessionTimeoutMs=Settings.get(Settings.Key.PORTAL_REQUEST_TIMEOUT_SECONDS)*1000L;
        else{
            long maxConnectorSec=connectorTimeout.toSeconds();
            if(reviewTimeout!=null)maxConnectorSec=Math.max(maxConnectorSec,reviewTimeout.toSeconds());
            if(claimTimeout!=null)maxConnectorSec=Math.max(maxConnectorSec,claimTimeout.toSeconds());
            sessionTimeoutMs=(maxConnectorSec+2L)*1000L;
        }
        Path staffFile=c.path("staff.file");
        var staff=new StaffPolicy(staffFile,c.number("staff.failed.attempts",1,100),c.duration("staff.lockout.seconds"));
        safeLabel(c.get("environment.label"));
        staff.load(); // fail closed before listening
        var assets=new HashMap<String,byte[]>();
        for(var entry:ASSETS.entrySet()){
            byte[] bytes=readBounded(c.path("assets.directory").resolve(entry.getValue()),maxReplyBytes());
            assets.put(entry.getKey(),bytes);
        }
        start(c,"staff.server",x->{
            requireHost(x,origin);
            String fingerprint=peer(x);
            Staff account=staff.current(fingerprint);
            if(account==null||!Instant.now().isBefore(account.validUntil)||operator!=account.sections.stream().anyMatch(p->p.startsWith("operator."))||
                oversight!=account.sections.contains("oversight.statistics")||registrar!=account.sections.stream().anyMatch(PortalService::registrarPermission)||developer!=account.sections.contains("developer.integration")||platform!=(account.sections.contains("platform.monitor")||account.sections.contains("platform.fx.request")||account.sections.contains("platform.payout.submit")||account.sections.contains("platform.batch.submit"))||platformBatch!=account.sections.contains("platform.batch.submit")||platformFx!=account.sections.contains("platform.fx.request")||platformPayout!=account.sections.contains("platform.payout.submit"))throw new Denied(403);
            var authorizationHeaders=x.getRequestHeaders().get("Authorization");
            if(authorizationHeaders!=null&&authorizationHeaders.size()!=1)throw new Denied(403);
            String authorization=x.getRequestHeaders().getFirst("Authorization");
            if(authorization==null){
                x.getResponseHeaders().set("WWW-Authenticate","Basic realm=\"ELEPAY IPN institution\", charset=\"UTF-8\"");
                throw new Denied(401);
            }
            if(!account.matches(authorization)){
                audit(account.user,"authentication.denied");
                x.getResponseHeaders().set("WWW-Authenticate","Basic realm=\"ELEPAY IPN institution\", charset=\"UTF-8\"");
                throw new Denied(401);
            }
            // Recheck after the password KDF: a policy replacement or expiry during authentication must deny access.
            if(staff.current(fingerprint)!=account||!Instant.now().isBefore(account.validUntil))throw new Denied(403);
            String method=x.getRequestMethod(),path=x.getRequestURI().getRawPath(),query=x.getRequestURI().getRawQuery();
            if("GET".equals(method)&&query==null&&assets.containsKey(path)){
                String name=ASSETS.get(path);
                send(x,200,name.endsWith(".html")?"text/html":name.endsWith(".css")?"text/css":"text/javascript",assets.get(path));return;
            }
            if("GET".equals(method)&&"/session".equals(path)&&query==null){
                json(x,200,platform?platformManifest(account,c.get("environment.label"),platformFx,platformPayout,platformBatch,sessionTimeoutMs):developer?developerManifest(account,c.get("environment.label"),certification,sessionTimeoutMs):registrar?registrarManifest(account,c.get("environment.label"),cases,compliance,tracking,sessionTimeoutMs):oversight?oversightManifest(account,c.get("environment.label"),reconciliation,incidents,sessionTimeoutMs):operator?operatorManifest(account,c.get("environment.label"),reconciliation,incidents,telemetry,durableTelemetry,sessionTimeoutMs):manifest(account,c.get("environment.label"),reviewEnabled,claimEnabled,sessionTimeoutMs));return;
            }
            // A scope is a policy generation, not a bearer credential. Authentication remains mandatory.
            if(!scopeMatches(account.scope,x.getRequestHeaders().get("X-IPN-Portal-Scope"))){
                audit(account.user,"session.stale");throw new Denied(403);
            }
            if(durableTelemetry&&"GET".equals(method)&&query==null&&"/read/durable-telemetry".equals(path)){
                audit(account.user,"observation.durable-telemetry");
                Path file=c.path("durable-telemetry.file");
                if(!Files.isRegularFile(file,LinkOption.NOFOLLOW_LINKS)||!Files.getFileStore(file).isReadOnly())throw new Denied(503);
                json(x,200,readObservation(c,"durable-telemetry",account.scope));return;
            }
            if(telemetry&&"GET".equals(method)&&query==null&&"/read/network-telemetry".equals(path)){
                audit(account.user,"observation.network-telemetry");
                Path file=c.path("network-telemetry.file");
                if(!Files.isRegularFile(file,LinkOption.NOFOLLOW_LINKS)||!Files.getFileStore(file).isReadOnly())throw new Denied(503);
                json(x,200,readObservation(c,"network-telemetry",account.scope));return;
            }
            if("GET".equals(method)&&query==null&&((reconciliation&&"/read/reconciliation".equals(path))||(incidents&&"/read/incidents".equals(path)))){
                String kind=path.substring(6);audit(account.user,"observation."+kind);
                json(x,200,readObservation(c,kind,account.scope));return;
            }
            if(platformBatch||platformPayout)throw new Denied(403); // never forward raw identity from a staff browser
            if(platformFx){
                if(!"POST".equals(method)||!"/platform/fx/request".equals(path)||query!=null)throw new Denied(404);
                if(!origin.toString().equals(x.getRequestHeaders().getFirst("Origin"))||
                    !"platform-fx-request".equals(x.getRequestHeaders().getFirst("X-IPN-Portal-Intent"))||
                    !"text/plain".equals(x.getRequestHeaders().getFirst("Content-Type")))throw new Denied(403);
                String command=validateFxRequest(body(x));
                audit(account.user,"platform.fx.request");
                forward(x,platformClient,platformOrigin,platformTimeout,path,account.scope+"|"+command);return;
            }
            if(platform){
                if(!"POST".equals(method)||!"/platform/status".equals(path)||query!=null)throw new Denied(404);
                if(!origin.toString().equals(x.getRequestHeaders().getFirst("Origin"))||
                    !"platform-status".equals(x.getRequestHeaders().getFirst("X-IPN-Portal-Intent"))||
                    !"text/plain".equals(x.getRequestHeaders().getFirst("Content-Type")))throw new Denied(403);
                String[] parts=body(x).split("\\|",-1);
                if(parts.length!=2)throw new Denied(400);
                var kind=PlatformPortalReads.Kind.parse(parts[0]);String ref=uuid(parts[1]);
                audit(account.user,"platform."+kind.code());
                forward(x,platformClient,platformOrigin,platformTimeout,path,account.scope+"|"+kind.code()+"|"+ref);return;
            }
            if(developer){
                if(certification&&"GET".equals(method)&&"/read/developer-certification".equals(path)&&query==null){
                    audit(account.user,"developer.certification");
                    Instant now=Instant.now();
                    var pin=OnboardingTracking.trust(c.path("developer.certification.trust.file"),now);
                    json(x,200,IntegrationEvidence.read(c.path("developer.certification.directory"),account.scope,
                        c.get("developer.certification.participant"),c.get("developer.certification.test.network"),
                        c.get("developer.certification.build"),pin,now,Duration.ofSeconds(c.number("developer.certification.max.age.seconds",1,604800)),
                        SigningDomain.current()));return;
                }
                if("GET".equals(method)&&"/read/developer-api".equals(path)&&query==null){
                    audit(account.user,"developer.api");
                    json(x,200,DeveloperIntegration.catalogue(account.scope,Instant.now()));return;
                }
                if(!"POST".equals(method)||!"/developer/check".equals(path)||query!=null)throw new Denied(404);
                if(!origin.toString().equals(x.getRequestHeaders().getFirst("Origin"))||
                    !"developer-check".equals(x.getRequestHeaders().getFirst("X-IPN-Portal-Intent"))||
                    !"text/plain".equals(x.getRequestHeaders().getFirst("Content-Type")))throw new Denied(403);
                String[] fields=body(x).split("\\|",-1);
                if(fields.length!=2||!Set.of("connection","credentials").contains(fields[0]))throw new Denied(400);
                String ref=uuid(fields[1]);
                audit(account.user,"developer."+fields[0]);
                forward(x,developerClient,developerOrigin,developerTimeout,path,account.scope+"|"+fields[0]+"|"+ref);return;
            }
            if(registrar){
                if(tracking&&"/onboarding/tracking".equals(path)){
                    if(!"POST".equals(method)||query!=null)throw new Denied(404);
                    if(!origin.toString().equals(x.getRequestHeaders().getFirst("Origin"))||
                        !"onboarding-tracking".equals(x.getRequestHeaders().getFirst("X-IPN-Portal-Intent"))||
                        !"text/plain".equals(x.getRequestHeaders().getFirst("Content-Type")))throw new Denied(403);
                    String[] fields=body(x).split("\\|",-1);
                    if(fields.length!=2)throw new Denied(400);
                    String ref=uuid(fields[1]);Instant now=Instant.now();
                    audit(account.user,"onboarding.tracking");
                    Path source=c.path("onboarding.tracking.directory"),caseDir=c.path("onboarding.cases.directory");
                    if("attestation".equals(fields[0])){
                        var proof=OnboardingReview.historicalProof(caseDir,c.path("onboarding.review.directory"),
                            c.path("onboarding.artifacts.directory"),ref,SigningDomain.current(),now);
                        var trust=OnboardingTracking.trust(c.path("onboarding.scheme.trust.file"),now);
                        json(x,200,OnboardingTracking.attestation(source,account.scope,ref,proof,trust,now));return;
                    }
                    if("lifecycle".equals(fields[0])){
                        var trust=OnboardingTracking.trust(c.path("onboarding.lifecycle.trust.file"),now);
                        json(x,200,OnboardingTracking.lifecycle(source,account.scope,ref,OnboardingCases.participant(caseDir,ref),
                            trust,now,Duration.ofSeconds(c.number("onboarding.lifecycle.max.age.seconds",1,604800)),SigningDomain.current()));return;
                    }
                    throw new Denied(400);
                }
                if(compliance&&"/onboarding/compliance".equals(path)){
                    if(!"POST".equals(method)||query!=null)throw new Denied(404);
                    if(!origin.toString().equals(x.getRequestHeaders().getFirst("Origin"))||
                        !"onboarding-compliance".equals(x.getRequestHeaders().getFirst("X-IPN-Portal-Intent"))||
                        !"text/plain".equals(x.getRequestHeaders().getFirst("Content-Type")))throw new Denied(403);
                    String role=account.sections.iterator().next();
                    audit(account.user,"onboarding.compliance");
                    json(x,200,OnboardingReview.handle(c.path("onboarding.cases.directory"),c.path("onboarding.review.directory"),
                        c.path("onboarding.artifacts.directory"),body(x),account.scope,role,account.user,fingerprint,SigningDomain.current(),Instant.now()));return;
                }
                if(cases&&"/onboarding/case".equals(path)){
                    if(!"POST".equals(method)||query!=null)throw new Denied(404);
                    if(!origin.toString().equals(x.getRequestHeaders().getFirst("Origin"))||
                        !"onboarding-case".equals(x.getRequestHeaders().getFirst("X-IPN-Portal-Intent"))||
                        !"text/plain".equals(x.getRequestHeaders().getFirst("Content-Type")))throw new Denied(403);
                    String command=body(x);
                    if(!account.sections.contains("onboarding.verify")&&!command.startsWith("lookup|"))throw new Denied(403);
                    audit(account.user,"onboarding.case");
                    json(x,200,OnboardingCases.handle(c.path("onboarding.cases.directory"),command,account.scope,Instant.now()));return;
                }
                if(!"POST".equals(method)||!"/onboarding/verify".equals(path)||query!=null)throw new Denied(404);
                if(!origin.toString().equals(x.getRequestHeaders().getFirst("Origin"))||
                    !"onboarding-proof".equals(x.getRequestHeaders().getFirst("X-IPN-Portal-Intent"))||
                    !"text/plain".equals(x.getRequestHeaders().getFirst("Content-Type")))throw new Denied(403);
                byte[] bytes=x.getRequestBody().readNBytes(OnboardingPortal.MAX_BODY+1);
                if(bytes.length>OnboardingPortal.MAX_BODY)throw new Denied(400);
                if(!account.sections.contains("onboarding.verify"))throw new Denied(403);
                audit(account.user,"onboarding.verify");
                json(x,200,OnboardingPortal.verify(c.path("onboarding.challenge.directory"),bytes,account.scope,SigningDomain.current(),Instant.now()));return;
            }
            if(oversight){
                if(!"GET".equals(method)||!"/read/statistics".equals(path)||query!=null)throw new Denied(404);
                var pins=properties(c.path("publication.trust.file"));
                if(!"false".equals(pins.getProperty("revoked")))throw new Denied(503);
                Instant now=Instant.now();
                if(now.isBefore(Instant.parse(pins.getProperty("valid.from")))||!now.isBefore(Instant.parse(pins.getProperty("valid.until"))))throw new Denied(503);
                var pq=KeyFactory.getInstance("ML-DSA-65").generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(pins.getProperty("pq.spki"))));
                var ec=KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(pins.getProperty("ec.spki"))));
                audit(account.user,"oversight.statistics");
                json(x,200,PublishedStatistics.read(c.path("publication.file"),account.scope,pins.getProperty("key.id"),pq,ec,now,
                    Duration.ofSeconds(c.number("publication.max.age.seconds",1,604800)),Instant.parse(pins.getProperty("valid.from")),
                    Instant.parse(pins.getProperty("valid.until")),SigningDomain.current()));return;
            }
            if(operator){
                if(!"POST".equals(method)||!"/action/governance".equals(path)||query!=null)throw new Denied(404);
                if(!origin.toString().equals(x.getRequestHeaders().getFirst("Origin"))||
                    !"operator-governance".equals(x.getRequestHeaders().getFirst("X-IPN-Portal-Intent"))||
                    !"text/plain".equals(x.getRequestHeaders().getFirst("Content-Type")))throw new Denied(403);
                String[] command=body(x).split("\\|",-1);
                if(command.length!=5||!allowedOperator(account,command[0]))throw new Denied(403);
                uuid(command[1]);
                for(String part:command)if(!part.matches("[A-Za-z0-9.*_:@-]{0,128}"))throw new Denied(400);
                audit(account.user,"governance."+command[0]);
                forward(x,operatorClient,operatorOrigin,operatorTimeout,path,account.scope+"|"+account.user+"|"+fingerprint+"|"+String.join("|",command));return;
            }
            if("GET".equals(method)&&path.startsWith("/read/")){
                String section=path.substring(6);
                if(!READS.containsKey(section)||!account.sections.contains(section))throw new Denied(403);
                String cursor=query==null?"0":query.startsWith("cursor=")?query.substring(7):"";
                if(!cursor.matches("0|[1-9][0-9]{0,18}")||Long.parseLong(cursor)<0)throw new Denied(400);
                audit(account.user,"read."+section);
                forward(x,client,connector,c.duration("connector.timeout.seconds"),"/read/"+section,account.scope+"|"+cursor);return;
            }
            if("POST".equals(method)&&"/action/claim-submit".equals(path)&&query==null){
                if(!claimEnabled||!account.sections.contains("claim.submit"))throw new Denied(403);
                if(!origin.toString().equals(x.getRequestHeaders().getFirst("Origin"))||
                    !"claim-submit".equals(x.getRequestHeaders().getFirst("X-IPN-Portal-Intent"))||
                    !"text/plain".equals(x.getRequestHeaders().getFirst("Content-Type")))throw new Denied(403);
                String[] fields=body(x).split("\\|",-1);
                if(fields.length!=2)throw new Denied(400);
                ClaimSubmission.operation(fields[0]);String id=uuid(fields[1]);
                audit(account.user,"claim.submit."+fields[0]);
                forward(x,claimClient,claimOrigin,claimTimeout,path,account.scope+"|"+account.user+"|"+fingerprint+"|"+fields[0]+"|"+id);return;
            }
            if("POST".equals(method)&&"/action/review".equals(path)&&query==null){
                if(!reviewEnabled||!account.sections.contains("review.submit"))throw new Denied(403);
                if(!origin.toString().equals(x.getRequestHeaders().getFirst("Origin"))||
                    !"bank-review".equals(x.getRequestHeaders().getFirst("X-IPN-Portal-Intent"))||
                    !"application/json".equals(x.getRequestHeaders().getFirst("Content-Type")))throw new Denied(403);
                var match=REVIEW_REQUEST.matcher(body(x));if(!match.matches())throw new Denied(400);
                String transfer=uuid(match.group(1)),grant=uuid(match.group(3));
                audit(account.user,"review.submit");
                forward(x,reviewClient,reviewOrigin,reviewTimeout,path,account.scope+"|"+account.user+"|"+fingerprint+"|"+
                    transfer+"|"+match.group(2)+"|"+grant);return;
            }
            if("POST".equals(method)&&path.startsWith("/inquiry/")&&query==null){
                String kind=path.substring(9);
                if(!INQUIRIES.containsKey(kind)||!account.sections.contains("inquiry."+kind))throw new Denied(403);
                if(!origin.toString().equals(x.getRequestHeaders().getFirst("Origin"))||
                    !"read-only-inquiry".equals(x.getRequestHeaders().getFirst("X-IPN-Portal-Intent"))||
                    !"application/json".equals(x.getRequestHeaders().getFirst("Content-Type")))throw new Denied(403);
                var match=REQUEST.matcher(body(x));
                if(!match.matches()||!kind.equals(match.group(1)))throw new Denied(400);
                String id=uuid(match.group(2));
                audit(account.user,"inquiry."+kind);
                forward(x,client,connector,c.duration("connector.timeout.seconds"),"/inquiry/"+kind,account.scope+"|"+id);return;
            }
            throw new Denied(404);
        });
    }
    /** Fixed non-identity request only; no rate, markup or financial result supplied by browser. */
    static String validateFxRequest(String command){
        String[] f=command.split("\\|",-1);
        if(f.length!=5)throw new IllegalArgumentException("FX request format");
        for(int i=0;i<3;i++)uuid(f[i]);
        if(!f[3].matches("[A-Z]{3}")||Settings.settlementCurrency().equals(f[3])||!f[4].matches("[0-9]{1,16}(?:\\.[0-9]{1,4})?")||
            new java.math.BigDecimal(f[4]).signum()<=0)throw new IllegalArgumentException("FX request terms");
        return command;
    }
    /** Validated once at each trust boundary; no identity or credentials in audit messages or receipts. */
    static PlatformPayoutClient.Instruction parsePayoutInstruction(String command){
        String[] f=command.split("\\|",-1);
        if(f.length!=7||!f[3].matches("[0-9]{1,16}(?:\\.[0-9]{1,4})?"))throw new IllegalArgumentException("payout request format");
        Instant expiry;
        try{expiry=Instant.parse(f[5]);}catch(java.time.DateTimeException invalid){throw new IllegalArgumentException("expiry format");}
        if(!expiry.toString().equals(f[5]))throw new IllegalArgumentException("canonical expiry required");
        var ref=new PlatformPayoutClient.Reference(UUID.fromString(uuid(f[0])),UUID.fromString(uuid(f[1])),
            new java.math.BigDecimal(f[3]),expiry);
        return new PlatformPayoutClient.Instruction(ref,f[2],PlatformPayoutClient.Purpose.valueOf(f[4]),
            f[6].equals("-")?null:UUID.fromString(uuid(f[6])));
    }
    record BatchInstruction(UUID batch,List<PlatformPayoutClient.Instruction> items){
        BatchInstruction{items=List.copyOf(items);}
        @Override public String toString(){return "BatchInstruction[redacted]";}
    }
    static BatchInstruction parseBatchInstruction(String command){
        if(command.length()>maxBatchBytes())throw new IllegalArgumentException("batch size");
        String[] lines=command.split("\\n",-1);
        if(lines.length<2||lines.length>PlatformPayoutClient.maxBatchItems()+1)throw new IllegalArgumentException("batch size");
        UUID batch=UUID.fromString(uuid(lines[0]));var items=new ArrayList<PlatformPayoutClient.Instruction>();
        for(int i=1;i<lines.length;i++)items.add(parsePayoutInstruction(lines[i]));
        PlatformPayoutClient.validateBatch(items);
        return new BatchInstruction(batch,items);
    }
    private static String batchBody(HttpExchange x,int bound)throws IOException{
        byte[] bytes=x.getRequestBody().readNBytes(bound+1);
        try{
            if(bytes.length>bound)throw new Denied(400);
            for(byte b:bytes)if(b!=10&&(b<32||b>126))throw new Denied(400);
            return new String(bytes,StandardCharsets.US_ASCII);
        }finally{Arrays.fill(bytes,(byte)0);}
    }
    private static void startPlatformBatchConnector(Config c)throws Exception{
        URI own=origin(c.get("connector.origin")),target=origin(c.get("platform.api.origin"));
        var intake=PlatformPayoutClient.intake(target,c.tls("platform.api.client"),c.duration("platform.api.timeout.seconds"));
        String fingerprint=c.get("portal.client.fingerprint");
        if(!FINGERPRINT.matcher(fingerprint).matches())throw new IllegalArgumentException("invalid portal certificate fingerprint");
        start(c,"connector.server",x->{
            requireHost(x,own);
            if(!fingerprint.equals(peer(x)))throw new Denied(403);
            if(!"POST".equals(x.getRequestMethod())||!"/platform/batch/submit".equals(x.getRequestURI().getRawPath())||
                x.getRequestURI().getRawQuery()!=null||!"text/plain".equals(x.getRequestHeaders().getFirst("Content-Type")))throw new Denied(404);
            String[] parts=batchBody(x,maxBatchBytes()+37).split("\\|",2);
            if(parts.length!=2)throw new Denied(400);
            String scope=uuid(parts[0]);var command=parseBatchInstruction(parts[1]);
            var batch=intake.submitBatch(command.batch(),command.items());
            var items=new StringJoiner(",","[","]");
            int ordinal=0;
            String currency=Settings.settlementCurrency();
            for(var receipt:batch.items()){
                var ref=receipt.reference();
                items.add("{\"ordinal\":"+(++ordinal)+",\"reference\":\""+ref.platformReference()+"\",\"payout\":{\"claimId\":\""+ref.claimId()+
                    "\",\"amount\":\""+ref.amount().toPlainString()+"\",\"currency\":\""+currency+"\",\"expiresAt\":\""+ref.expiresAt()+"\",\"status\":\""+receipt.status().name()+"\"}}");
            }
            String nativeBody="{\"batchId\":\""+batch.batchId()+"\",\"items\":"+items+"}";
            json(x,200,"{\"schema\":\"ipn-platform-status-v1\",\"scope\":\""+scope+"\",\"reference\":\""+batch.batchId()+
                "\",\"kind\":\"batch\",\"asOf\":\""+Instant.now()+"\",\"outcome\":\"found\",\"bodyBase64\":\""+
                Base64.getEncoder().encodeToString(nativeBody.getBytes(StandardCharsets.US_ASCII))+"\"}");
        });
    }
    private static void startPlatformPayoutConnector(Config c)throws Exception{
        URI own=origin(c.get("connector.origin")),target=origin(c.get("platform.api.origin"));
        var intake=PlatformPayoutClient.intake(target,c.tls("platform.api.client"),c.duration("platform.api.timeout.seconds"));
        String fingerprint=c.get("portal.client.fingerprint");
        if(!FINGERPRINT.matcher(fingerprint).matches())throw new IllegalArgumentException("invalid portal certificate fingerprint");
        start(c,"connector.server",x->{
            requireHost(x,own);
            if(!fingerprint.equals(peer(x)))throw new Denied(403);
            if(!"POST".equals(x.getRequestMethod())||!"/platform/payout/submit".equals(x.getRequestURI().getRawPath())||
                x.getRequestURI().getRawQuery()!=null||!"text/plain".equals(x.getRequestHeaders().getFirst("Content-Type")))throw new Denied(404);
            String[] parts=body(x).split("\\|",2);
            if(parts.length!=2)throw new Denied(400);
            String scope=uuid(parts[0]);
            var receipt=intake.submit(parsePayoutInstruction(parts[1]));
            var ref=receipt.reference();
            String nativeBody="{\"claimId\":\""+ref.claimId()+"\",\"amount\":\""+ref.amount().toPlainString()+
                "\",\"currency\":\""+Settings.settlementCurrency()+"\",\"expiresAt\":\""+ref.expiresAt()+"\",\"status\":\""+receipt.status().name()+"\"}";
            json(x,200,"{\"schema\":\"ipn-platform-status-v1\",\"scope\":\""+scope+
                "\",\"reference\":\""+ref.platformReference()+"\",\"kind\":\"payout\",\"asOf\":\""+Instant.now()+
                "\",\"outcome\":\"found\",\"bodyBase64\":\""+Base64.getEncoder().encodeToString(nativeBody.getBytes(StandardCharsets.US_ASCII))+"\"}");
        });
    }
    private static void startPlatformFxConnector(Config c)throws Exception{
        URI own=origin(c.get("connector.origin")),target=origin(c.get("platform.api.origin"));
        Duration timeout=c.duration("platform.api.timeout.seconds");
        var http=client(c.tls("platform.api.client"),timeout);
        String fingerprint=c.get("portal.client.fingerprint");
        if(!FINGERPRINT.matcher(fingerprint).matches())throw new IllegalArgumentException("invalid portal certificate fingerprint");
        start(c,"connector.server",x->{
            requireHost(x,own);
            if(!fingerprint.equals(peer(x)))throw new Denied(403);
            if(!"POST".equals(x.getRequestMethod())||!"/platform/fx/request".equals(x.getRequestURI().getRawPath())||
                x.getRequestURI().getRawQuery()!=null||!"text/plain".equals(x.getRequestHeaders().getFirst("Content-Type")))throw new Denied(404);
            String[] parts=body(x).split("\\|",2);
            if(parts.length!=2)throw new Denied(400);
            String scope=uuid(parts[0]),command=validateFxRequest(parts[1]);
            String quote=command.split("\\|",-1)[0];
            var req=HttpRequest.newBuilder(target.resolve("/v1/fx/quotes")).timeout(timeout)
                .header("Content-Type","text/plain; charset=us-ascii")
                .POST(HttpRequest.BodyPublishers.ofString(command.replace('|','\n'),StandardCharsets.US_ASCII)).build();
            var response=ParticipantClient.sendBounded(http,req,timeout);
            byte[] bytes=response.body();
            if(response.statusCode()!=202||!response.headers().firstValue("Content-Type").orElse("").startsWith("application/json")||
                bytes.length==0||bytes.length>Settings.getInt(Settings.Key.EVIDENCE_MAX_PAYLOAD_BYTES))throw new Denied(503);
            json(x,200,"{\"schema\":\"ipn-platform-status-v1\",\"scope\":\""+scope+
                "\",\"reference\":\""+quote+"\",\"kind\":\"fx\",\"asOf\":\""+Instant.now()+
                "\",\"outcome\":\"found\",\"bodyBase64\":\""+Base64.getEncoder().encodeToString(bytes)+"\"}");
        });
    }
    private static void startPlatformConnector(Config c)throws Exception{
        URI own=origin(c.get("connector.origin")),target=origin(c.get("platform.api.origin"));
        Duration timeout=c.duration("platform.api.timeout.seconds");
        var http=client(c.tls("platform.api.client"),timeout);
        String fingerprint=c.get("portal.client.fingerprint");
        if(!FINGERPRINT.matcher(fingerprint).matches())throw new IllegalArgumentException("invalid portal certificate fingerprint");
        var reads=new PlatformPortalReads((kind,ref)->{
            var request=HttpRequest.newBuilder(target.resolve(kind.path())).timeout(timeout)
                .header("Content-Type","text/plain; charset=us-ascii")
                .POST(HttpRequest.BodyPublishers.ofString(ref,StandardCharsets.US_ASCII)).build();
            var response=ParticipantClient.sendBounded(http,request,timeout);
            if(!response.headers().firstValue("Content-Type").orElse("").startsWith("application/json"))
                throw new IOException("platform response media type");
            return new PlatformPortalReads.Reply(response.statusCode(),response.body());
        },Clock.systemUTC());
        start(c,"connector.server",x->{
            requireHost(x,own);
            if(!fingerprint.equals(peer(x)))throw new Denied(403);
            if(!"POST".equals(x.getRequestMethod())||!"/platform/status".equals(x.getRequestURI().getRawPath())||
                x.getRequestURI().getRawQuery()!=null||!"text/plain".equals(x.getRequestHeaders().getFirst("Content-Type")))throw new Denied(404);
            String[] parts=body(x).split("\\|",-1);
            if(parts.length!=3)throw new Denied(400);
            json(x,200,reads.lookup(PlatformPortalReads.Kind.parse(parts[1]),uuid(parts[0]),uuid(parts[2])));
        });
    }
    private static void startConnector(Config c,boolean reviewOnly,boolean developerOnly,boolean claimOnly)throws Exception{
        String actor=c.get("participant.id");ParticipantProtocol.validateActor(actor);
        var signing=ResponseSigningBackend.provider(c.get("signer.provider"),c.get("signer.keystore.type"),
            SecretFiles.readChars(c.path("signer.pin.file")),c.get("signer.pq.alias"),c.get("signer.ec.alias"));
        if(!signing.tokenBacked())throw new IllegalStateException("hardware signer required");
        var nativeClient=new ParticipantClient(origin(c.get("gateway.origin")),actor,c.get("participant.key.id"),
            SigningDomain.current(),Clock.systemUTC(),c.tls("gateway.client"),
            new ParticipantClient.Signer(){
                public byte[] pq(byte[] input)throws GeneralSecurityException{return signing.signPq(input);}
                public byte[] ec(byte[] input)throws GeneralSecurityException{return signing.signEc(input);}
            },key->responseKey(c.path("response.trust.file"),key),c.duration("gateway.timeout.seconds"));
        var reads=PortalReads.forClient(nativeClient,Clock.systemUTC());
        var reviews=reviewOnly?new ReviewSubmission(nativeClient,actor,c.path("review.grants.directory"),c.path("review.journal.directory"),Clock.systemUTC()):null;
        var claims=claimOnly?new ClaimSubmission((op,id,bytes)->nativeClient.send(nativeClient.prepareClaimSubmission(op,id,bytes)),actor,
            c.path("claim.grants.directory"),c.path("claim.journal.directory"),Clock.systemUTC()):null;
        URI own=origin(c.get("connector.origin"));
        String portalFingerprint=c.get("portal.client.fingerprint");
        if(!FINGERPRINT.matcher(portalFingerprint).matches())throw new IllegalArgumentException("invalid portal certificate fingerprint");
        start(c,"connector.server",x->{
            requireHost(x,own);
            if(!portalFingerprint.equals(peer(x)))throw new Denied(403);
            if(!"POST".equals(x.getRequestMethod())||x.getRequestURI().getRawQuery()!=null||
                !"text/plain".equals(x.getRequestHeaders().getFirst("Content-Type")))throw new Denied(400);
            String[] fields=body(x).split("\\|",-1);
            if(claimOnly){
                if(!"/action/claim-submit".equals(x.getRequestURI().getRawPath())||fields.length!=5)throw new Denied(400);
                json(x,200,claims.submit(fields[0],fields[1],fields[2],fields[3],fields[4]));return;
            }
            if(reviewOnly){
                if(!"/action/review".equals(x.getRequestURI().getRawPath())||fields.length!=6)throw new Denied(400);
                json(x,200,reviews.submit(fields[0],fields[1],fields[2],fields[3],fields[4],fields[5]));return;
            }
            if(developerOnly){
                if(!"/developer/check".equals(x.getRequestURI().getRawPath())||fields.length!=3)throw new Denied(400);
                String scope=uuid(fields[0]),ref=uuid(fields[2]);
                if("connection".equals(fields[1])){
                    json(x,200,DeveloperIntegration.connection(scope,ref,actor,c.get("participant.key.id"),
                        (op,bytes)->nativeClient.send(nativeClient.prepare(op,bytes)),Clock.systemUTC()));return;
                }
                if("credentials".equals(fields[1])){
                    String key=properties(c.path("response.trust.file")).getProperty("key.id");
                    if(key==null)throw new Denied(503);
                    var pin=responseKey(c.path("response.trust.file"),key);
                    if(pin==null)throw new Denied(503);
                    json(x,200,DeveloperIntegration.credentials(scope,ref,actor,c.get("participant.key.id"),pin,Instant.now()));return;
                }
                throw new Denied(404);
            }
            if(fields.length!=2)throw new Denied(400);
            String scope=uuid(fields[0]),path=x.getRequestURI().getRawPath();
            if(path.startsWith("/read/")&&READS.containsKey(path.substring(6))){
                json(x,200,reads.section(READS.get(path.substring(6)),scope,fields[1]));return;
            }
            if(path.startsWith("/inquiry/")&&INQUIRIES.containsKey(path.substring(9))){
                json(x,200,reads.inquiry(INQUIRIES.get(path.substring(9)),scope,uuid(fields[1])));return;
            }
            throw new Denied(404);
        });
    }
    private static ParticipantClient.ResponseKey responseKey(Path file,String key)throws GeneralSecurityException{
        try{
            var props=properties(file);
            if(!key.equals(props.getProperty("key.id")))return null;
            // Read on every response; the independently managed trust file can revoke or rotate the pin.
            var pq=KeyFactory.getInstance("ML-DSA-65").generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(props.getProperty("pq.spki"))));
            var ec=KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(props.getProperty("ec.spki"))));
            String revoked=props.getProperty("revoked");
            if(!Set.of("true","false").contains(revoked))throw new GeneralSecurityException("explicit revocation state required");
            return new ParticipantClient.ResponseKey(key,pq,ec,Instant.parse(props.getProperty("valid.from")),
                Instant.parse(props.getProperty("valid.until")),"true".equals(revoked));
        }catch(Exception invalid){throw new GeneralSecurityException("response trust unavailable",invalid);}
    }
    private static final Map<String,Set<String>> OPERATOR=Map.of(
        "operator.emergency",Set.of("pause","disable-gateway","revoke-ingress","revoke-response","recovery-begin","recovery-status","lifecycle-status","fee-schedule"),
        "operator.maker",Set.of("propose-resume","propose-default","propose-exit","propose-fee","recovery-propose","recovery-status","lifecycle-status","fee-schedule","fee-statement","daily-statistics","tiered-participation"),
        "operator.checker",Set.of("review","approve","recovery-approve","recovery-status","lifecycle-status","fee-schedule","fee-statement","daily-statistics","tiered-participation"));
    private static boolean allowedOperator(Staff a,String action){
        return a.sections.stream().anyMatch(p->OPERATOR.getOrDefault(p,Set.of()).contains(action));
    }
    private static String readObservation(Config c,String kind,String scope)throws Exception{
        var pins=properties(c.path(kind+".trust.file"));
        if(!"false".equals(pins.getProperty("revoked")))throw new Denied(503);
        var pq=KeyFactory.getInstance("ML-DSA-65").generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(pins.getProperty("pq.spki"))));
        var ec=KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(pins.getProperty("ec.spki"))));
        return com.elepay.ipn.kernel.EvidencePublication.read(c.path(kind+".file"),kind,scope,pins.getProperty("key.id"),pq,ec,Instant.now(),
            Duration.ofSeconds(c.number(kind+".max.age.seconds",1,604800)),Instant.parse(pins.getProperty("valid.from")),
            Instant.parse(pins.getProperty("valid.until")),SigningDomain.current());
    }
    private static String observationRoutes(boolean reconciliation,boolean incidents,boolean statistics){
        var routes=new StringJoiner(",","{","}");
        if(statistics)routes.add("\"statistics\":\"/read/statistics\"");
        if(reconciliation)routes.add("\"reconciliation\":\"/read/reconciliation\"");
        if(incidents)routes.add("\"incidents\":\"/read/incidents\"");
        return routes.toString();
    }
    private static String jsonEscape(String s){
        var sb=new StringBuilder(s.length()+8);
        for(int i=0;i<s.length();i++){
            char ch=s.charAt(i);
            if(ch=='\\'||ch=='"')sb.append('\\').append(ch);
            else sb.append(ch);
        }
        return sb.toString();
    }
    private static String sessionConfig(long requestTimeoutMs,String telemetryMode){
        var purposes=new StringJoiner(",","[","]");
        for(var purpose:PlatformPayoutClient.Purpose.values())purposes.add("\""+purpose.name()+"\"");
        return ",\"settlementCurrency\":\""+Settings.settlementCurrency()+"\""+
            ",\"identitySchemeLabel\":\""+jsonEscape(Settings.identitySchemeLabel())+"\""+
            ",\"requestTimeoutMs\":"+requestTimeoutMs+
            ",\"telemetryMode\":\""+telemetryMode+"\""+
            ",\"limits\":{\"maxReplyBytes\":"+maxReplyBytes()+
            ",\"maxUploadBytes\":"+(OnboardingPortal.MAX_BODY-37)+
            ",\"maxTableRows\":"+Math.max(500,Settings.getInt(Settings.Key.EVENT_PAGE_LIMIT))+
            ",\"maxReportRows\":"+Settings.getInt(Settings.Key.REPORT_MAX_ENTRIES)+
            ",\"maxBatchItems\":"+PlatformPayoutClient.maxBatchItems()+
            ",\"maxTelemetrySources\":"+Settings.getInt(Settings.Key.TELEMETRY_MAX_SOURCES)+
            ",\"maxClearingLanes\":"+Math.max(62,Settings.getInt(Settings.Key.CLEARING_PRODUCTION_WORKERS))+"}"+
            ",\"taxonomies\":{\"institutionTypes\":[\"BANK\",\"EMI\",\"PSP\",\"OTHER\"],\"payoutPurposes\":"+purposes+"}";
    }
    private static String platformManifest(Staff a,String environment,boolean fx,boolean payout,boolean batch,long requestTimeoutMs){
        return "{\"schema\":\"ipn-portal-session-v1\",\"identity\":{\"displayName\":\""+a.user+
            "\",\"scope\":\""+a.scope+"\"},\"environment\":\""+safeLabel(environment)+
            "\",\"views\":[\"platform\"],\"endpoints\":{\"platform\":{}},\"actions\":"+(batch?"{\"platformBatchSubmit\":\"/platform/batch/submit\"}":payout?"{\"platformPayoutSubmit\":\"/platform/payout/submit\"}":fx?"{\"platformFxRequest\":\"/platform/fx/request\"}":"{\"platformStatus\":\"/platform/status\"}")+
            sessionConfig(requestTimeoutMs,"metrics")+"}";
    }
    private static String developerManifest(Staff a,String environment,boolean certification,long requestTimeoutMs){
        return "{\"schema\":\"ipn-portal-session-v1\",\"identity\":{\"displayName\":\""+a.user+
            "\",\"scope\":\""+a.scope+"\"},\"environment\":\""+safeLabel(environment)+
            "\",\"views\":[\"developer\"],\"endpoints\":{\"developer\":{\"api\":\"/read/developer-api\""+
            (certification?",\"certification\":\"/read/developer-certification\"":"")+"}},"+
            "\"actions\":{\"developerCheck\":\"/developer/check\"}"+
            sessionConfig(requestTimeoutMs,"metrics")+"}";
    }
    private static boolean registrarPermission(String permission){
        return Set.of("onboarding.verify","onboarding.maker","onboarding.checker").contains(permission);
    }
    private static String registrarManifest(Staff a,String environment,boolean cases,boolean compliance,boolean tracking,long requestTimeoutMs){
        var actions=new StringJoiner(",","{","}");
        if(a.sections.contains("onboarding.verify"))actions.add("\"onboarding\":\"/onboarding/verify\"");
        if(cases)actions.add("\"onboardingCase\":\"/onboarding/case\"");
        if(compliance)actions.add("\"onboardingCompliance\":\"/onboarding/compliance\"");
        if(tracking)actions.add("\"onboardingTracking\":\"/onboarding/tracking\"");
        return "{\"schema\":\"ipn-portal-session-v1\",\"identity\":{\"displayName\":\""+a.user+
            "\",\"scope\":\""+a.scope+"\"},\"environment\":\""+safeLabel(environment)+
            "\",\"views\":[\"registrar\"],\"endpoints\":{},\"actions\":"+actions+
            ",\"registrarRole\":\""+a.sections.iterator().next()+"\""+
            sessionConfig(requestTimeoutMs,"metrics")+"}";
    }
    private static String oversightManifest(Staff a,String environment,boolean reconciliation,boolean incidents,long requestTimeoutMs){
        return "{\"schema\":\"ipn-portal-session-v1\",\"identity\":{\"displayName\":\""+a.user+
            "\",\"scope\":\""+a.scope+"\"},\"environment\":\""+safeLabel(environment)+
            "\",\"views\":[\"oversight\"],\"endpoints\":{\"oversight\":"+observationRoutes(reconciliation,incidents,true)+"}"+
            sessionConfig(requestTimeoutMs,"metrics")+"}";
    }
    private static String operatorManifest(Staff a,String environment,boolean reconciliation,boolean incidents,boolean telemetry,boolean durableTelemetry,long requestTimeoutMs){
        String role=a.sections.stream().filter(OPERATOR::containsKey).findFirst().orElseThrow();
        String routes=observationRoutes(reconciliation,incidents,false);
        if(telemetry)routes=routes.substring(0,routes.length()-1)+(routes.length()>2?",":"")+"\"network\":\"/read/network-telemetry\"}";
        if(durableTelemetry)routes=routes.substring(0,routes.length()-1)+(routes.length()>2?",":"")+"\"durableTelemetry\":\"/read/durable-telemetry\"}";
        var operations=new StringJoiner(",","[","]");
        OPERATOR.get(role).stream().sorted().forEach(op->operations.add("\""+op+"\""));
        return "{\"schema\":\"ipn-portal-session-v1\",\"identity\":{\"displayName\":\""+a.user+
            "\",\"scope\":\""+a.scope+"\"},\"environment\":\""+safeLabel(environment)+
            "\",\"views\":[\"operator\"],\"endpoints\":{\"operator\":"+routes+"},\"actions\":{\"governance\":\"/action/governance\"},\"governanceOperations\":"+operations+
            sessionConfig(requestTimeoutMs,telemetry?"signed":"metrics")+"}";
    }
    private static String manifest(Staff a,String environment,boolean reviewEnabled,boolean claimEnabled,long requestTimeoutMs){
        var endpoints=new StringJoiner(",","{","}");var inquiries=new StringJoiner(",","{","}");var actions=new StringJoiner(",","{","}");
        if(reviewEnabled&&a.sections.contains("review.submit"))actions.add("\"review\":\"/action/review\"");
        if(claimEnabled&&a.sections.contains("claim.submit"))actions.add("\"claimSubmit\":\"/action/claim-submit\"");
        for(String section:a.sections){
            if(READS.containsKey(section))endpoints.add("\""+section+"\":\"/read/"+section+"\"");
            if(section.startsWith("inquiry.")){String kind=section.substring(8);inquiries.add("\""+kind+"\":\"/inquiry/"+kind+"\"");}
        }
        return "{\"schema\":\"ipn-portal-session-v1\",\"identity\":{\"displayName\":\""+a.user+
            "\",\"scope\":\""+a.scope+"\"},\"environment\":\""+safeLabel(environment)+
            "\",\"views\":[\"participant\"],\"endpoints\":{\"participant\":"+endpoints+"},\"inquiries\":"+inquiries+(actions.length()>2?",\"actions\":"+actions:"")+
            sessionConfig(requestTimeoutMs,"metrics")+"}";
    }
    private static String safeLabel(String s){
        if(!s.matches("[A-Za-z0-9 ._-]{1,80}"))throw new IllegalArgumentException("invalid environment label");return s;
    }
    static boolean scopeMatches(String expected,List<String> supplied){
        return supplied!=null&&supplied.size()==1&&expected.equals(supplied.getFirst());
    }
    /** Bounded-TTL, per-instance peppered digest cache for verified staff credentials. Never stores plaintext passwords. */
    static final class VerifiedCredentialCache {
        static final int MAX_ENTRIES=(int)Settings.Key.PORTAL_AUTH_CACHE_MAX_ENTRIES.defaultValue();
        private record CacheEntry(byte[] policyDigest,byte[] credentialDigest,Instant expiresAt){}
        private final long ttlSeconds;
        private final int maxEntries;
        private final Clock clock;
        private final byte[] pepper=new byte[32];
        private final ConcurrentHashMap<String,CacheEntry> entries=new ConcurrentHashMap<>();
        VerifiedCredentialCache(){this(Settings.get(Settings.Key.PORTAL_AUTH_CACHE_TTL_SECONDS),Settings.getInt(Settings.Key.PORTAL_AUTH_CACHE_MAX_ENTRIES),Clock.systemUTC());}
        VerifiedCredentialCache(long ttlSeconds,Clock clock){
            this(ttlSeconds,Settings.getInt(Settings.Key.PORTAL_AUTH_CACHE_MAX_ENTRIES),clock);
        }
        VerifiedCredentialCache(long ttlSeconds,int maxEntries,Clock clock){
            this.ttlSeconds=ttlSeconds;this.maxEntries=Math.max(1,maxEntries);this.clock=Objects.requireNonNull(clock);
            RANDOM.nextBytes(pepper);
        }
        byte[] digest(String fingerprint,byte[] policyDigest,byte[] rawCredential)throws GeneralSecurityException{
            var sha=MessageDigest.getInstance("SHA-256");
            sha.update(pepper);
            sha.update(fingerprint.getBytes(StandardCharsets.US_ASCII));
            sha.update((byte)0);
            sha.update(policyDigest);
            sha.update((byte)0);
            sha.update(rawCredential);
            return sha.digest();
        }
        boolean isValid(String fingerprint,byte[] policyDigest,byte[] credentialDigest){
            if(ttlSeconds<=0)return false;
            CacheEntry entry=entries.get(fingerprint);
            if(entry==null)return false;
            Instant now=clock.instant();
            if(!now.isBefore(entry.expiresAt)||!MessageDigest.isEqual(entry.policyDigest,policyDigest)){
                entries.remove(fingerprint,entry);
                return false;
            }
            return MessageDigest.isEqual(entry.credentialDigest,credentialDigest);
        }
        void put(String fingerprint,byte[] policyDigest,byte[] credentialDigest,Instant validUntil){
            if(ttlSeconds<=0)return;
            Instant now=clock.instant();
            Instant candidate=now.plusSeconds(ttlSeconds);
            Instant expiresAt=candidate.isBefore(validUntil)?candidate:validUntil;
            if(!now.isBefore(expiresAt))return;
            if(entries.size()>=maxEntries&&!entries.containsKey(fingerprint)){
                entries.entrySet().removeIf(e->!now.isBefore(e.getValue().expiresAt));
                if(entries.size()>=maxEntries){
                    String oldestKey=null;Instant oldest=null;
                    for(var e:entries.entrySet()){
                        if(oldest==null||e.getValue().expiresAt.isBefore(oldest)){
                            oldest=e.getValue().expiresAt;oldestKey=e.getKey();
                        }
                    }
                    if(oldestKey!=null)entries.remove(oldestKey);
                }
            }
            entries.put(fingerprint,new CacheEntry(policyDigest.clone(),credentialDigest.clone(),expiresAt));
        }
        void invalidate(String fingerprint){entries.remove(fingerprint);}
        void clear(){entries.clear();}
        int size(){return entries.size();}
    }
    record Staff(String user,byte[] salt,byte[] hash,int iterations,Set<String> sections,String scope,Instant validUntil,AuthThrottle throttle,
                 String fingerprint,byte[] policyDigest,VerifiedCredentialCache cache){
        boolean matches(String header)throws GeneralSecurityException{
            synchronized(throttle){
                if(throttle.blocked()){cache.invalidate(fingerprint);return false;}
            }
            if(header==null||!header.startsWith("Basic ")||header.length()>MAX_COMMAND)return recordFailure();
            byte[] raw;
            try{raw=Base64.getDecoder().decode(header.substring(6));}catch(IllegalArgumentException bad){return recordFailure();}
            try{
                String value=new String(raw,StandardCharsets.UTF_8);int colon=value.indexOf(':');
                if(colon<1||!user.equals(value.substring(0,colon)))return recordFailure();
                byte[] credDigest=cache.digest(fingerprint,policyDigest,raw);
                if(cache.isValid(fingerprint,policyDigest,credDigest)){
                    synchronized(throttle){
                        if(throttle.blocked()){cache.invalidate(fingerprint);return false;}
                        throttle.record(true);
                        return true;
                    }
                }
                char[] password=value.substring(colon+1).toCharArray();
                boolean ok;
                try{ok=MessageDigest.isEqual(hash,derive(password,salt,iterations));}
                finally{Arrays.fill(password,'\0');}
                synchronized(throttle){
                    if(throttle.blocked()){cache.invalidate(fingerprint);return false;}
                    throttle.record(ok);
                    if(ok)cache.put(fingerprint,policyDigest,credDigest,validUntil);
                    else if(throttle.blocked())cache.invalidate(fingerprint);
                    return ok;
                }
            }finally{Arrays.fill(raw,(byte)0);}
        }
        private boolean recordFailure(){
            synchronized(throttle){
                if(throttle.blocked()){cache.invalidate(fingerprint);return false;}
                throttle.record(false);
                if(throttle.blocked())cache.invalidate(fingerprint);
                return false;
            }
        }
    }
    /** Per registered certificate, no unbounded map keyed by attacker-controlled usernames or addresses. */
    static final class AuthThrottle{
        private final int max;private final Duration cooldown;private int failures;private Instant until=Instant.EPOCH;
        AuthThrottle(int max,Duration cooldown){this.max=max;this.cooldown=cooldown;}
        boolean blocked(){
            if(Instant.now().isBefore(until))return true;
            if(failures>=max)failures=0;
            return false;
        }
        void record(boolean success){
            if(success){failures=0;until=Instant.EPOCH;}
            else if(++failures>=max)until=Instant.now().plus(cooldown);
        }
    }
    /** Atomic replacement is supported. Any edit revokes prior scopes, any malformed policy denies all requests. */
    static final class StaffPolicy{
        private final Path file;private final int attempts;private final Duration cooldown;private final VerifiedCredentialCache cache;
        private byte[] digest;private Map<String,Staff> accounts=Map.of();
        StaffPolicy(Path file,int attempts,Duration cooldown){this(file,attempts,cooldown,new VerifiedCredentialCache());}
        StaffPolicy(Path file,int attempts,Duration cooldown,VerifiedCredentialCache cache){
            this.file=file;this.attempts=attempts;this.cooldown=cooldown;this.cache=Objects.requireNonNull(cache);
        }
        Staff current(String fingerprint)throws Denied{
            try{return load().get(fingerprint);}catch(Exception failure){throw new Denied(403);}
        }
        synchronized Map<String,Staff> load()throws Exception{
            try{return readPolicy();}
            catch(Exception failure){
                // Retain throttles, but never revive the previous generation after an observed invalid policy.
                digest=null;cache.clear();throw failure;
            }
        }
        private Map<String,Staff> readPolicy()throws Exception{
            SecretFiles.requirePrivate(file);byte[] bytes=readBounded(file,maxReplyBytes());
            byte[] next=MessageDigest.getInstance("SHA-256").digest(bytes);
            if(MessageDigest.isEqual(next,digest==null?new byte[0]:digest))return accounts;
            Properties props=new Properties(){
                @Override public synchronized Object put(Object key,Object value){
                    if(containsKey(key))throw new IllegalArgumentException("duplicate staff certificate entry");
                    return super.put(key,value);
                }
            };
            props.load(new ByteArrayInputStream(bytes));var map=new HashMap<String,Staff>();
            var users=new HashSet<String>();
            for(String fingerprint:props.stringPropertyNames()){
                String[] f=props.getProperty(fingerprint).split("\\|",-1);
                if(!FINGERPRINT.matcher(fingerprint).matches()||f.length!=6||!USER.matcher(f[0]).matches())
                    throw new IllegalArgumentException("invalid staff policy");
                if(!users.add(f[0].toLowerCase(Locale.ROOT)))throw new IllegalArgumentException("duplicate staff identity");
                Instant validUntil=Instant.parse(f[5]);
                if(!validUntil.toString().equals(f[5]))throw new IllegalArgumentException("canonical staff expiry required");
                int iterations=Integer.parseInt(f[1]);byte[] salt=Base64.getDecoder().decode(f[2]),hash=Base64.getDecoder().decode(f[3]);
                if(iterations<MIN_KDF||iterations>2_000_000||salt.length<16||salt.length>64||hash.length!=32)
                    throw new IllegalArgumentException("invalid password verifier");
                Set<String> permissions=Set.of(f[4].split(","));
                if(permissions.isEmpty()||permissions.stream().anyMatch(p->!READS.containsKey(p)&&!"review.submit".equals(p)&&!"claim.submit".equals(p)&&!"oversight.statistics".equals(p)&&!registrarPermission(p)&&!"developer.integration".equals(p)&&!"platform.monitor".equals(p)&&!"platform.fx.request".equals(p)&&!"platform.payout.submit".equals(p)&&!"platform.batch.submit".equals(p)&&!OPERATOR.containsKey(p)&&
                    !(p.startsWith("inquiry.")&&INQUIRIES.containsKey(p.substring(8)))))throw new IllegalArgumentException("unknown staff permission");
                if((permissions.contains("platform.monitor")||permissions.contains("platform.fx.request")||permissions.contains("platform.payout.submit")||permissions.contains("platform.batch.submit"))&&permissions.size()!=1)throw new IllegalArgumentException("exclusive platform monitoring role required");
                if(permissions.contains("developer.integration")&&permissions.size()!=1)throw new IllegalArgumentException("exclusive developer role required");
                if(permissions.contains("oversight.statistics")&&permissions.size()!=1)throw new IllegalArgumentException("exclusive oversight account required");
                if(permissions.stream().anyMatch(PortalService::registrarPermission)&&permissions.size()!=1)
                    throw new IllegalArgumentException("exclusive registrar role required");
                if(permissions.stream().anyMatch(OPERATOR::containsKey)&&
                    (permissions.size()!=1||map.values().stream().anyMatch(a->a.user.equalsIgnoreCase(f[0]))))
                    throw new IllegalArgumentException("operator account must have exactly one independent role");

                Staff prior=accounts.get(fingerprint);
                // Editing permissions or another staff record must not reset a retained certificate's lockout.
                var throttle=prior==null?new AuthThrottle(attempts,cooldown):prior.throttle;
                map.put(fingerprint,new Staff(f[0],salt,hash,iterations,permissions,UUID.randomUUID().toString(),validUntil,throttle,fingerprint,next,cache));
            }
            cache.clear();
            accounts=Map.copyOf(map);digest=next;return accounts;
        }
    }
    private static byte[] derive(char[] password,byte[] salt,int iterations)throws GeneralSecurityException{
        var spec=new PBEKeySpec(password,salt,iterations,256);
        try{return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();}
        finally{spec.clearPassword();}
    }
    private static void audit(String user,String operation){
        System.out.println("PORTAL_ACCESS "+Instant.now()+" staff="+user+" operation="+operation);
    }
    private static void forward(HttpExchange x,HttpClient client,URI target,Duration timeout,String path,String value)throws Exception{
        var req=HttpRequest.newBuilder(target.resolve(path)).timeout(timeout).header("Content-Type","text/plain")
            .POST(HttpRequest.BodyPublishers.ofString(value,StandardCharsets.US_ASCII)).build();

        var r=ParticipantClient.sendBounded(client,req,timeout);
        if(r.statusCode()!=200||!r.headers().firstValue("Content-Type").orElse("").startsWith("application/json"))throw new Denied(503);
        byte[] bytes=r.body();if(bytes.length==0||bytes.length>maxReplyBytes())throw new Denied(503);
        send(x,200,"application/json",bytes);
    }
    private static HttpClient client(SSLContext tls,Duration timeout){
        var p=new SSLParameters();p.setProtocols(new String[]{"TLSv1.3"});p.setEndpointIdentificationAlgorithm("HTTPS");
        return HttpClient.newBuilder().sslContext(tls).sslParameters(p).connectTimeout(timeout)
            .version(HttpClient.Version.HTTP_1_1).followRedirects(HttpClient.Redirect.NEVER).build();
    }
    @FunctionalInterface private interface Route{void handle(HttpsExchange exchange)throws Exception;}
    private static void start(Config c,String tlsPrefix,Route route)throws Exception{
        // Configurable network/queue/deadline limits, no production values compiled into the service.
        System.setProperty("sun.net.httpserver.maxReqTime",c.get("request.deadline.seconds"));
        System.setProperty("sun.net.httpserver.maxRspTime",c.get("response.deadline.seconds"));
        System.setProperty("sun.net.httpserver.maxReqHeaders",c.get("request.max.headers"));
        System.setProperty("sun.net.httpserver.maxConnections",c.get("max.connections"));
        var address=InetAddress.getByName(c.get("bind.address"));
        if(address.isAnyLocalAddress())throw new IllegalArgumentException("explicit interface required");
        int port=c.number("bind.port",1,65535),workers=c.number("workers",1,128),queue=c.number("queue",1,1024);
        c.number("request.deadline.seconds",1,120);c.number("response.deadline.seconds",1,180);
        c.number("request.max.headers",8,128);c.number("max.connections",1,4096);
        var tls=c.tls(tlsPrefix);var server=HttpsServer.create(new InetSocketAddress(address,port),queue);
        server.setHttpsConfigurator(new HttpsConfigurator(tls){
            @Override public void configure(HttpsParameters params){
                var p=getSSLContext().getDefaultSSLParameters();p.setProtocols(new String[]{"TLSv1.3"});p.setNeedClientAuth(true);params.setSSLParameters(p);
            }
        });
        var exec=new ThreadPoolExecutor(workers,workers,0,TimeUnit.SECONDS,new ArrayBlockingQueue<>(queue),new ThreadPoolExecutor.AbortPolicy());
        server.setExecutor(exec);server.createContext("/",exchange->{
            try{route.handle((HttpsExchange)exchange);}
            catch(Denied denied){json(exchange,denied.status,"{\"error\":\"unavailable\"}");}
            catch(IllegalArgumentException bad){json(exchange,400,"{\"error\":\"invalid_request\"}");}
            catch(Exception unavailable){if(unavailable instanceof InterruptedException)Thread.currentThread().interrupt();json(exchange,503,"{\"error\":\"unavailable\"}");}
            finally{exchange.close();}
        });
        int drainSeconds=Settings.getInt(Settings.Key.HTTP_SHUTDOWN_DRAIN_SECONDS);
        Runtime.getRuntime().addShutdownHook(new Thread(()->{
            server.stop(drainSeconds);
            exec.shutdown();
            try{
                if(!exec.awaitTermination(drainSeconds,TimeUnit.SECONDS))exec.shutdownNow();
            }catch(InterruptedException interrupted){
                exec.shutdownNow();
                Thread.currentThread().interrupt();
            }
        },"portal-shutdown"));
        server.start();System.out.println("ELEPAY IPN presentation role listening on configured interface");
    }
    private static String peer(HttpsExchange x)throws Exception{
        var cert=(X509Certificate)x.getSSLSession().getPeerCertificates()[0];cert.checkValidity();
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(cert.getEncoded()));
    }
    private static void requireHost(HttpExchange x,URI expected)throws Denied{
        String host=x.getRequestHeaders().getFirst("Host");
        String authority=expected.getRawAuthority();
        if(!authority.equalsIgnoreCase(host))throw new Denied(403);
    }
    private static String body(HttpExchange x)throws IOException{
        byte[] bytes=x.getRequestBody().readNBytes(MAX_COMMAND+1);if(bytes.length>MAX_COMMAND)throw new Denied(400);
        return new String(bytes,StandardCharsets.UTF_8);
    }
    private static String uuid(String v){if(!UUID.fromString(v).toString().equals(v))throw new IllegalArgumentException("canonical UUID required");return v;}
    private static URI origin(String value){
        URI u=URI.create(value);
        if(!"https".equals(u.getScheme())||u.getHost()==null||u.getUserInfo()!=null||!u.getPath().isEmpty()||u.getQuery()!=null||u.getFragment()!=null||
            u.getPort()==443)throw new IllegalArgumentException("canonical HTTPS origin without path; omit default port");
        return u;
    }
    private static byte[] readBounded(Path p,int limit)throws IOException{
        try(var in=Files.newInputStream(p,LinkOption.NOFOLLOW_LINKS)){
            byte[] bytes=in.readNBytes(limit+1);if(bytes.length>limit)throw new IOException("file exceeds limit");return bytes;
        }
    }
    private static Properties properties(Path p)throws IOException{
        SecretFiles.requirePrivate(p);var result=new Properties();result.load(new ByteArrayInputStream(readBounded(p,maxReplyBytes())));return result;
    }
    private static void json(HttpExchange x,int status,String value)throws IOException{send(x,status,"application/json",value.getBytes(StandardCharsets.UTF_8));}
    private static void send(HttpExchange x,int status,String type,byte[] value)throws IOException{
        var h=x.getResponseHeaders();h.set("Content-Type",type+"; charset=utf-8");h.set("Cache-Control","no-store");
        h.set("X-Content-Type-Options","nosniff");h.set("Content-Security-Policy",CONTENT_SECURITY_POLICY);
        h.set("Strict-Transport-Security","max-age=31536000");h.set("Referrer-Policy","no-referrer");
        x.sendResponseHeaders(status,value.length);x.getResponseBody().write(value);
    }
    private static final class Denied extends IOException{
        private static final long serialVersionUID=1L;private final int status;
        Denied(int status){this.status=status;}
    }
    private record Config(Properties p){
        Config(Path file)throws IOException{this(properties(file));}
        String get(String key){String v=p.getProperty(key);if(v==null||v.isBlank())throw new IllegalArgumentException("missing "+key);return v;}
        Path path(String key){return Path.of(get(key));}
        int number(String key,int min,int max){int n=Integer.parseInt(get(key));if(n<min||n>max)throw new IllegalArgumentException("invalid "+key);return n;}
        Duration duration(String key){return Duration.ofSeconds(number(key,1,(int)Settings.Key.PORTAL_REQUEST_TIMEOUT_SECONDS.max()));}
        SSLContext tls(String prefix)throws Exception{
            char[] kp=SecretFiles.readChars(path(prefix+".key.password.file")),tp=SecretFiles.readChars(path(prefix+".trust.password.file"));
            try{
                var key=KeyStore.getInstance("PKCS12");SecretFiles.requirePrivate(path(prefix+".keystore"));
                try(var in=Files.newInputStream(path(prefix+".keystore"),LinkOption.NOFOLLOW_LINKS)){key.load(in,kp);}
                var trust=KeyStore.getInstance("PKCS12");
                try(var in=Files.newInputStream(path(prefix+".truststore"),LinkOption.NOFOLLOW_LINKS)){trust.load(in,tp);}
                var km=KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());km.init(key,kp);
                var tm=TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());tm.init(trust);
                var context=SSLContext.getInstance("TLSv1.3");context.init(km.getKeyManagers(),tm.getTrustManagers(),RANDOM);return context;
            }finally{Arrays.fill(kp,'\0');Arrays.fill(tp,'\0');}
        }
    }
}
