package com.elepay.ipn.verification;

import com.elepay.ipn.kernel.RuntimeMode;
import com.elepay.ipn.kernel.Settings;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Keeps operational values out of the code (no database needed):
 * docs/CONFIGURATION.md matches the Settings registry; defaults are valid; bad values are refused; and no
 * new hard-coded timeout, pool size or sleep appears in main sources.
 */
public final class ConfigurationChecks {
    private static final Pattern[] FORBIDDEN={
        Pattern.compile("lock_timeout='\\d"),Pattern.compile("statement_timeout='\\d"),Pattern.compile("idle_in_transaction_session_timeout='\\d"),
        Pattern.compile("pooled\\([^)]*,\\s*\\d+\\s*\\)"),Pattern.compile("Thread\\.sleep\\(\\s*\\d"),
        Pattern.compile("setSoTimeout\\(\\s*\\d"),Pattern.compile("set(Connect|Socket)Timeout\\(\\s*\\d"),
        Pattern.compile("markOverdue\\(\\s*\\d"),Pattern.compile("setQueryTimeout\\(\\s*\\d"),
        Pattern.compile("set(Connection|Validation|Idle)Timeout\\(\\s*\\d"),Pattern.compile("set(MaxLifetime|MinimumIdle)\\((\\s*Math\\.min\\()?\\s*\\d"),
        Pattern.compile("sun\\.net\\.httpserver\\.[A-Za-z]+\"\\s*,\\s*\"\\d"),
        Pattern.compile("},\\s*\\d+\\s*,\\s*\\d+\\s*,\\s*TimeUnit"),       // scheduleWithFixedDelay(..., 0, 250, unit)
        Pattern.compile("[a-z]\\s*<\\s*\\d+\\s*&&\\s*\\w+\\.runOnce")}; // for(i<16&&worker.runOnce(...))

    public static void main(String[] args)throws Exception{
        Path root=Path.of(args.length>0?args[0]:".");
        String doc=Files.readString(root.resolve("docs/CONFIGURATION.md"));
        check(doc.contains(Settings.markdown()),"docs/CONFIGURATION.md is out of date: paste the output of Settings.markdown() into it");
        Settings.load(name->null);
        try{Settings.load(Map.of("IPN_DB_LOCK_TIMEOUT_MS","0")::get);throw new AssertionError("out-of-range value accepted");}
        catch(IllegalStateException expected){check(expected.getMessage().contains("IPN_DB_LOCK_TIMEOUT_MS"),"error names the setting");}
        try{Settings.load(Map.of("IPN_GATEWAY_WORKERS","four")::get);throw new AssertionError("non-numeric value accepted");}
        catch(IllegalStateException expected){/* refused */}
        check(Settings.load(Map.of("IPN_GATEWAY_WORKERS","8")::get).get(Settings.Key.GATEWAY_WORKERS)==8,"override applies");
        for(String key:new String[]{"payee_response_deadline_seconds","debit_mandate_window_seconds","dispatch_lease_seconds","authority_batch_size"})
            check(doc.contains("`"+key+"`"),"database setting "+key+" missing from docs/CONFIGURATION.md");
        StringBuilder found=new StringBuilder();
        try(Stream<Path> files=Files.walk(root)){
            for(Path f:(Iterable<Path>)files.filter(p->p.toString().endsWith(".java")&&p.toString().contains("/src/main/"))::iterator){
                var lines=Files.readAllLines(f);
                for(int i=0;i<lines.size();i++)for(var p:FORBIDDEN)if(p.matcher(lines.get(i)).find())
                    found.append("\n  ").append(root.relativize(f)).append(':').append(i+1).append("  ").append(lines.get(i).strip());
            }
        }
        check(found.isEmpty(),"hard-coded operational values; add them to Settings instead:"+found);
        StringBuilder modes=new StringBuilder();
        try(Stream<Path> files=Files.walk(root)){
            for(Path f:(Iterable<Path>)files.filter(p->p.toString().endsWith(".java")&&p.toString().contains("/src/main/")&&!p.endsWith("RuntimeMode.java"))::iterator){
                var lines=Files.readAllLines(f);
                for(int i=0;i<lines.size();i++)if(lines.get(i).contains("\"IPN_ENV\""))modes.append("\n  ").append(root.relativize(f)).append(':').append(i+1);
            }
        }
        StringBuilder raw=new StringBuilder();
        try(Stream<Path> files=Files.walk(root)){
            for(Path f:(Iterable<Path>)files.filter(p->p.toString().endsWith(".java")&&p.toString().contains("/src/main/")&&!p.endsWith("Settings.java"))::iterator){
                var lines=Files.readAllLines(f);
                for(int i=0;i<lines.size();i++)if(lines.get(i).matches("(?i).*SET\\s+LOCAL\\s+(lock|statement|idle_in_transaction_session)_timeout.*"))
                    raw.append("\n  ").append(root.relativize(f)).append(':').append(i+1);
            }
        }
        check(raw.isEmpty(),"set transaction timeouts with Settings.applyTransactionTimeouts(...), not raw SET LOCAL:"+raw);
        check(modes.isEmpty(),"read the runtime mode with Settings.requireMode(RuntimeMode...), not IPN_ENV directly:"+modes);
        System.out.println("PASS: settings documented, validated and overridable; no hard-coded timeouts, pool sizes, sleeps, poll intervals or batch sizes in main sources");
        databaseTls();
        cryptoAllowlist(root);
        runtimeMode();
        planCachedQueriesUnchanged(root);
        portalStaticChecks(root);
        scriptCryptoChecks(root);
        mainSourceHardcodingChecks(root);
        deployEnvVarChecks(root);
    }
    /** V064 moved hot functions into PL/pgSQL for plan reuse only: each query must match its previous definition exactly. */
    private static void planCachedQueriesUnchanged(Path root)throws java.io.IOException{
        Path dir=root.resolve("ipn-schema/src/main/resources/db/migration");
        var files=new java.util.ArrayList<Path>();
        try(Stream<Path> s=Files.list(dir)){s.filter(p->p.getFileName().toString().matches("V\\d+__.*\\.sql")).forEach(files::add);}
        files.sort(java.util.Comparator.comparingInt(p->Integer.parseInt(p.getFileName().toString().replaceAll("^V(\\d+)__.*","$1"))));
        String v064=Files.readString(dir.resolve("V064__plan_cached_dispatch.sql"));
        for(String fn:new String[]{"claim_native_dispatch","claim_customer_review","claim_verified_cop","native_locked_dispatch"}){
            String previous=null;
            for(Path f:files){
                if(f.getFileName().toString().startsWith("V064__"))break;
                String text=Files.readString(f);
                var m=Pattern.compile("CREATE (?:OR REPLACE )?FUNCTION "+fn+"\\(.*?AS \\$\\$(.*?)\\$\\$;",Pattern.DOTALL).matcher(text);
                while(m.find())previous=m.group(1);
            }
            check(previous!=null,"previous definition of "+fn);
            var now=Pattern.compile("FUNCTION "+fn+"\\(.*?AS \\$plan\\$(.*?)\\$plan\\$;",Pattern.DOTALL).matcher(v064);
            check(now.find(),"V064 definition of "+fn);
            String query=previous.strip().replaceAll(";$","").replaceAll("\\s+"," ");
            check(now.group(1).replaceAll("\\s+"," ").contains(query),fn+": V064 must keep the query exactly; only the PL/pgSQL wrapper may change");
        }
        System.out.println("PASS: plan-cached dispatch functions keep their queries exactly");
    }
    /** IPN_ENV is parsed strictly; production refuses development-only components. */
    private static void runtimeMode()throws Exception{
        check(RuntimeMode.parse("development")==RuntimeMode.DEVELOPMENT&&RuntimeMode.parse("production")==RuntimeMode.PRODUCTION,"modes parse");
        for(String bad:new String[]{null,"","Production","prod","development ","test"}){
            try{RuntimeMode.parse(bad);throw new AssertionError("accepted IPN_ENV="+bad);}catch(IllegalStateException expected){/* fails closed */}
        }
        var dev=Map.of("IPN_ENV","production","IPN_RESPONSE_BACKEND","development-file","IPN_RESPONSE_PQ_PKCS8","/keys/pq.p8",
            "IPN_GATEWAY_DB_URL","jdbc:postgresql://127.0.0.1/ipn");
        var problems=RuntimeMode.productionProblems(dev);
        check(problems.size()==4,"production names each development component: "+problems);
        try{RuntimeMode.requireProductionReady(dev);throw new AssertionError("development components accepted in production");}
        catch(IllegalStateException expected){check(expected.getMessage().contains("IPN_RESPONSE_PQ_PKCS8"),"refusal names the component");}
        var ready=Map.of("IPN_ENV","production","IPN_NETWORK_ID","test-network","IPN_RESPONSE_BACKEND","pkcs11",
            "IPN_GATEWAY_DB_URL","jdbc:postgresql://db.internal/ipn?sslmode=verify-full&sslrootcert=/run/ca.pem");
        RuntimeMode.requireProductionReady(ready);
        for(String address:new String[]{"127.0.0.1","10.0.0.1","172.16.0.1","192.168.1.1","100.64.0.1","[::1]","[fd00::1]"})
            check(RuntimeMode.productionProblems(Map.of("IPN_HEALTH_BIND",address)).isEmpty(),"private health bind: "+address);
        for(String address:new String[]{"0.0.0.0","[::]","8.8.8.8","[2001:4860::1]","169.254.1.1","localhost"})
            check(!RuntimeMode.productionProblems(Map.of("IPN_HEALTH_BIND",address)).isEmpty(),"unsafe health bind: "+address);
        Path secret=Files.createTempFile("ipn-preflight-", ".secret");
        try{
            var key=Map.of("IPN_TLS_KEY_PASSWORD_FILE",secret.toString());
            Files.setPosixFilePermissions(secret,java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"));
            check(RuntimeMode.productionProblems(key).isEmpty(),"private password accepted");
            Files.setPosixFilePermissions(secret,java.nio.file.attribute.PosixFilePermissions.fromString("rw-r--r--"));
            check(!RuntimeMode.productionProblems(key).isEmpty(),"world-readable password refused");
        }finally{Files.deleteIfExists(secret);}
        check(!RuntimeMode.productionProblems(Map.of("IPN_UNUSED_PKCS8","")).isEmpty(),"software key variable refused even if empty");
        check(!RuntimeMode.productionProblems(Map.of("IPN_OTHER_BACKEND","development-file")).isEmpty(),"other development backend refused");
        check(RuntimeMode.productionProblems(Map.of("IPN_FINALITY_BACKEND","development-file")).size()==1,"finality software backend rejected");
        check(RuntimeMode.productionProblems(Map.of("IPN_FINALITY_BACKEND","pkcs11")).isEmpty(),"finality token backend accepted");
        try{RuntimeMode.requireProductionReady(Map.of("IPN_ENV","development"));throw new AssertionError("development env passed the production preflight");}
        catch(IllegalStateException expected){/* refused */}
        try{com.elepay.ipn.gateway.ProductionGatewayService.bindAddress(Map.of("IPN_GATEWAY_BIND","127.0.0.1:8443"));throw new AssertionError("loopback production bind");}
        catch(IllegalStateException expected){/* a real interface is required */}
        try{com.elepay.ipn.gateway.ProductionGatewayService.bindAddress(Map.of());throw new AssertionError("missing production bind");}
        catch(IllegalStateException expected){/* refused */}
        var bind=com.elepay.ipn.gateway.ProductionGatewayService.bindAddress(Map.of("IPN_GATEWAY_BIND","10.20.0.7:8443"));
        check(bind.getPort()==8443&&bind.getHostString().equals("10.20.0.7"),"production bind parsed");
        check(!RuntimeMode.productionProblems(Map.of("IPN_ISO_BIZ_SVC","")).isEmpty(),"blank IPN_ISO_BIZ_SVC refused");
        check(!RuntimeMode.productionProblems(Map.of("IPN_ISO_BIZ_SVC","elepay.ipn.dev.v1")).isEmpty(),".dev. IPN_ISO_BIZ_SVC refused");
        check(!RuntimeMode.productionProblems(Map.of("IPN_ISO_BIZ_SVC","bad biz svc")).isEmpty(),"invalid IPN_ISO_BIZ_SVC refused");
        check(RuntimeMode.productionProblems(Map.of("IPN_ISO_BIZ_SVC","elepay.ipn.prod.v1")).isEmpty(),"valid IPN_ISO_BIZ_SVC accepted");
        try{Settings.isoBizSvc(k->null,RuntimeMode.PRODUCTION);throw new AssertionError("missing IPN_ISO_BIZ_SVC accepted in production");}
        catch(IllegalStateException expected){/* refused */}
        try{Settings.isoBizSvc(Map.of("IPN_ISO_BIZ_SVC","elepay.ipn.dev.v1")::get,RuntimeMode.PRODUCTION);throw new AssertionError(".dev. IPN_ISO_BIZ_SVC accepted in production");}
        catch(IllegalStateException expected){/* refused */}
        check("elepay.ipn.prod.v1".equals(Settings.isoBizSvc(Map.of("IPN_ISO_BIZ_SVC","elepay.ipn.prod.v1")::get,RuntimeMode.PRODUCTION)),"valid production IPN_ISO_BIZ_SVC returned");
        System.out.println("PASS: runtime mode is strict; production refuses development keys, signers, unverified database TLS, .dev. BizSvc and loopback binds");
    }
    private static void check(boolean ok,String message){if(!ok)throw new AssertionError(message);}
    /** Database traffic off the host must use verified TLS; loopback is exempt. */
    private static void databaseTls(){
        for(String ok:new String[]{"jdbc:postgresql://127.0.0.1:5432/ipn","jdbc:postgresql://localhost/ipn","jdbc:postgresql://[::1]:5432/ipn",
                "jdbc:postgresql://db.internal:5432/ipn?sslmode=verify-full&sslrootcert=/run/secrets/ca.pem"})
            com.elepay.ipn.kernel.Database.requireTlsOffLoopback("TEST",url(ok));
        for(String bad:new String[]{"jdbc:postgresql://db.internal:5432/ipn","jdbc:postgresql://10.0.0.5/ipn?sslmode=require",
                "jdbc:postgresql://127.0.0.1,db.internal/ipn"}){
            try{com.elepay.ipn.kernel.Database.requireTlsOffLoopback("TEST",url(bad));throw new AssertionError("accepted "+bad);}
            catch(IllegalStateException expected){/* refused */}
        }
        String safe="jdbc:postgresql://db.internal/ipn?sslmode=verify-full&sslrootcert=/run/ca.pem";
        com.elepay.ipn.kernel.Database.requireProductionUrl("TEST",safe);
        com.elepay.ipn.kernel.Database.requireProductionUrl("TEST",
            "jdbc:postgresql://pg-dc1.ipn.internal:5432,pg-dc2.ipn.internal:5432/ipn?sslmode=verify-full&sslrootcert=/run/ca.pem&targetServerType=primary&hostRecheckSeconds=2");
        for(String bad:new String[]{
            safe+"&sslfactory=org.postgresql.ssl.NonValidatingFactory",
            safe+"&sslhostnameverifier=custom.Verifier",
            safe+"&sslmode=disable",safe+"&%73slmode=disable",
            safe+"&user=other",safe+"&password=secret",safe+"&options=-c%20role%3Dother",
            safe+"&service=other",safe+"&targetServerType=preferSecondary",safe+"&targetServerType=any",
            safe+"&hostRecheckSeconds=0",safe+"&hostRecheckSeconds=999",safe+"&hostRecheckSeconds=abc",
            "jdbc:postgresql://pg-dc1.ipn.internal,,pg-dc2.ipn.internal/ipn?sslmode=verify-full",
            safe+"&", "jdbc:postgresql://user:password@db.internal/ipn?sslmode=verify-full"}){
            try{com.elepay.ipn.kernel.Database.requireProductionUrl("TEST",bad);throw new AssertionError("unsafe JDBC properties accepted");}
            catch(IllegalStateException expected){check(!expected.getMessage().contains("password@"),"no URL in error");}
        }
        check(!RuntimeMode.productionProblems(Map.of("IPN_DB_PASSWORD","secret")).isEmpty(),"raw DB password rejected");
        check(Settings.Key.GATEWAY_WORKERS.max()==31,"gateway worker budget leaves one notification connection");
        System.out.println("PASS: database connections require verified TLS and production JDBC property allowlist");
    }
    private static org.postgresql.ds.PGSimpleDataSource url(String u){var d=new org.postgresql.ds.PGSimpleDataSource();d.setURL(u);return d;}
    /** Every algorithm named in a getInstance call must be one IPN chose on purpose; known-weak names are banned outright. */
    private static final java.util.Set<String> ALGORITHMS=java.util.Set.of("ML-DSA-65","SHA256withECDSA","EC","secp256r1","SHA-256","HmacSHA256","TLSv1.3","PKCS11","PKCS12");
    private static final Pattern NAMED=Pattern.compile("getInstance\\(\\s*\"([^\"]+)\"");
    private static final Pattern WEAK=Pattern.compile("\"(?i:(MD2|MD4|MD5|SHA-?1|SHA1with[A-Za-z]+|MD5with[A-Za-z]+|DES|DESede|3DES|RC2|RC4|ARCFOUR|Blowfish|TLSv1|TLSv1\\.1|SSLv3|SSL|RSA|DSA|AES/ECB[^\"]*|[A-Za-z]+/ECB/[^\"]*|NONEwith[A-Za-z]+))\"");
    private static void cryptoAllowlist(java.nio.file.Path root)throws java.io.IOException{
        var problems=new java.util.ArrayList<String>();
        try(var files=java.nio.file.Files.walk(root)){
            for(var f:files.filter(x->x.toString().endsWith(".java")&&x.toString().contains("/src/main/")&&!x.toString().contains("/target/")).toList()){
                String text=java.nio.file.Files.readString(f);
                var m=NAMED.matcher(text);
                while(m.find())if(!ALGORITHMS.contains(m.group(1))&&
                    !(f.endsWith("PortalService.java")&&"PBKDF2WithHmacSHA256".equals(m.group(1))))problems.add(root.relativize(f)+": getInstance(\""+m.group(1)+"\") is not on the algorithm allowlist");
                var w=WEAK.matcher(text);
                while(w.find())problems.add(root.relativize(f)+": weak or unapproved algorithm "+w.group());
            }
        }
        if(!problems.isEmpty())throw new AssertionError(String.join("\n",problems));
        if(!WEAK.matcher("\"SHA1withRSA\"").find()||!WEAK.matcher("\"AES/ECB/PKCS5Padding\"").find()||WEAK.matcher("\"ML-DSA-65\"").find())
            throw new AssertionError("weak-algorithm pattern self-test failed");
        System.out.println("PASS: only approved cryptography (ML-DSA-65, ECDSA P-256/SHA-256, SHA-256, HMAC-SHA256, TLS 1.3; PBKDF2-HMAC-SHA256 for portal staff password verification only); no weak algorithm names in main sources");
    }
    private static final java.util.Set<String> FORBIDDEN_NPM_NAMES=java.util.Set.of("package.json","package-lock.json","yarn.lock","pnpm-lock.yaml","node_modules");
    private static final Pattern[] FORBIDDEN_PORTAL={
        Pattern.compile("\\binnerHTML\\b"),Pattern.compile("\\bouterHTML\\b"),Pattern.compile("\\binsertAdjacentHTML\\b"),
        Pattern.compile("\\bdocument\\.write\\s*\\("),Pattern.compile("\\blocalStorage\\b"),Pattern.compile("\\bsessionStorage\\b"),
        Pattern.compile("\\beval\\s*\\("),Pattern.compile("\\bnew\\s+Function\\s*\\("),
        Pattern.compile("AbortSignal\\.timeout\\(\\s*\\d"),Pattern.compile("['\"]Ghana Card['\"]")};
    private static final Pattern PORTAL_GHS=Pattern.compile("['\"]GHS['\"]");
    private static void portalStaticChecks(Path root)throws java.io.IOException{
        StringBuilder problems=new StringBuilder();
        for(String npmName:FORBIDDEN_NPM_NAMES){
            if(Files.exists(root.resolve(npmName)))problems.append("\n  ").append(npmName).append(" (npm/node_modules forbidden at repo root)");
        }
        Path portals=root.resolve("portals");
        if(Files.isDirectory(portals)){
            try(Stream<Path> walk=Files.walk(portals)){
                for(Path p:walk.toList()){
                    Path rel=root.relativize(p);
                    String fileName=p.getFileName().toString();
                    if(FORBIDDEN_NPM_NAMES.contains(fileName)){
                        problems.append("\n  ").append(rel).append(" (npm/node_modules forbidden under portals/)");
                        continue;
                    }
                    if(!Files.isRegularFile(p))continue;
                    String relStr=rel.toString().replace('\\','/');
                    if(relStr.startsWith("portals/tests/")||fileName.endsWith(".test.mjs"))continue;
                    if(!(fileName.endsWith(".js")||fileName.endsWith(".mjs")||fileName.endsWith(".html")))continue;
                    var lines=Files.readAllLines(p);
                    for(int i=0;i<lines.size();i++){
                        String line=lines.get(i);
                        for(var pat:FORBIDDEN_PORTAL){
                            if(pat.matcher(line).find())
                                problems.append("\n  ").append(relStr).append(':').append(i+1).append("  ").append(line.strip());
                        }
                        if(PORTAL_GHS.matcher(line).find()){
                            boolean allowedDefault="portal-model.mjs".equals(fileName)&&"settlementCurrency:\"GHS\",".equals(line.strip());
                            if(!allowedDefault)
                                problems.append("\n  ").append(relStr).append(':').append(i+1).append("  hardcoded GHS: ").append(line.strip());
                        }
                    }
                }
            }
        }
        check(problems.isEmpty(),"portal static checks failed:"+problems);
        System.out.println("PASS: portals/ has zero npm artifacts, zero unsafe DOM/storage/eval APIs, zero hardcoded timeouts or country/currency literals");
    }
    private static final Pattern SCRIPT_RSA=Pattern.compile("(?i)(-newkey\\s+rsa\\b|\\brsa:\\d+\\b)");
    private static void scriptCryptoChecks(Path root)throws java.io.IOException{
        StringBuilder problems=new StringBuilder();
        Path scripts=root.resolve("scripts");
        if(Files.isDirectory(scripts)){
            try(Stream<Path> walk=Files.walk(scripts)){
                for(Path p:walk.filter(x->Files.isRegularFile(x)&&x.toString().endsWith(".sh")).toList()){
                    var lines=Files.readAllLines(p);
                    for(int i=0;i<lines.size();i++){
                        if(SCRIPT_RSA.matcher(lines.get(i)).find())
                            problems.append("\n  ").append(root.relativize(p)).append(':').append(i+1).append("  ").append(lines.get(i).strip());
                    }
                }
            }
        }
        check(problems.isEmpty(),"scripts must use EC P-256, not RSA:"+problems);
        System.out.println("PASS: scripts/ contain no RSA key generation");
    }
    private static final Pattern SERVER_STOP_ZERO=Pattern.compile("server\\.stop\\(\\s*0\\s*\\)");
    private static void mainSourceHardcodingChecks(Path root)throws java.io.IOException{
        StringBuilder problems=new StringBuilder();
        try(Stream<Path> walk=Files.walk(root)){
            for(Path f:walk.filter(x->x.toString().endsWith(".java")&&x.toString().contains("/src/main/")&&!x.toString().contains("/target/")).toList()){
                var lines=Files.readAllLines(f);
                boolean isSettings=f.endsWith("Settings.java");
                boolean isHealthServer=f.endsWith("HealthServer.java");
                for(int i=0;i<lines.size();i++){
                    String line=lines.get(i);
                    if(!isSettings&&line.contains("\"elepay.ipn.dev.v1\""))
                        problems.append("\n  ").append(root.relativize(f)).append(':').append(i+1).append("  hardcoded dev BizSvc: ").append(line.strip());
                    if(!isHealthServer&&SERVER_STOP_ZERO.matcher(line).find())
                        problems.append("\n  ").append(root.relativize(f)).append(':').append(i+1).append("  abrupt server.stop(0): ").append(line.strip());
                }
            }
        }
        check(problems.isEmpty(),"main source hardcoding checks failed:"+problems);
        System.out.println("PASS: no hardcoded dev BizSvc outside Settings.java and no abrupt server.stop(0) outside HealthServer.java");
    }
    private static final Pattern JAVA_IPN_LITERAL=Pattern.compile("\"(IPN_[A-Z0-9_]+)\"");
    private static final Pattern SYSTEMD_IPN_REF=Pattern.compile("\\$\\{?(IPN_[A-Z0-9_]+)\\}?");
    private static final Pattern YAML_CONFIGMAP_KEY=Pattern.compile("^\\s*(IPN_[A-Z0-9_]+)\\s*:");
    private static final Pattern YAML_ENV_NAME=Pattern.compile("^\\s*-\\s*name:\\s*(IPN_[A-Z0-9_]+)\\b");
    private static final Pattern ENV_EXAMPLE_DEF=Pattern.compile("^\\s*(IPN_[A-Z0-9_]+)\\s*=");
    private static void deployEnvVarChecks(Path root)throws java.io.IOException{
        var known=new java.util.HashSet<String>();
        for(var k:Settings.Key.values())known.add(k.env());
        for(var k:Settings.TextKey.values())known.add(k.env());
        try(Stream<Path> walk=Files.walk(root)){
            for(Path f:walk.filter(x->x.toString().endsWith(".java")&&x.toString().contains("/src/main/")&&!x.toString().contains("/target/")).toList()){
                String text=Files.readString(f);
                var m=JAVA_IPN_LITERAL.matcher(text);
                while(m.find()){
                    String name=m.group(1);
                    known.add(name);
                    if(name.endsWith("_DB")){
                        known.add(name+"_URL");known.add(name+"_USER");known.add(name+"_PASSWORD_FILE");
                    }
                }
            }
        }
        Path systemdDir=root.resolve("deploy/systemd");
        if(Files.isDirectory(systemdDir)){
            try(Stream<Path> walk=Files.walk(systemdDir)){
                for(Path f:walk.filter(Files::isRegularFile).toList()){
                    var m=SYSTEMD_IPN_REF.matcher(Files.readString(f));
                    while(m.find())known.add(m.group(1));
                }
            }
        }
        check(!known.contains("IPN_DB_IDLE_TX_TIMEOUT_MS"),"deploy env check self-test failed: dead env var should not be known");
        StringBuilder problems=new StringBuilder();
        Path k8sDir=root.resolve("deploy/k8s");
        if(Files.isDirectory(k8sDir)){
            try(Stream<Path> walk=Files.list(k8sDir)){
                for(Path f:walk.filter(x->Files.isRegularFile(x)&&x.getFileName().toString().endsWith(".yaml")).toList()){
                    var lines=Files.readAllLines(f);
                    for(int i=0;i<lines.size();i++){
                        String line=lines.get(i);
                        var m1=YAML_CONFIGMAP_KEY.matcher(line);
                        if(m1.find()&&!known.contains(m1.group(1)))
                            problems.append("\n  ").append(root.relativize(f)).append(':').append(i+1).append("  unknown env var ").append(m1.group(1));
                        var m2=YAML_ENV_NAME.matcher(line);
                        if(m2.find()&&!known.contains(m2.group(1)))
                            problems.append("\n  ").append(root.relativize(f)).append(':').append(i+1).append("  unknown env var ").append(m2.group(1));
                    }
                }
            }
        }
        Path cfgDir=root.resolve("deploy/config");
        if(Files.isDirectory(cfgDir)){
            try(Stream<Path> walk=Files.list(cfgDir)){
                for(Path f:walk.filter(x->Files.isRegularFile(x)&&x.getFileName().toString().endsWith(".env.example")).toList()){
                    var lines=Files.readAllLines(f);
                    for(int i=0;i<lines.size();i++){
                        String line=lines.get(i);
                        var m=ENV_EXAMPLE_DEF.matcher(line);
                        if(m.find()&&!known.contains(m.group(1)))
                            problems.append("\n  ").append(root.relativize(f)).append(':').append(i+1).append("  unknown env var ").append(m.group(1));
                    }
                }
            }
        }
        check(problems.isEmpty(),"deploy/ contains unknown or dead IPN_* environment variables:"+problems);
        System.out.println("PASS: every IPN_* env var in deploy/k8s/*.yaml and deploy/config/*.env.example maps to a real Settings key or runtime env var");
    }
}
