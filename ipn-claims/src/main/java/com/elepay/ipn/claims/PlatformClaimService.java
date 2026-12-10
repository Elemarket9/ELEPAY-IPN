package com.elepay.ipn.claims;

import com.elepay.ipn.kernel.*;
import com.sun.net.httpserver.*;
import javax.crypto.SecretKey;
import javax.net.ssl.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.security.cert.X509Certificate;
import java.sql.SQLException;
import java.time.*;
import java.math.BigDecimal;
import java.util.*;
import java.util.concurrent.*;
import java.io.IOException;

/** One separate process per platform/sponsor login. Production TLS terminates here. */
public final class PlatformClaimService{
    private PlatformClaimService(){}
    public static void main(String[] args)throws Exception{start(args,false);}
    public static void readOnlyMain(String[] args)throws Exception{start(args,true);}
    private static void start(String[] args,boolean readOnly)throws Exception{
        Settings.requireMode(RuntimeMode.PRODUCTION);RuntimeMode.requireProductionReady(System.getenv());
        if(args.length!=1)throw new IllegalArgumentException((readOnly?"platform-status-production":"platform-claims-production")+" PRIVATE_CONFIG");
        Path file=Path.of(args[0]);SecretFiles.requirePrivate(file);var config=new Properties();
        try(var in=Files.newInputStream(file,LinkOption.NOFOLLOW_LINKS)){config.load(in);}
        // This host must never receive another role's database credentials.

        String dbPrefix=readOnly?"IPN_CLAIM_PLATFORM_READ_DB":"IPN_CLAIM_INTAKE_DB";
        String role=readOnly?"platform-status":"platform-claims";
        if(System.getenv().keySet().stream().anyMatch(k->((k.endsWith("_DB_URL")||k.endsWith("_DB_USER")||
            k.endsWith("_DB_PASSWORD")||k.endsWith("_DB_PASSWORD_FILE"))&&!k.startsWith(dbPrefix+"_"))||
            k.startsWith("IPN_OWNER_")))throw new IllegalStateException("isolated platform host required");
        var domain=SigningDomain.current();
        String pin=req(config,"platform.certificate.sha256");
        String host=req(config,"bind.host");
        if(!host.matches("[0-9a-fA-F:.]+"))throw new IllegalArgumentException("literal bind address required");
        InetAddress address=InetAddress.getByName(host);
        if(address.isAnyLocalAddress()||address.isLoopbackAddress())throw new IllegalArgumentException("explicit nonloopback interface required");
        int port=integer(config,"bind.port",1,65535);
        int workers=integerOrDefault(config,"workers",Settings.getInt(Settings.Key.PLATFORM_WORKERS),
            (int)Settings.Key.PLATFORM_WORKERS.min(),(int)Settings.Key.PLATFORM_WORKERS.max());
        int queue=integerOrDefault(config,"queue",Settings.getInt(Settings.Key.GATEWAY_QUEUE),
            (int)Settings.Key.GATEWAY_QUEUE.min(),(int)Settings.Key.GATEWAY_QUEUE.max());
        int rate=integerOrDefault(config,"requests.per.second",Settings.getInt(Settings.Key.GATEWAY_REQUESTS_PER_SECOND),
            (int)Settings.Key.GATEWAY_REQUESTS_PER_SECOND.min(),(int)Settings.Key.GATEWAY_REQUESTS_PER_SECOND.max());
        System.setProperty("sun.net.httpserver.maxReqTime",Long.toString(Settings.get(Settings.Key.GATEWAY_REQUEST_DEADLINE_SECONDS)));
        System.setProperty("sun.net.httpserver.maxRspTime",Long.toString(Settings.get(Settings.Key.GATEWAY_RESPONSE_DEADLINE_SECONDS)));
        System.setProperty("sun.net.httpserver.idleInterval",Long.toString(Settings.get(Settings.Key.GATEWAY_IDLE_SECONDS)));
        System.setProperty("sun.net.httpserver.maxReqHeaders",Long.toString(Settings.get(Settings.Key.GATEWAY_MAX_HEADERS)));
        var tls=tls(config);
        var identity=readOnly?null:identity(config,domain);
        var stop=new CountDownLatch(1);
        Runtime.getRuntime().addShutdownHook(new Thread(stop::countDown));
        try(var source=Database.pooled(dbPrefix,role,workers)){
            var service=readOnly?PlatformClaims.monitoring(source,domain):new PlatformClaims(source,domain,identity);
            service.check(pin);
            var server=HttpsServer.create(new InetSocketAddress(address,port),queue);
            server.setHttpsConfigurator(new HttpsConfigurator(tls){
                @Override public void configure(HttpsParameters p){var v=tls.getDefaultSSLParameters();v.setProtocols(new String[]{"TLSv1.3"});v.setNeedClientAuth(true);p.setSSLParameters(v);}
            });
            var executor=new ThreadPoolExecutor(workers,workers,0,TimeUnit.SECONDS,new ArrayBlockingQueue<>(queue),new ThreadPoolExecutor.AbortPolicy());
            server.setExecutor(executor);var limiter=new Rate(rate);
            server.createContext("/",e->handle(e,service,pin,limiter,readOnly));
            server.start();
            try(var health=HealthServer.startIfConfigured(role,Map.of(
                "database",HealthServer.database(source),"principal",()->service.check(pin)),()->Database.poolMetrics(source))){
                if(health!=null)System.out.println("Platform health endpoint active on port "+health.port());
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
    private static void handle(HttpExchange e,PlatformClaims service,String pinned,Rate limiter,boolean readOnly)throws IOException{
        try(e){
            e.getResponseHeaders().set("Cache-Control","no-store");e.getResponseHeaders().set("X-Content-Type-Options","nosniff");
            try{
                if(!(e instanceof HttpsExchange secure)||!"TLSv1.3".equals(secure.getSSLSession().getProtocol())){
                    respond(e,403,"{\"error\":\"forbidden\"}");return;
                }
                var cert=(X509Certificate)secure.getSSLSession().getPeerCertificates()[0];cert.checkValidity();
                String fingerprint=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(cert.getEncoded()));
                if(!MessageDigest.isEqual(fingerprint.getBytes(StandardCharsets.US_ASCII),pinned.getBytes(StandardCharsets.US_ASCII))){
                    respond(e,403,"{\"error\":\"forbidden\"}");return;
                }
                if(!limiter.allow()){respond(e,429,"{\"error\":\"rate_limited\"}");return;}
                String method=e.getRequestMethod();
                if(e.getRequestURI().getRawQuery()!=null||(!"POST".equals(method)&&!"GET".equals(method))){
                    respond(e,405,"{\"error\":\"method_not_allowed\"}");return;
                }
                String path=e.getRequestURI().getRawPath();
                if("GET".equals(method)){
                    if(allowedPath(path,false)){respond(e,405,"{\"error\":\"method_not_allowed\"}");return;}
                    if(e.getRequestBody().readNBytes(1).length>0){respond(e,400,"{\"error\":\"invalid_request\"}");return;}
                    var route=resolveGet(path);
                    if(route==null){respond(e,404,"{\"error\":\"not_found\"}");return;}
                    switch(route.kind()){
                        case "payout" -> {var r=service.status(fingerprint,route.id());if(r.isEmpty())respond(e,404,"{\"error\":\"not_found\"}");else respond(e,200,json(r.orElseThrow()));}
                        case "batch" -> {var r=service.batchStatus(fingerprint,route.id());if(r.isEmpty())respond(e,404,"{\"error\":\"not_found\"}");else respond(e,200,json(r.orElseThrow()));}
                        case "fx" -> {var r=service.fxStatus(fingerprint,route.id());if(r.isEmpty())respond(e,404,"{\"error\":\"not_found\"}");else respond(e,200,json(r.orElseThrow()));}
                        case "webhook" -> {var r=service.webhookStatus(fingerprint,route.id());if(r.isEmpty())respond(e,404,"{\"error\":\"not_found\"}");else respond(e,200,json(r.orElseThrow()));}
                        default -> respond(e,404,"{\"error\":\"not_found\"}");
                    }
                    return;
                }
                if(!allowedPath(path,readOnly)){
                    respond(e,404,"{\"error\":\"not_found\"}");return;
                }
                var types=e.getRequestHeaders().get("Content-Type");
                if(types==null||types.size()!=1){
                    respond(e,415,"{\"error\":\"unsupported_media_type\"}");return;
                }
                String contentType=types.getFirst().trim();
                boolean isPlain=contentType.equalsIgnoreCase("text/plain; charset=us-ascii");
                boolean isJson=contentType.equalsIgnoreCase("application/json")||contentType.equalsIgnoreCase("application/json; charset=utf-8");
                if(!isPlain&&!isJson){
                    respond(e,415,"{\"error\":\"unsupported_media_type\"}");return;
                }
                int bound=path.equals("/v1/payouts/batches")?maxBatchBodyBytes():2048;
                byte[] bytes=e.getRequestBody().readNBytes(bound+1);
                try{
                    if(bytes.length>bound)throw new IllegalArgumentException("body size");
                    for(byte b:bytes){
                        boolean allowedWs=b==10||(isJson&&(b==9||b==13));
                        if(!allowedWs&&(b<32||b>126))throw new IllegalArgumentException("body encoding");
                    }
                    String body=new String(bytes,StandardCharsets.US_ASCII);
                    if(path.equals("/v1/payouts")){
                        var instruction=isJson?parseJson(body):parse(body);
                        var result=service.submit(fingerprint,instruction);respond(e,202,json(result));
                    }else if(path.equals("/v1/payouts/batches")){
                        var batch=isJson?parseBatchJson(body):parseBatch(body);
                        respond(e,202,json(service.submitBatch(fingerprint,batch.id(),batch.items())));
                    }else if(path.equals("/v1/payouts/batches/status")){
                        UUID batchId=isJson?PlatformJson.parseStatusId(body,"batchId"):uuid(body);
                        var result=service.batchStatus(fingerprint,batchId);
                        if(result.isEmpty())respond(e,404,"{\"error\":\"not_found\"}");else respond(e,200,json(result.orElseThrow()));
                    }else if(path.equals("/v1/fx/quotes")){
                        if(isJson){
                            var fx=PlatformJson.parseFx(body);
                            respond(e,202,json(service.requestFx(fingerprint,fx.quoteId(),fx.claimId(),fx.reference(),fx.sourceCurrency(),fx.sourceAmount())));
                        }else{
                            String[] fields=body.split("\n",-1);
                            if(fields.length!=5||!fields[4].matches("[0-9]{1,16}(?:\\.[0-9]{1,4})?"))throw new IllegalArgumentException("FX format");
                            respond(e,202,json(service.requestFx(fingerprint,uuid(fields[0]),uuid(fields[1]),uuid(fields[2]),fields[3],new BigDecimal(fields[4]))));
                        }
                    }else if(path.equals("/v1/webhooks/status")){
                        UUID eventId=isJson?PlatformJson.parseStatusId(body,"eventId"):uuid(body);
                        var result=service.webhookStatus(fingerprint,eventId);
                        if(result.isEmpty())respond(e,404,"{\"error\":\"not_found\"}");else respond(e,200,json(result.orElseThrow()));
                    }else if(path.equals("/v1/fx/quotes/status")){
                        UUID quoteId=isJson?PlatformJson.parseStatusId(body,"quoteId"):uuid(body);
                        var result=service.fxStatus(fingerprint,quoteId);
                        if(result.isEmpty())respond(e,404,"{\"error\":\"not_found\"}");else respond(e,200,json(result.orElseThrow()));
                    }else{
                        UUID claimId=isJson?PlatformJson.parseStatusId(body,"claimId"):uuid(body);
                        var result=service.status(fingerprint,claimId);
                        if(result.isEmpty())respond(e,404,"{\"error\":\"not_found\"}");else respond(e,200,json(result.orElseThrow()));
                    }
                }finally{Arrays.fill(bytes,(byte)0);}
            }catch(GeneralSecurityException|SSLPeerUnverifiedException denied){respond(e,403,"{\"error\":\"forbidden\"}");}
            catch(IllegalArgumentException|DateTimeException invalid){respond(e,400,"{\"error\":\"invalid_request\"}");}
            catch(ClearingException invalid){respond(e,400,"{\"error\":\"invalid_request\"}");}
            catch(SQLException failure){
                int code=switch(Objects.toString(failure.getSQLState(),"")){case "42501"->403;case "23505","P3501","P3503","P3407"->409;case "22023","23514","23502"->400;default->503;};
                respond(e,code,"{\"error\":\""+(code==409?"conflict":code==403?"forbidden":code==400?"invalid_request":"unavailable")+"\"}");
            }catch(Exception unavailable){respond(e,503,"{\"error\":\"unavailable\"}");}
        }
    }
    public record GetRoute(String kind,UUID id){}
    public static GetRoute resolveGet(String path){
        if(path==null)return null;
        if(path.startsWith("/v1/payouts/batches/"))return getRoute("batch",path.substring("/v1/payouts/batches/".length()));
        if(path.startsWith("/v1/payouts/"))return getRoute("payout",path.substring("/v1/payouts/".length()));
        if(path.startsWith("/v1/fx/quotes/"))return getRoute("fx",path.substring("/v1/fx/quotes/".length()));
        if(path.startsWith("/v1/webhooks/"))return getRoute("webhook",path.substring("/v1/webhooks/".length()));
        return null;
    }
    private static GetRoute getRoute(String kind,String tail){
        if(tail.isEmpty()||tail.contains("/"))return null;
        return new GetRoute(kind,uuid(tail));
    }
    public static boolean allowedPath(String path,boolean readOnly){
        if(Set.of("/v1/payouts/status","/v1/payouts/batches/status","/v1/fx/quotes/status","/v1/webhooks/status").contains(path))return true;
        return !readOnly&&Set.of("/v1/payouts","/v1/payouts/batches","/v1/fx/quotes").contains(path);
    }
    public static PlatformClaims.Instruction parse(String body){
        String[] v=body.split("\n",-1);
        if(v.length!=7||!v[3].matches("[0-9]{1,16}(?:\\.[0-9]{1,4})?"))throw new IllegalArgumentException("payout format");
        Instant expiry=Instant.parse(v[5]);
        if(!expiry.toString().equals(v[5])||expiry.getNano()%1000!=0)throw new IllegalArgumentException("expiry format");
        return new PlatformClaims.Instruction(uuid(v[0]),uuid(v[1]),v[2],new BigDecimal(v[3]),ClaimIntent.Purpose.valueOf(v[4]),expiry,
            v[6].equals("-")?null:uuid(v[6]));
    }
    public static PlatformClaims.Instruction parseJson(String body){
        return PlatformJson.parsePayout(body);
    }
    public record BatchRequest(UUID id,List<PlatformClaims.Instruction> items){
        public BatchRequest{items=List.copyOf(items);}
    }
    private static int maxBatchBodyBytes(){return Math.max(65536,PlatformClaims.MAX_BATCH_ITEMS*1024);}
    public static BatchRequest parseBatch(String body){
        if(body==null||body.length()>maxBatchBodyBytes())throw new IllegalArgumentException("batch format");
        String[] lines=body.split("\n",-1);
        if(lines.length<2||lines.length>PlatformClaims.MAX_BATCH_ITEMS+1)throw new IllegalArgumentException("batch size");
        var items=new ArrayList<PlatformClaims.Instruction>();
        for(int i=1;i<lines.length;i++){
            String[] fields=lines[i].split("\\|",-1);
            if(fields.length!=7)throw new IllegalArgumentException("batch item format");
            items.add(parse(String.join("\n",fields)));
        }
        return new BatchRequest(uuid(lines[0]),items);
    }
    public record FxQuoteRequest(UUID quoteId,UUID claimId,UUID reference,String sourceCurrency,BigDecimal sourceAmount){}
    public static FxQuoteRequest parseFxJson(String body){
        var fx=PlatformJson.parseFx(body);
        return new FxQuoteRequest(fx.quoteId(),fx.claimId(),fx.reference(),fx.sourceCurrency(),fx.sourceAmount());
    }
    public static BatchRequest parseBatchJson(String body){
        if(body==null||body.length()>maxBatchBodyBytes())throw new IllegalArgumentException("batch format");
        return PlatformJson.parseBatch(body);
    }
    private static String json(PlatformClaims.Batch b){
        var items=new StringJoiner(",","[","]");
        for(var item:b.items())items.add("{\"ordinal\":"+item.ordinal()+",\"reference\":\""+item.reference()+"\",\"payout\":"+json(item.status())+"}");
        return "{\"batchId\":\""+b.batch()+"\",\"items\":"+items+"}";
    }
    private static String json(PlatformClaims.WebhookStatus w){
        if(!w.kind().matches("[A-Z_]+")||!w.state().matches("[A-Z_]+"))throw new IllegalStateException("webhook response encoding");
        return "{\"eventId\":\""+w.event()+"\",\"claimId\":\""+w.claim()+"\",\"reference\":\""+w.reference()+
            "\",\"kind\":\""+w.kind()+"\",\"occurredAt\":\""+w.occurred()+"\",\"attempts\":\""+w.attempts()+
            "\",\"status\":\""+w.state()+"\",\"acknowledgedAt\":"+(w.acknowledged()==null?"null":"\""+w.acknowledged()+"\"")+"}";
    }
    private static String json(PlatformClaims.FxStatus q){
        if(!q.currency().matches("[A-Z]{3}")||!q.state().matches("[A-Z_]+"))throw new IllegalStateException("FX response encoding");
        return "{\"quoteId\":\""+q.quote()+"\",\"claimId\":\""+q.claim()+"\",\"reference\":\""+q.reference()+
            "\",\"sourceCurrency\":\""+q.currency()+"\",\"sourceAmount\":\""+q.sourceAmount().toPlainString()+
            "\",\"targetCurrency\":\""+Settings.settlementCurrency()+"\",\"rate\":"+decimal(q.rate())+",\"grossGhs\":"+decimal(q.gross())+
            ",\"markupBps\":"+q.markupBps()+",\"markupGhs\":"+decimal(q.markup())+",\"netGhs\":"+decimal(q.net())+
            ",\"expiresAt\":"+(q.expires()==null?"null":"\""+q.expires()+"\"")+",\"status\":\""+q.state()+"\"}";
    }
    private static String decimal(BigDecimal v){return v==null?"null":"\""+v.toPlainString()+"\"";}
    private static UUID uuid(String value){UUID id=UUID.fromString(value);if(!id.toString().equals(value))throw new IllegalArgumentException("UUID format");return id;}
    private static String json(PlatformClaims.Status s){
        if(!s.state().matches("[A-Z_]+"))throw new IllegalStateException("status encoding");
        return "{\"claimId\":\""+s.claim()+"\",\"amount\":\""+s.amount().toPlainString()+"\",\"currency\":\""+Settings.settlementCurrency()+"\",\"expiresAt\":\""+s.expires()+"\",\"status\":\""+s.state()+"\"}";
    }
    private static void respond(HttpExchange e,int status,String body)throws IOException{
        byte[] b=body.getBytes(StandardCharsets.UTF_8);e.getResponseHeaders().set("Content-Type","application/json; charset=utf-8");
        e.sendResponseHeaders(status,b.length);try(var out=e.getResponseBody()){out.write(b);}
    }
    private static ClaimIdentity identity(Properties p,SigningDomain domain)throws Exception{
        var provider=Security.getProvider(req(p,"identity.provider"));
        if(provider==null||ResponseSigningBackend.SOFTWARE_PROVIDERS.contains(provider.getName()))throw new GeneralSecurityException("hardware identity provider required");
        char[] pin=SecretFiles.readChars(Path.of(req(p,"identity.pin.file")));
        try{
            var store=KeyStore.getInstance(req(p,"identity.keystore.type"),provider);store.load(null,pin);
            Key key=store.getKey(req(p,"identity.alias"),null);
            if(!(key instanceof SecretKey secret))throw new GeneralSecurityException("MAC key unavailable");
            return new ClaimIdentity(integer(p,"identity.version",1,Integer.MAX_VALUE),secret,provider,domain);
        }finally{Arrays.fill(pin,'\0');}
    }
    static SSLContext tls(Properties p)throws Exception{
        char[] pass=SecretFiles.readChars(Path.of(req(p,"tls.key.password.file")));
        char[] trustPass=SecretFiles.readChars(Path.of(req(p,"tls.trust.password.file")));
        try{
            var km=KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());km.init(store(req(p,"tls.keystore"),pass),pass);
            var tm=TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());tm.init(store(req(p,"tls.truststore"),trustPass));
            var ctx=SSLContext.getInstance("TLSv1.3");ctx.init(km.getKeyManagers(),tm.getTrustManagers(),null);return ctx;
        }finally{Arrays.fill(pass,'\0');Arrays.fill(trustPass,'\0');}
    }
    private static KeyStore store(String filename,char[] pass)throws Exception{
        Path p=Path.of(filename);SecretFiles.requirePrivate(p);var k=KeyStore.getInstance("PKCS12");
        try(var in=Files.newInputStream(p,LinkOption.NOFOLLOW_LINKS)){k.load(in,pass);}return k;
    }
    static String req(Properties p,String key){String v=p.getProperty(key);if(v==null||v.isBlank())throw new IllegalArgumentException("missing configuration "+key);return v;}
    static int integer(Properties p,String key,int min,int max){int v=Integer.parseInt(req(p,key));if(v<min||v>max)throw new IllegalArgumentException("configuration range "+key);return v;}
    static int integerOrDefault(Properties p,String key,int fallback,int min,int max){
        String raw=p.getProperty(key);
        int v=(raw==null||raw.isBlank())?fallback:Integer.parseInt(raw.trim());
        if(v<min||v>max)throw new IllegalArgumentException("configuration range "+key);
        return v;
    }
    private static final class Rate{
        private final int limit;private long second;private int used;
        Rate(int limit){this.limit=limit;}
        synchronized boolean allow(){long now=System.nanoTime()/1_000_000_000L;if(now!=second){second=now;used=0;}if(used>=limit)return false;used++;return true;}
    }
}
