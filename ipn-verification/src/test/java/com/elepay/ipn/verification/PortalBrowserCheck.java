package com.elepay.ipn.verification;

import com.elepay.ipn.proof.PortalReads;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

/** Disposable loopback browser harness. Not an application server or staff authentication implementation. */
final class PortalBrowserCheck {
    private static final Map<String,String> ASSETS=Map.of("/","index.html","/portal.css","portal.css",
        "/portal.js","portal.js","/portal-model.mjs","portal-model.mjs");
    private PortalBrowserCheck(){}
    static void run(PortalReads reads,UUID request)throws Exception{
        var scope=UUID.randomUUID().toString();
        var token=UUID.randomUUID().toString();
        var server=HttpServer.create(new InetSocketAddress("127.0.0.1",0),4);
        var executor=java.util.concurrent.Executors.newFixedThreadPool(2);
        server.setExecutor(executor);
        String origin="http://127.0.0.1:"+server.getAddress().getPort();
        server.createContext("/",exchange->{
            try{serve(exchange,reads,scope,token,origin,request);}
            catch(Exception error){send(exchange,503,"application/json","{}".getBytes(StandardCharsets.UTF_8));}
            finally{exchange.close();}
        });
        server.start();
        Process child=null;
        try{
            var builder=new ProcessBuilder("node","--experimental-websocket","portals/tests/browser-smoke.mjs")
                .redirectOutput(ProcessBuilder.Redirect.INHERIT).redirectError(ProcessBuilder.Redirect.INHERIT);
            // Allowlist only non-secret process settings needed by Node and the browser.
            // Do not inherit DB passwords, signer configuration, application credentials or proxy variables.
            var env=builder.environment();
            var inherited=Map.copyOf(env);env.clear();
            for(String name:java.util.List.of("PATH","HOME","USER","LOGNAME","LANG","LC_ALL","LC_CTYPE","TZ","TMPDIR","XDG_RUNTIME_DIR","IPN_TEST_CHROME")){
                String value=inherited.get(name);if(value!=null)env.put(name,value);
            }
            env.put("IPN_REAL_PORTAL_BROWSER","1");
            child=builder.start();
            // The child needs only a short-lived loopback capability, not a bank key or database credential.
            // Pass test input over stdin instead of publishing it in source or command arguments.
            try(var out=child.getOutputStream()){
                out.write((origin+"/"+ "?test="+token+"\n"+request+"\n").getBytes(StandardCharsets.UTF_8));
            }
            if(!child.waitFor(90,TimeUnit.SECONDS)||child.exitValue()!=0)
                throw new IllegalStateException("Real browser-to-IPN verification failed");
        }finally{
            if(child!=null&&child.isAlive())child.destroyForcibly();
            server.stop(0);executor.shutdownNow();
        }
    }
    private static void serve(HttpExchange x,PortalReads reads,String scope,String token,String origin,UUID request)throws Exception{
        String path=x.getRequestURI().getPath(),query=x.getRequestURI().getRawQuery();
        String method=x.getRequestMethod();
        if(!origin.substring(7).equals(x.getRequestHeaders().getFirst("Host"))){json(x,403,"{}");return;}
        if("GET".equals(method)&&"/".equals(path)&&("test="+token).equals(query)){
            x.getResponseHeaders().add("Set-Cookie","ipn_test="+token+"; Path=/; HttpOnly; SameSite=Strict");
            x.getResponseHeaders().set("Location","/");
            x.sendResponseHeaders(303,-1);return;
        }
        if(!("ipn_test="+token).equals(x.getRequestHeaders().getFirst("Cookie"))){json(x,401,"{}");return;}
        if("GET".equals(method)&&ASSETS.containsKey(path)&&query==null){
            String asset=ASSETS.get(path),type=asset.endsWith(".html")?"text/html":asset.endsWith(".css")?"text/css":"text/javascript";
            send(x,200,type,Files.readAllBytes(Path.of("portals",asset)));return;
        }
        if("GET".equals(method)&&"/session".equals(path)&&query==null){
            json(x,200,"""
                {"schema":"ipn-portal-session-v1","identity":{"displayName":"Disposable gateway test","scope":"%s"},
                "environment":"test-only","views":["participant"],"endpoints":{"participant":{"liquidity":"/read/liquidity",
                "events":"/read/events","risk":"/read/risk","liquidityAlerts":"/read/alerts","directory":"/read/directory"}},
                "inquiries":{"request":"/inquiry/request"}}
                """.formatted(scope));return;
        }
        if(!scope.equals(x.getRequestHeaders().getFirst("X-IPN-Portal-Scope"))){json(x,403,"{}");return;}
        if("GET".equals(method)){
            PortalReads.Read section=switch(path){
                case "/read/liquidity" -> PortalReads.Read.LIQUIDITY;
                case "/read/events" -> PortalReads.Read.EVENTS;
                case "/read/risk" -> PortalReads.Read.RISK;
                case "/read/alerts" -> PortalReads.Read.LIQUIDITY_ALERTS;
                case "/read/directory" -> PortalReads.Read.DIRECTORY;
                default -> null;
            };
            if(section!=null&&(query==null||query.matches("cursor=(0|[1-9][0-9]{0,18})"))){
                json(x,200,reads.section(section,scope,query==null?"0":query.substring(7)));return;
            }
        }
        if("POST".equals(method)&&"/inquiry/request".equals(path)&&query==null&&
            origin.equals(x.getRequestHeaders().getFirst("Origin"))&&
            "read-only-inquiry".equals(x.getRequestHeaders().getFirst("X-IPN-Portal-Intent"))){
            // Test harness accepts only the one reference already created by IngressChecks.
            byte[] bytes=x.getRequestBody().readNBytes(1025);
            String expected="{\"kind\":\"request\",\"reference\":\""+request+"\"}";
            if(!expected.equals(new String(bytes,StandardCharsets.UTF_8))){json(x,400,"{}");return;}
            json(x,200,reads.inquiry(PortalReads.Inquiry.REQUEST,scope,request.toString()));return;
        }
        json(x,404,"{}");
    }
    private static void json(HttpExchange x,int status,String body)throws IOException{
        send(x,status,"application/json",body.getBytes(StandardCharsets.UTF_8));
    }
    private static void send(HttpExchange x,int status,String type,byte[] body)throws IOException{
        var h=x.getResponseHeaders();h.set("Content-Type",type+"; charset=utf-8");h.set("Cache-Control","no-store");
        h.set("X-Content-Type-Options","nosniff");h.set("Content-Security-Policy","frame-ancestors 'none'");
        x.sendResponseHeaders(status,body.length);x.getResponseBody().write(body);
    }
}
