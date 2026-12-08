package com.elepay.ipn.monitoring;

import com.elepay.ipn.kernel.*;
import java.io.IOException;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.time.Instant;
import java.util.*;

/** One-shot scrape of administrator-configured private endpoints; never accepts browser-selected targets. */
public final class NetworkTelemetryPublication {
    private NetworkTelemetryPublication(){}
    public static void main(String[] args)throws Exception{
        RuntimeMode.require(RuntimeMode.PRODUCTION);RuntimeMode.requireProductionReady(System.getenv());
        for(String key:System.getenv().keySet())if(key.endsWith("_DB_URL")||key.endsWith("_DB_PASSWORD")||key.endsWith("_DB_PASSWORD_FILE")||
            key.equals("IPN_OWNER_URL")||key.equals("IPN_OWNER_PASSWORD"))throw new IllegalStateException("database credentials forbidden in telemetry publisher");
        if(args.length!=1)throw new IllegalArgumentException("PRIVATE_TELEMETRY_CONFIG");
        Path config=Path.of(args[0]);SecretFiles.requirePrivate(config);
        var p=new Properties();try(var in=Files.newInputStream(config,LinkOption.NOFOLLOW_LINKS)){p.load(in);}
        int count=Integer.parseInt(p.getProperty("telemetry.sources")),timeout=Integer.parseInt(p.getProperty("telemetry.timeout.ms"));
        if(count<1||count>32||timeout<100||timeout>10000)throw new IllegalArgumentException("telemetry source count or timeout");
        var names=new HashSet<String>();var rows=new StringJoiner(",","[","]");
        Instant started=Instant.now();
        for(int i=0;i<count;i++){
            String prefix="telemetry."+i+".",source=p.getProperty(prefix+"id"),role=p.getProperty(prefix+"role");
            if(source==null||role==null||!source.matches("[A-Za-z0-9_-]{1,64}")||!role.matches("[a-z][a-z0-9-]{0,31}")||!names.add(source))
                throw new IllegalArgumentException("source identity");
            InetAddress address=HealthServer.bindAddress(Objects.requireNonNull(p.getProperty(prefix+"address")));
            if(!HealthServer.isPrivateBind(address))throw new IllegalArgumentException("private source required");
            int port=Integer.parseInt(p.getProperty(prefix+"port"));if(port<1||port>65535)throw new IllegalArgumentException("port");
            Instant observed=Instant.now();
            try{
                var health=fetch(address,port,"/health",timeout);
                var metrics=fetch(address,port,"/metrics",timeout);
                if(metrics.status!=200)throw new IOException("metrics unavailable");
                rows.add(NetworkTelemetry.sample(source,role,observed,health.status,metrics.body));
            }catch(IOException|RuntimeException unavailable){
                rows.add("{\"source\":\""+source+"\",\"role\":\""+role+"\",\"observedAt\":\""+observed+
                    "\",\"health\":\"UNAVAILABLE\",\"pool\":null,\"processHistogram\":null,\"receiptWindowSeconds\":null,\"receipts\":[]}");
            }
        }
        var writer=EvidencePublication.writer("network-telemetry",config);
        writer.publish("{\"schema\":\"ipn-network-telemetry-v1\",\"startedAt\":\""+started+"\",\"sources\":"+rows+"}",Instant.now());
    }
    private record Reply(int status,String body){}
    private static Reply fetch(InetAddress address,int port,String path,int timeout)throws Exception{
        var url=new URI("http",null,address.getHostAddress(),port,path,null,null).toURL();
        var c=(HttpURLConnection)url.openConnection(Proxy.NO_PROXY);
        c.setInstanceFollowRedirects(false);c.setConnectTimeout(timeout);c.setReadTimeout(timeout);c.setRequestMethod("GET");
        long start=System.nanoTime();
        try{
            int status=c.getResponseCode();if(status!=200&&status!=503)throw new IOException("unexpected scrape status");
            try(var in=status==200?c.getInputStream():c.getErrorStream()){
                if(in==null)return new Reply(status,"");
                var out=new java.io.ByteArrayOutputStream();byte[] chunk=new byte[4096];
                while(true){
                    if(System.nanoTime()-start>timeout*1_000_000L)throw new IOException("scrape deadline");
                    int n=in.read(chunk);if(n<0)break;
                    if(out.size()+n>262144)throw new IOException("scrape too large");
                    out.write(chunk,0,n);
                }
                return new Reply(status,out.toString(StandardCharsets.US_ASCII));
            }
        }finally{c.disconnect();}
    }
}
