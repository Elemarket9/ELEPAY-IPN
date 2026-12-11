package com.elepay.ipn.monitoring;

import com.elepay.ipn.kernel.Settings;
import java.io.IOException;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.*;
import java.util.regex.Pattern;

/** Strict allowlist for the existing IPN Prometheus exposition. No ledger inference. */
public final class NetworkTelemetry {
    private NetworkTelemetry(){}
    private static final Set<String> OPS=Set.of("pacs.008","pacs.002","pacs.028","pacs.004","camt.056","camt.029","pain.013","pain.014");
    private static final List<String> LANES=List.of("ipn_clearing_lanes_configured","ipn_clearing_lanes_active","ipn_clearing_lane_busy_ms_total","ipn_clearing_lane_capacity_ms_total");
    private static final List<String> POOL=List.of("ipn_pool_active","ipn_pool_idle","ipn_pool_pending","ipn_pool_capacity");
    private static final List<String> RECEIPTS=List.of("completed","failed","le_10ms","le_100ms","le_1s","le_3s","le_10s","latency_seconds_sum");
    private static final Pattern ROW=Pattern.compile("([a-zA-Z_][a-zA-Z0-9_]*)(?:\\{operation=\"((?:pacs|camt|pain)\\.[0-9]{3})\"\\})? ([0-9]+(?:\\.[0-9]+)?)");
    private static final Pattern HIST=Pattern.compile("ipn_request_latency_seconds_bucket\\{le=\"(0\\.001|0\\.005|0\\.01|0\\.025|0\\.05|0\\.1|0\\.25|0\\.5|1\\.0|3\\.0|10\\.0|\\+Inf)\"\\} ([0-9]+)");
    private static final Pattern WAIT_HIST=Pattern.compile(HIST.pattern().replace("ipn_request_latency_seconds_bucket","ipn_authority_executor_wait_seconds_bucket"));
    private static final List<String> BOUNDS=List.of("0.001","0.005","0.01","0.025","0.05","0.1","0.25","0.5","1.0","3.0","10.0","+Inf");
    private static final Set<String> COUNTERS=Set.of("ipn_gateway_requests_total","ipn_reservation_requests_total","ipn_decision_requests_total","ipn_failed_requests_total","ipn_request_latency_seconds_count");
    private static final Pattern HEALTH=Pattern.compile("\\{\"role\":\"([a-z][a-z0-9-]{0,31})\",\"checks\":\\{((?:\"[A-Za-z0-9_.-]+\":\"(?:UP|DOWN)\"(?:,\"[A-Za-z0-9_.-]+\":\"(?:UP|DOWN)\")*)?)\\},\"status\":\"(UP|DOWN)\"\\}");
    static int healthStatus(String role,int status,String body)throws IOException{
        if(body==null||body.length()>Settings.getInt(Settings.Key.TELEMETRY_MAX_HEALTH_BYTES))throw new IOException("health response size");
        var match=HEALTH.matcher(body);
        if(!match.matches()||!role.equals(match.group(1))||!Set.of(200,503).contains(status))
            throw new IOException("health role or response mismatch");
        var names=new HashSet<String>();boolean down=false;
        if(!match.group(2).isEmpty())for(String field:match.group(2).split(",")){
            String[] parts=field.split(":",-1);
            if(!names.add(parts[0]))throw new IOException("duplicate health check");
            if(parts[1].equals("\"DOWN\""))down=true;
        }
        if(down!=(status==503)||down!=match.group(3).equals("DOWN"))throw new IOException("inconsistent health result");
        return status;
    }
    static String unavailable(String source,String role,Instant at){
        if(!source.matches("[A-Za-z0-9_-]{1,64}")||!role.matches("[a-z][a-z0-9-]{0,31}"))
            throw new IllegalArgumentException("source identity");
        return "{\"source\":\""+source+"\",\"role\":\""+role+"\",\"observedAt\":\""+at+
            "\",\"health\":\"UNAVAILABLE\",\"pool\":null,\"processHistogram\":null,\"clearingLanes\":null,\"authorityExecutorWait\":null,\"receiptWindowSeconds\":null,\"receipts\":[]}";
    }
    public static String sample(String source,String role,Instant at,int health,String metrics)throws IOException{
        if(!source.matches("[A-Za-z0-9_-]{1,64}")||!role.matches("[a-z][a-z0-9-]{0,31}")||!Set.of(200,503).contains(health)||metrics.length()>Settings.getInt(Settings.Key.TELEMETRY_MAX_SCRAPE_BYTES))
            throw new IllegalArgumentException("sample identity or length");
        Map<String,String> values=new HashMap<>(),hist=new HashMap<>(),wait=new HashMap<>();
        Map<String,Map<String,String>> receipts=new TreeMap<>();
        for(String line:metrics.split("\n",-1)){
            if(line.isBlank()||line.startsWith("#"))continue;
            var h=HIST.matcher(line);
            if(h.matches()){put(hist,h.group(1),integer(h.group(2)));continue;}
            var w=WAIT_HIST.matcher(line);
            if(w.matches()){put(wait,w.group(1),integer(w.group(2)));continue;}
            var m=ROW.matcher(line);
            if(!m.matches()){
                if(line.startsWith("ipn_pool_")||line.startsWith("ipn_receipt_window_")||line.startsWith("ipn_request_latency_seconds_bucket")||line.startsWith("ipn_authority_executor_wait_seconds_")||line.startsWith("ipn_clearing_lane"))throw new IOException("malformed known metric");
                continue;
            }
            String name=m.group(1),op=m.group(2),v=m.group(3);
            if(op==null&&(POOL.contains(name)||LANES.contains(name)||COUNTERS.contains(name)||name.equals("ipn_receipt_window_seconds")||name.equals("ipn_authority_executor_wait_seconds_count")))
                put(values,name,integer(v));
            else if(name.startsWith("ipn_receipt_window_")&&op!=null&&OPS.contains(op)){
                String key=name.substring("ipn_receipt_window_".length());
                if(RECEIPTS.contains(key))put(receipts.computeIfAbsent(op,k->new HashMap<>()),key,
                    key.equals("latency_seconds_sum")?decimal(v):integer(v));
            }
        }
        String pool="null";
        if(POOL.stream().anyMatch(values::containsKey)){
            if(!POOL.stream().allMatch(values::containsKey)||Long.parseLong(values.get(POOL.get(3)))==0)throw new IOException("incomplete pool metrics");
            pool="{\"active\":\""+values.get(POOL.get(0))+"\",\"idle\":\""+values.get(POOL.get(1))+
                "\",\"pending\":\""+values.get(POOL.get(2))+"\",\"capacity\":\""+values.get(POOL.get(3))+"\"}";
        }
        String histogram="null";
        // Concurrent metric collection is not atomic. Reject inconsistent bucket snapshots rather than repairing them.
        if(!hist.isEmpty()&&hist.size()==BOUNDS.size()&&values.containsKey("ipn_request_latency_seconds_count")){
            long last=-1;boolean valid=true;var rows=new StringJoiner(",","[","]");
            for(String bound:BOUNDS){
                long n=Long.parseLong(hist.get(bound));if(n<last)valid=false;last=n;
                rows.add("{\"le\":\""+bound+"\",\"count\":\""+n+"\"}");
            }
            if(valid&&last==Long.parseLong(values.get("ipn_request_latency_seconds_count")))histogram=rows.toString();
        }
        String lanes="null";
        if("clearing".equals(role)&&LANES.stream().allMatch(values::containsKey)){
            long configured=Long.parseLong(values.get(LANES.get(0))),active=Long.parseLong(values.get(LANES.get(1))),
                busy=Long.parseLong(values.get(LANES.get(2))),capacity=Long.parseLong(values.get(LANES.get(3)));
            if(configured<1||configured>Settings.Key.CLEARING_PRODUCTION_WORKERS.max()+1||active>configured||busy>capacity)throw new IOException("invalid lane metrics");
            lanes="{\"configured\":\""+configured+"\",\"active\":\""+active+"\",\"busyMs\":\""+busy+"\",\"capacityMs\":\""+capacity+"\"}";
        }
        String executorWait="null";
        if("authority".equals(role)&&wait.size()==BOUNDS.size()&&values.containsKey("ipn_authority_executor_wait_seconds_count")){
            long last=-1;boolean valid=true;var bins=new StringJoiner(",","[","]");
            for(String bound:BOUNDS){
                long count=Long.parseLong(wait.get(bound));if(count<last)valid=false;last=count;
                bins.add("{\"le\":\""+bound+"\",\"count\":\""+count+"\"}");
            }
            if(valid&&last==Long.parseLong(values.get("ipn_authority_executor_wait_seconds_count")))executorWait=bins.toString();
        }
        var rows=new StringJoiner(",","[","]");
        String window=values.get("ipn_receipt_window_seconds");
        if(window!=null&&(Long.parseLong(window)<Settings.Key.CLEARING_METRICS_WINDOW_SECONDS.min()||Long.parseLong(window)>Settings.Key.CLEARING_METRICS_WINDOW_SECONDS.max()))throw new IOException("receipt window bounds");
        for(var entry:receipts.entrySet()){
            var v=entry.getValue();if(window==null||!RECEIPTS.stream().allMatch(v::containsKey))throw new IOException("incomplete receipt window");
            long total=Long.parseLong(v.get("completed")),last=-1;
            if(Long.parseLong(v.get("failed"))>total)throw new IOException("receipt failure count");
            for(String b:RECEIPTS.subList(2,7)){
                long n=Long.parseLong(v.get(b));if(n<last||n>total)throw new IOException("receipt buckets");last=n;
            }
            var fields=new StringJoiner(",","{","}");
            fields.add("\"operation\":\""+entry.getKey()+"\"");
            for(String name:RECEIPTS)fields.add("\""+name+"\":\""+v.get(name)+"\"");
            rows.add(fields.toString());
        }
        return "{\"source\":\""+source+"\",\"role\":\""+role+"\",\"observedAt\":\""+at+"\",\"health\":\""+(health==200?"UP":"DOWN")+
            "\",\"pool\":"+pool+",\"processHistogram\":"+histogram+",\"clearingLanes\":"+lanes+",\"authorityExecutorWait\":"+executorWait+",\"receiptWindowSeconds\":"+(window==null?"null":"\""+window+"\"")+
            ",\"receipts\":"+rows+"}";
    }
    private static void put(Map<String,String> m,String k,String v)throws IOException{if(m.putIfAbsent(k,v)!=null)throw new IOException("duplicate metric");}
    private static String integer(String v)throws IOException{
        try{if(!v.matches("0|[1-9][0-9]{0,18}")||Long.parseLong(v)<0)throw new IllegalArgumentException();return v;}
        catch(RuntimeException bad){throw new IOException("invalid metric counter",bad);}
    }
    private static String decimal(String v)throws IOException{
        if(v.length()>64||new BigDecimal(v).signum()<0)throw new IOException("invalid decimal metric");return v;
    }
}
