package com.elepay.ipn.monitoring;

import com.elepay.ipn.kernel.*;
import java.nio.file.Path;
import java.sql.*;
import java.time.*;
import javax.sql.DataSource;

/** Dedicated aggregate-only reader; signed observations, no governance or financial commands. */
public final class DurableTelemetryPublication {
    private DurableTelemetryPublication(){}
    public record Sample(Instant at,long postings,long authority,Long authorityAge,long dispatch,Long dispatchAge,
                         long outstanding,Long outstandingAge,long locks,Long lockAge){}
    public static Sample sample(DataSource db,int cap)throws SQLException{
        if(cap<1||cap>Settings.getInt(Settings.Key.DURABLE_TELEMETRY_MAX_ROWS))throw new IllegalArgumentException("sample cap");
        try(var c=db.getConnection()){
            c.setReadOnly(true);c.setAutoCommit(false);
            Settings.applyTransactionTimeouts(c);SigningDomain.current().requireDatabase(c);
            try(var p=c.prepareStatement("SELECT * FROM durable_financial_telemetry(?)")){
                p.setQueryTimeout(Settings.queryTimeoutSeconds());p.setInt(1,cap);
                try(var r=p.executeQuery()){
                    if(!r.next())throw new SQLException("missing aggregate");
                    long postings=r.getLong(2);if(r.wasNull())throw new SQLException("incomplete journal heads");
                    var result=new Sample(r.getObject(1,OffsetDateTime.class).toInstant(),postings,r.getLong(3),r.getObject(4,Long.class),
                        r.getLong(5),r.getObject(6,Long.class),r.getLong(7),r.getObject(8,Long.class),r.getLong(9),r.getObject(10,Long.class));
                    if(r.next())throw new SQLException("unexpected aggregate row");c.commit();return result;
                }
            }
        }
    }
    private static String queue(long count,Long age,int cap){
        if(count<0||count>cap+1L||((count==0)!=(age==null))||(age!=null&&age<0))throw new IllegalArgumentException("invalid queue observation");
        return "{\"count\":\""+count+"\",\"truncated\":"+(count>cap)+",\"sampleAgeMs\":"+(age==null?"null":"\""+age+"\"")+"}";
    }
    public static String describe(Sample first,Sample last,int cap){
        int maxRows=Settings.getInt(Settings.Key.DURABLE_TELEMETRY_MAX_ROWS);
        if(cap<1||cap>maxRows||first.postings<0||last.postings<first.postings||last.locks<0||
            ((last.locks==0)!=(last.lockAge==null))||(last.lockAge!=null&&last.lockAge<0))
            throw new IllegalArgumentException("invalid durable sample");
        long millis=Duration.between(first.at,last.at).toMillis();
        long maxIntervalMs=Settings.get(Settings.Key.DURABLE_TELEMETRY_INTERVAL_MS);
        if(millis<Settings.Key.DURABLE_TELEMETRY_INTERVAL_MS.min()||millis>maxIntervalMs*2L)throw new IllegalArgumentException("invalid observation interval");
        return "{\"schema\":\"ipn-durable-telemetry-v1\",\"from\":\""+first.at+"\",\"until\":\""+last.at+
            "\",\"intervalMs\":\""+millis+"\",\"postingsBefore\":\""+first.postings+"\",\"postingsAfter\":\""+last.postings+
            "\",\"rowCap\":\""+cap+"\",\"authority\":"+queue(last.authority,last.authorityAge,cap)+
            ",\"dispatch\":"+queue(last.dispatch,last.dispatchAge,cap)+",\"outstanding\":"+queue(last.outstanding,last.outstandingAge,cap)+
            ",\"lockBackends\":\""+last.locks+"\",\"lockSampleAgeMs\":"+(last.lockAge==null?"null":"\""+last.lockAge+"\"")+"}";
    }
    public static void main(String[] args)throws Exception{
        Settings.requireMode(RuntimeMode.PRODUCTION);RuntimeMode.requireProductionReady(System.getenv());Settings.validate();
        if(args.length!=3)throw new IllegalArgumentException("ROW_CAP SAMPLE_SECONDS PRIVATE_SIGNER_CONFIG");
        for(String key:System.getenv().keySet()){
            if((key.endsWith("_DB_URL")||key.endsWith("_DB_USER")||key.endsWith("_DB_PASSWORD")||key.endsWith("_DB_PASSWORD_FILE"))&&
                !key.startsWith("IPN_TELEMETRY_DB_")||key.equals("IPN_OWNER_URL")||key.startsWith("IPN_OWNER_PASSWORD"))
                throw new IllegalStateException("foreign database credentials forbidden");
        }
        int cap=Integer.parseInt(args[0]),seconds=Integer.parseInt(args[1]);
        int maxRows=Settings.getInt(Settings.Key.DURABLE_TELEMETRY_MAX_ROWS);
        long maxSeconds=Math.max(1L,Settings.get(Settings.Key.DURABLE_TELEMETRY_INTERVAL_MS)/1000L);
        if(cap<1||cap>maxRows||seconds<1||seconds>maxSeconds)throw new IllegalArgumentException("sampling bounds");
        var source=Database.dataSource("IPN_TELEMETRY_DB");
        var first=sample(source,cap);
        Thread.sleep(Duration.ofSeconds(seconds)); // no open connection or database transaction during the interval
        var last=sample(source,cap);
        var writer=EvidencePublication.writer("durable-telemetry",Path.of(args[2]));
        writer.publish(describe(first,last,cap),Instant.now());
    }
}
