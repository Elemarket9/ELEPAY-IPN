package com.elepay.ipn.monitoring;

import com.elepay.ipn.kernel.*;
import java.nio.file.Path;
import java.time.*;
import java.util.*;

/** Bounded page of existing incidents; no evaluation or emergency action is invoked. */
public final class IncidentPublication {
    private IncidentPublication(){}
    public static void main(String[] args)throws Exception{
        Settings.requireMode(RuntimeMode.PRODUCTION);RuntimeMode.requireProductionReady(System.getenv());Settings.validate();
        if(args.length!=3)throw new IllegalArgumentException("PARTICIPANT AFTER_SEQUENCE PRIVATE_SIGNER_CONFIG");
        String actor=args[0];ParticipantProtocol.validateActor(actor);
        long cursor=Long.parseLong(args[1]);if(cursor<0||!Long.toString(cursor).equals(args[1]))throw new IllegalArgumentException("cursor");
        var writer=EvidencePublication.writer("incidents",Path.of(args[2]));
        var source=Database.dataSource("IPN_SECURITY_DB");SecurityMonitorService.checkReady(source);
        if(!SecurityMonitorService.members(source).contains(actor))throw new IllegalArgumentException("unknown participant");
        int pageLimit=Settings.getInt(Settings.Key.AUDIT_PAGE_LIMIT);
        var rows=new StringJoiner(",","[","]");long next=cursor;int count=0;Instant observed=Instant.now();
        try(var c=source.getConnection()){
            c.setReadOnly(true);c.setTransactionIsolation(java.sql.Connection.TRANSACTION_REPEATABLE_READ);c.setAutoCommit(false);
            Settings.applyTransactionTimeouts(c);SigningDomain.current().requireDatabase(c);
            try(var p=c.prepareStatement("SELECT * FROM security_incident_feed(?,?)")){
                p.setString(1,actor);p.setLong(2,cursor);p.setQueryTimeout(Settings.queryTimeoutSeconds());
                try(var r=p.executeQuery()){
                    while(r.next()){
                        long n=r.getLong("through_sequence"),hard=r.getLong("hard_count"),soft=r.getLong("soft_count");
                        String action=r.getString("action"),anchor=HexFormat.of().formatHex(r.getBytes("anchor_hash"));
                        var stamp=r.getObject("detected_at",OffsetDateTime.class).toInstant();
                        if(n<=next||hard<0||soft<0||!Set.of("ALERT","SCOPED_PAUSE","ALREADY_PAUSED").contains(action)||anchor.length()!=64||++count>pageLimit)
                            throw new IllegalStateException("invalid source feed");
                        next=n;
                        rows.add("{\"sequence\":\""+n+"\",\"participant\":\""+actor+"\",\"raisedAt\":\""+stamp+
                            "\",\"hardCount\":\""+hard+"\",\"softCount\":\""+soft+"\",\"action\":\""+action+"\",\"anchor\":\""+anchor+"\"}");
                    }
                }
            }
            c.commit();
        }
        writer.publish("{\"schema\":\"ipn-incident-observation-v1\",\"participant\":\""+actor+"\",\"after\":\""+cursor+
            "\",\"through\":\""+next+"\",\"pageFull\":"+(count==pageLimit)+",\"incidents\":"+rows+"}",observed);
        System.out.println("Signed incident page "+actor+" after "+cursor+" through "+next);
    }
}
