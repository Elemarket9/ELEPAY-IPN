package com.elepay.ipn.monitoring;

import com.elepay.ipn.kernel.Database;
import com.elepay.ipn.kernel.ParticipantProtocol;
import com.elepay.ipn.kernel.Settings;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.HexFormat;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.time.Instant;
import javax.sql.DataSource;

/** Independent collector seam: verify a bounded event page against a previously retained external anchor. */
public final class SecurityAuditExport {
    private SecurityAuditExport(){}
    private static final HexFormat HEX=HexFormat.of();
    public record Event(long sequence,UUID request,String signal,String stamp,String previous,String hash){}
    public record Page(List<Event> events,long headSequence,String headHash){}
    public static Page read(DataSource db,String actor,long cursor,String anchor)throws SQLException,GeneralSecurityException{
        ParticipantProtocol.validateActor(actor);
        if(cursor<0||anchor==null||!anchor.matches("[0-9a-f]{64}")||
            (cursor==0&&!anchor.equals("0".repeat(64))))throw new IllegalArgumentException("audit anchor");
        long seq=cursor;byte[] prev=HEX.parseHex(anchor);var events=new ArrayList<Event>();
        try(var c=db.getConnection()){
            com.elepay.ipn.kernel.SigningDomain.current().requireDatabase(c);
            c.setReadOnly(true);c.setTransactionIsolation(java.sql.Connection.TRANSACTION_REPEATABLE_READ);c.setAutoCommit(false);
            Settings.applyStatementTimeout(c,Settings.Key.DB_STATEMENT_TIMEOUT_MS);
            long head;String hash;
            try(var p=c.prepareStatement("SELECT * FROM security_audit_head(?)")){
                p.setQueryTimeout(com.elepay.ipn.kernel.Settings.queryTimeoutSeconds());p.setString(1,actor);
                try(var r=p.executeQuery()){if(!r.next())throw new GeneralSecurityException("missing audit head");head=r.getLong(1);hash=HEX.formatHex(r.getBytes(2));}
            }
            if(head<cursor||(head==cursor&&!hash.equals(anchor)))throw new GeneralSecurityException("audit head rollback or mismatch");
            try(var p=c.prepareStatement("SELECT * FROM security_audit_events(?,?)")){
                p.setQueryTimeout(com.elepay.ipn.kernel.Settings.queryTimeoutSeconds());p.setString(1,actor);p.setLong(2,cursor);
                try(var r=p.executeQuery()){
                    while(r.next()){
                        long n=r.getLong("sequence");UUID id=r.getObject("request_id",UUID.class);
                        String signal=r.getString("signal"),stamp=r.getString("stamp");
                        Instant.parse(stamp);
                        if(!List.of("DIGEST_MISMATCH","SIGNATURE_INVALID","CREDENTIAL_INVALID","MESSAGE_REJECTED","IDENTITY_CONFLICT","NAME_HARVESTING").contains(signal)
                            ||n!=++seq||n>head||!MessageDigest.isEqual(prev,r.getBytes("previous_hash")))
                            throw new GeneralSecurityException("audit sequence or anchor mismatch");
                        var digest=MessageDigest.getInstance("SHA-256");digest.update(prev);
                        byte[] next=digest.digest(String.join("\n","ELEPAY-IPN-SECURITY-EVENT-V1",actor,Long.toString(n),id.toString(),signal,stamp).getBytes(StandardCharsets.UTF_8));
                        if(!MessageDigest.isEqual(next,r.getBytes("event_hash")))throw new GeneralSecurityException("audit event tampering");
                        events.add(new Event(n,id,signal,stamp,HEX.formatHex(prev),HEX.formatHex(next)));prev=next;
                    }
                }
            }
            int pageLimit=Settings.getInt(Settings.Key.AUDIT_PAGE_LIMIT);
            if((events.size()<pageLimit&&seq!=head)||(seq==head&&!hash.equals(HEX.formatHex(prev))))throw new GeneralSecurityException("audit head mismatch");
            c.commit();return new Page(List.copyOf(events),head,hash);
        }
    }
    /** Stdout is a page of JSONL; the external collector must durably store before advancing its cursor. */
    public static void main(String[] args)throws Exception{
        com.elepay.ipn.kernel.Settings.requireMode(com.elepay.ipn.kernel.RuntimeMode.DEVELOPMENT);
        run(args);
    }
    public static void productionMain(String[] args)throws Exception{
        com.elepay.ipn.kernel.Settings.requireMode(com.elepay.ipn.kernel.RuntimeMode.PRODUCTION);
        com.elepay.ipn.kernel.RuntimeMode.requireProductionReady(System.getenv());
        run(args);
    }
    private static void run(String[] args)throws Exception{
        if(args.length!=3)throw new IllegalArgumentException("Usage: PARTICIPANT AFTER_SEQUENCE PREVIOUS_HASH");
        var page=read(Database.dataSource("IPN_SECURITY_AUDIT_DB"),args[0],Long.parseLong(args[1]),args[2]);
        for(var e:page.events())System.out.printf(java.util.Locale.ROOT,
            "{\"participant\":\"%s\",\"sequence\":%d,\"requestId\":\"%s\",\"signal\":\"%s\",\"observedAt\":\"%s\",\"previousHash\":\"%s\",\"eventHash\":\"%s\"}%n",
            args[0],e.sequence(),e.request(),e.signal(),e.stamp(),e.previous(),e.hash());
    }
}
