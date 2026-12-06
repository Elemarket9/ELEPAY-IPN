package com.elepay.ipn;

import java.io.IOException;
import java.math.BigDecimal;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import javax.sql.DataSource;
import javax.xml.parsers.ParserConfigurationException;
import static com.elepay.ipn.InteropCanonical.Element.*;

/** Authenticated ISO 8583 <-> ISO 20022 bridge onto the single authoritative ledger.
 * Inbound frames are hybrid-signed (inbox) and MAC-verified; the translated ISO 20022 document then passes the
 * same business profile and the same receipt/idempotency path as natively signed ISO 20022 traffic, inside one
 * database transaction together with the identity claims and the translation evidence. No transport is opened. */
public final class InteropTranslationService {
    public static final String OPERATION="iso8583.interop";
    /** Responses may echo the request DE7; matching then relies on the registry, never on a guessed year. */
    private static final Duration RESPONSE_ECHO_WINDOW=Duration.ofDays(30);
    /** The authoritative ledger is single-currency (V001); amounts derived from it carry this currency. */
    private static final String LEDGER_CURRENCY="GHS";
    private final DataSource source;
    private final IsoProfile profile;
    private final ParticipantMac mac;
    private final IsoClearingProcessor processor;
    public record Result(UUID transfer,UUID translation,String status,String error){}
    public record Rendered(UUID translation,byte[] bytes){
        public Rendered{bytes=bytes.clone();}
        @Override public byte[] bytes(){return bytes.clone();}
    }
    private record Inbox(String operation,byte[] body,Instant signedAt){}
    private record Original(UUID id,String sender,String receiver,BigDecimal amount,String msg,String end,String tx){}

    public InteropTranslationService(DataSource source,IsoProfile profile,ParticipantMac mac){
        this.source=Objects.requireNonNull(source);this.profile=Objects.requireNonNull(profile);this.mac=Objects.requireNonNull(mac);
        this.processor=new IsoClearingProcessor(source,profile);
    }

    public Result processInbound(String actor,UUID requestId)throws SQLException,IOException,ParserConfigurationException{
        if(!"development".equals(System.getenv("IPN_ENV")))throw new IllegalStateException("development only");
        if(actor==null||!actor.matches("[A-Z0-9][A-Z0-9-]{0,31}")||requestId==null)throw new ClearingException("invalid_request");
        try(Connection c=source.getConnection()){
            c.setAutoCommit(false);c.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
            try{
                try(var s=c.createStatement()){s.execute("SET LOCAL lock_timeout='3s'");s.execute("SET LOCAL statement_timeout='5s'");}
                lock(c,"interop-request:"+actor+":"+requestId);
                Result prior=one(c,"SELECT transfer,translation,status,error_code FROM interop_8583_results WHERE participant=? AND request_id=?",
                    r->new Result(r.getObject(1,UUID.class),r.getObject(2,UUID.class),r.getString(3),r.getString(4)),actor,requestId);
                if(prior!=null){c.commit();return prior;}
                Inbox in=one(c,"SELECT * FROM read_iso_inbox(?,?)",r->new Inbox(r.getString(1),r.getBytes(2),
                    r.getObject(3,OffsetDateTime.class).toInstant()),actor,requestId);
                if(in==null)throw new ClearingException("request_not_found");
                Result result;
                var savepoint=c.setSavepoint();
                try{
                    if(!OPERATION.equals(in.operation()))throw new ClearingException("interop_operation_invalid");
                    // HSM/provider outage surfaces as SQLTransientException: no result row, retryable, no side effects.
                    byte[] body=mac.verify(c,actor,OPERATION,requestId,in.signedAt(),in.body());
                    result=inbound(c,actor,requestId,body,in.signedAt());
                }catch(ClearingException e){
                    c.rollback(savepoint);
                    result=new Result(null,null,null,e.code());
                }
                c.releaseSavepoint(savepoint);
                update(c,"INSERT INTO interop_8583_results(participant,request_id,translation,transfer,status,error_code) VALUES(?,?,?,?,?,?)",
                    actor,requestId,result.translation(),result.transfer(),result.status(),result.error());
                c.commit();return result;
            }catch(SQLException|IOException|ParserConfigurationException|RuntimeException|Error e){
                try{c.rollback();}catch(SQLException rollback){e.addSuppressed(rollback);}throw e;
            }
        }
    }

    /** Read-only translation of a MAC-verified frame into its ISO 20022 canonical form. Shared by the
     * gateway (to record the debit the participant instructs) and the clearing runtime (to process it). */
    private record Prepared(InteropContract k,InteropCanonical.Kind kind,List<TransactionIdentity.Key> exchange,
                            InteropCanonical c20022,String isoMessage,String instructing,String instructed){}

    /** Gateway: the ISO 20022 message the participant's signed and MAC-verified frame instructs. Writes nothing. */
    IsoProfile.Message debitInstruction(Connection c,String actor,UUID requestId,Instant signedAt,byte[] frame)
            throws SQLException,IOException,ParserConfigurationException{
        byte[] body=mac.verify(c,actor,OPERATION,requestId,signedAt,frame);
        Prepared p=prepare(c,actor,body,signedAt);
        var built=Iso20022Translator.build(profile,p.c20022(),p.isoMessage(),p.instructing(),p.instructed());
        return profile.parse(p.isoMessage().substring(0,8),actor,signedAt,built.xml());
    }

    private Result inbound(Connection c,String actor,UUID requestId,byte[] body,Instant signedAt)throws SQLException,IOException,ParserConfigurationException{
        Prepared p=prepare(c,actor,body,signedAt);
        InteropContract k=p.k();var kind=p.kind();var exchange=new ArrayList<>(p.exchange());
        InteropCanonical c20022=p.c20022();String isoMessage=p.isoMessage(),instructing=p.instructing(),instructed=p.instructed();
        lock(c,"message:"+actor+":"+c20022.get(MESSAGE_ID));
        var prior=one(c,"""
            SELECT x.canonical,r.uetr,r.status,r.error_code FROM iso_message_receipts r
            JOIN interop_translations x ON x.participant=r.participant AND x.target_digest=r.body_hash
            WHERE r.participant=? AND r.message_id=? ORDER BY x.created_at LIMIT 1""",
            r->new Object[]{r.getString(1),new IsoClearingProcessor.Result(r.getObject(2,UUID.class),r.getString(3),r.getString(4))},
            actor,c20022.get(MESSAGE_ID));
        if(prior!=null){
            var stored=(IsoClearingProcessor.Result)prior[1];
            boolean same=InteropCanonical.essentialLines((String)prior[0]).equals(InteropCanonical.essentialLines(c20022.serialize()));
            // Different essential content under the same exchange identity is a conflict, never a second posting.
            if(!same)return new Result(null,null,null,"iso_message_id_conflict");
            if(stored.status()!=null&&stored.uetr()!=null)TransactionIdentity.claim(c,actor,stored.uetr(),exchange);
            byte[] target=bytesOf(c,"SELECT x.target_bytes FROM iso_message_receipts r JOIN interop_translations x ON x.participant=r.participant AND x.target_digest=r.body_hash WHERE r.participant=? AND r.message_id=? ORDER BY x.created_at LIMIT 1",
                actor,c20022.get(MESSAGE_ID));
            UUID translation=record(c,actor,k,"ISO8583_TO_ISO20022",kind,body,target,c20022,stored.status()==null?null:stored.uetr());
            return new Result(stored.uetr(),translation,stored.status(),stored.error());
        }
        var built=Iso20022Translator.build(profile,c20022,isoMessage,instructing,instructed);
        byte[] xml=built.xml();
        String operation=isoMessage.substring(0,8);
        IsoProfile.Message message=profile.parse(operation,actor,signedAt,xml);
        IsoClearingProcessor.Result answer=processor.handle(c,actor,requestId,operation,message,xml);
        if(answer.status()!=null&&answer.uetr()!=null){
            // Exchange identifiers bind to the financial transaction the ledger reports, or fail closed.
            TransactionIdentity.claim(c,actor,answer.uetr(),exchange);
        }
        UUID translation=record(c,actor,k,"ISO8583_TO_ISO20022",kind,body,xml,c20022,answer.status()==null?null:answer.uetr());
        return new Result(answer.uetr(),translation,answer.status(),answer.error());
    }

    private Prepared prepare(Connection c,String actor,byte[] body,Instant signedAt)throws SQLException,IOException,ParserConfigurationException{
        InteropContract k=InteropContract.load(c,actor);
        String institution=k.institution(actor);
        var probe=Iso8583Translator.decode(k,body,signedAt,RESPONSE_ECHO_WINDOW);
        var kind=probe.mapping().kind();
        if(kind==InteropCanonical.Kind.STATUS_REPORT)throw fail("status_report_is_switch_originated");
        // Requests must be fresh; only responses may echo an older request transmission time.
        var decoded=kind==InteropCanonical.Kind.FINANCIAL_RESPONSE?probe:Iso8583Translator.decode(k,body,signedAt);
        InteropCanonical wire=decoded.canonical();
        JdbcClearingStore ledger=new JdbcClearingStore(source).boundTo(c);
        var exchange=new ArrayList<TransactionIdentity.Key>();
        String seed;
        if(wire.has(STAN)&&wire.has(CREATED_AT)){
            exchange.add(TransactionIdentity.Key.stan(actor,kind==InteropCanonical.Kind.FINANCIAL_RESPONSE?switchInstitution(k):institution,
                wire.instant(CREATED_AT),wire.get(STAN)));
            seed="STAN|"+exchange.getFirst().scope()+"|"+wire.get(STAN);
        }else if(wire.has(LIFECYCLE))seed="LIFECYCLE|"+actor+"|"+institution+"|"+wire.get(LIFECYCLE);
        else if(wire.has(RRN))seed="RRN|"+actor+"|"+institution+"|"+wire.get(RRN);
        else throw fail("exchange_identity_missing");
        seed=kind.name()+"|"+seed;
        InteropCanonical c20022;String instructing=actor,instructed;
        String isoMessage=decoded.mapping().isoMessage();
        switch(kind){
            case FINANCIAL_REQUEST -> {
                if(!actor.equals(wire.get(DEBTOR_AGENT)))throw fail("actor_mismatch");
                c20022=wire.copyWithout(Set.of());
                c20022.put(MESSAGE_ID,derivedId("IPN",seed+"|MSG"));
                c20022.put(TRANSACTION_ID,derivedId("IPT",seed+"|TX"));
                if(!c20022.has(UETR))c20022.put(UETR,derivedUuid(seed+"|UETR").toString());
                // ISO 20022 convention for an originator that supplied no end-to-end reference.
                if(!c20022.has(END_TO_END_ID))c20022.put(END_TO_END_ID,"NOTPROVIDED");
                instructed=wire.get(CREDITOR_AGENT);
                if(instructed==null)throw fail("missing_element_creditor_agent");
                if(wire.has(LIFECYCLE))exchange.add(TransactionIdentity.Key.lifecycle(actor,institution,wire.get(LIFECYCLE)));
                if(wire.has(RRN))exchange.add(TransactionIdentity.Key.rrn(actor,institution,wire.get(RRN)));
            }
            default -> {
                Original o=original(c,ledger,actor,k,institution,wire);
                // A response's DE7 identifies the request exchange; the translated report is created now.
                var omit=kind==InteropCanonical.Kind.FINANCIAL_RESPONSE?Set.of(CREATED_AT):Set.<InteropCanonical.Element>of();
                c20022=wire.copyWithout(omit);
                if(kind==InteropCanonical.Kind.FINANCIAL_RESPONSE){
                    c20022.put(ORIGINAL_CREATED_AT,wire.get(CREATED_AT));
                    c20022.put(CREATED_AT,signedAt.truncatedTo(ChronoUnit.MILLIS).toString());
                }
                c20022.put(ORIGINAL_MESSAGE_ID,o.msg());c20022.put(ORIGINAL_END_TO_END_ID,o.end());
                c20022.put(ORIGINAL_TRANSACTION_ID,o.tx());c20022.put(ORIGINAL_UETR,o.id().toString());
                c20022.put(DEBTOR_AGENT,o.sender());c20022.put(CREDITOR_AGENT,o.receiver());
                c20022.put(MESSAGE_ID,derivedId("IPN",seed+"|MSG"));
                String plain=o.amount().stripTrailingZeros().toPlainString();
                switch(kind){
                    case RETURN -> {
                        c20022.put(ORIGINAL_AMOUNT,plain,true);
                        if(!c20022.has(RETURN_ID))c20022.put(RETURN_ID,derivedId("IPR",seed+"|RTR"));
                    }
                    case REVERSAL -> {
                        if(isoMessage.equals(IsoProfile.RETURN)){
                            c20022.put(ORIGINAL_AMOUNT,plain,true);
                            if(!c20022.has(RETURN_ID))c20022.put(RETURN_ID,derivedId("IPR",seed+"|RTR"));
                        }else{
                            // The whole original is the reference amount; a smaller wire amount is a partial reversal.
                            c20022.put(ORIGINAL_AMOUNT,plain,true);
                            if(!c20022.has(AMOUNT)){c20022.put(AMOUNT,plain,true);c20022.put(CURRENCY,LEDGER_CURRENCY,true);}
                            if(!c20022.has(CANCELLATION_ID))c20022.put(CANCELLATION_ID,derivedId("IPC",seed+"|CXL"));
                        }
                    }
                    default -> {}
                }
                if(c20022.has(AMOUNT)&&!c20022.has(CURRENCY))throw fail("missing_element_currency");
                instructed=switch(kind){
                    case FINANCIAL_RESPONSE, INQUIRY -> IsoProfile.SWITCH;
                    case RETURN -> o.sender();
                    case REVERSAL -> isoMessage.equals(IsoProfile.RETURN)?o.sender():o.receiver();
                    default -> throw fail("kind_unsupported");
                };
                for(var ref:List.of(LIFECYCLE,RRN))if(wire.has(ref)){
                    var key=ref==LIFECYCLE?TransactionIdentity.Key.lifecycle(actor,institution,wire.get(ref)):TransactionIdentity.Key.rrn(actor,institution,wire.get(ref));
                    UUID bound=TransactionIdentity.resolve(c,actor,key);
                    if(bound==null)exchange.add(key);
                    else if(!bound.equals(o.id()))throw fail("identity_conflict");
                }
            }
        }
        // A retry of an already-processed exchange replays the stored receipt if, and only if, every essential
        // value is identical; time-dependent fields (CreDtTm) cannot make a legitimate retry look like fraud.
        // Same lock key as the receipt path: concurrent retries under different request IDs serialize here.
        return new Prepared(k,kind,exchange,c20022,isoMessage,instructing,instructed);
    }

    /** Original payment for any non-request message, found only through identifiers this participant owns. */
    private Original original(Connection c,JdbcClearingStore ledger,String actor,InteropContract k,String institution,InteropCanonical w)throws SQLException{
        var keys=new ArrayList<TransactionIdentity.Key>();
        String sw=k.switchInstitution();
        for(String scope:sw==null?List.of(institution):List.of(institution,sw)){
            if(w.has(ORIGINAL_LIFECYCLE))keys.add(TransactionIdentity.Key.lifecycle(actor,scope,w.get(ORIGINAL_LIFECYCLE)));
            if(w.has(ORIGINAL_RRN))keys.add(TransactionIdentity.Key.rrn(actor,scope,w.get(ORIGINAL_RRN)));
            if(w.has(ORIGINAL_STAN)&&w.has(ORIGINAL_CREATED_AT))
                keys.add(TransactionIdentity.Key.stan(actor,scope,w.instant(ORIGINAL_CREATED_AT),w.get(ORIGINAL_STAN)));
            if(w.has(LIFECYCLE))keys.add(TransactionIdentity.Key.lifecycle(actor,scope,w.get(LIFECYCLE)));
            if(w.has(RRN))keys.add(TransactionIdentity.Key.rrn(actor,scope,w.get(RRN)));
        }
        if(w.kind()==InteropCanonical.Kind.FINANCIAL_RESPONSE&&w.has(STAN)&&w.has(CREATED_AT)&&sw!=null)
            keys.add(TransactionIdentity.Key.stan(actor,sw,w.instant(CREATED_AT),w.get(STAN)));
        if(w.has(ORIGINAL_UETR))keys.add(TransactionIdentity.Key.uetr(w.uuid(ORIGINAL_UETR)));
        UUID id=TransactionIdentity.resolveAll(c,actor,keys);
        if(id==null)throw fail("original_not_found");
        var t=ledger.inquiry(actor,id);
        Original o=one(c,"SELECT original_message_id,end_to_end_id,transaction_id FROM iso_transfer_reference WHERE uetr=?",
            r->new Original(id,t.sender(),t.receiver(),t.amount(),r.getString(1),r.getString(2),r.getString(3)),id);
        if(o==null)throw fail("original_not_iso_payment");
        return o;
    }

    /** Render a committed ISO 20022 message for an ISO 8583 recipient. Evidence and identities persist; no transport. */
    public Rendered renderOutbound(String recipient,InteropCanonical.Kind kind,String isoMessage,byte[] xml)throws SQLException{
        if(!"development".equals(System.getenv("IPN_ENV")))throw new IllegalStateException("development only");
        try(Connection c=source.getConnection()){
            c.setAutoCommit(false);c.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
            try{
                try(var s=c.createStatement()){s.execute("SET LOCAL lock_timeout='3s'");s.execute("SET LOCAL statement_timeout='5s'");}
                String digest=IsoProfile.digest(xml);
                lock(c,"interop-render:"+recipient+":"+digest);
                Rendered prior=one(c,"SELECT id,target_bytes FROM interop_translations WHERE participant=? AND direction='ISO20022_TO_ISO8583' AND source_digest=?",
                    r->new Rendered(r.getObject(1,UUID.class),r.getBytes(2)),recipient,digest);
                if(prior!=null){c.commit();return prior;}
                InteropContract k=InteropContract.load(c,recipient);
                k.institution(recipient);
                InteropCanonical canonical=Iso20022Translator.extract(profile,kind,isoMessage,xml);
                UUID transfer=canonical.has(UETR)?canonical.uuid(UETR):canonical.uuid(ORIGINAL_UETR);
                var t=new JdbcClearingStore(source).boundTo(c).inquiry(recipient,transfer);
                if(kind==InteropCanonical.Kind.FINANCIAL_REQUEST&&!recipient.equals(t.receiver()))throw fail("recipient_mismatch");
                var mapping=k.outbound(kind,isoMessage);
                Instant now=one(c,"SELECT date_trunc('second',clock_timestamp())",r->r.getObject(1,OffsetDateTime.class).toInstant());
                var keys=new ArrayList<TransactionIdentity.Key>();
                if(!canonical.has(STAN)&&!k.bindingsFor(STAN).isEmpty()){
                    if(k.switchInstitution()==null)throw fail("stan_assignment_unavailable");
                    long n;
                    try{n=one(c,"SELECT next_interop_stan(?,?)",r->r.getLong(1),k.id(),recipient);}
                    catch(SQLException e){if("P1503".equals(e.getSQLState())||"P1504".equals(e.getSQLState()))throw fail("stan_assignment_unavailable");throw e;}
                    String stan=String.format("%0"+k.stanWidth()+"d",n);
                    canonical.put(STAN,stan);
                    keys.add(TransactionIdentity.Key.stan(recipient,k.switchInstitution(),now,stan));
                }
                var encoded=Iso8583Translator.encode(k,canonical,mapping,now);
                TransactionIdentity.claim(c,recipient,transfer,keys);
                UUID id=record(c,recipient,k,"ISO20022_TO_ISO8583",kind,xml,encoded.bytes(),canonical,transfer);
                c.commit();
                return new Rendered(id,encoded.bytes());
            }catch(SQLException|RuntimeException|Error e){
                try{c.rollback();}catch(SQLException rollback){e.addSuppressed(rollback);}throw e;
            }
        }
    }

    /** Current authoritative state, distinct from the immutable historical response stored per request. */
    public JdbcClearingStore.Transfer current(String viewer,TransactionIdentity.Key key)throws SQLException{
        try(Connection c=source.getConnection()){
            UUID id=TransactionIdentity.resolve(c,viewer,key);
            if(id==null)throw new ClearingException("transfer_not_found");
            return new JdbcClearingStore(source).inquiry(viewer,id);
        }
    }

    private static UUID record(Connection c,String participant,InteropContract k,String direction,InteropCanonical.Kind kind,
                               byte[] sourceBytes,byte[] target,InteropCanonical canonical,UUID transfer)throws SQLException{
        String digest=IsoProfile.digest(sourceBytes);
        UUID existing=one(c,"SELECT id FROM interop_translations WHERE participant=? AND direction=? AND source_digest=?",
            r->r.getObject(1,UUID.class),participant,direction,digest);
        if(existing!=null)return existing;
        UUID id=UUID.randomUUID();
        update(c,"""
            INSERT INTO interop_translations(id,participant,contract,contract_digest,direction,kind,source_bytes,source_digest,
              target_bytes,target_digest,canonical,preserved,transfer) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            id,participant,k.id(),k.digest(),direction,kind.name(),sourceBytes,digest,target,IsoProfile.digest(target),
            canonical.serialize(),canonical.serializePreserved(),transfer);
        return id;
    }
    private static byte[] bytesOf(Connection c,String sql,Object... args)throws SQLException{return one(c,sql,r->r.getBytes(1),args);}
    private static String switchInstitution(InteropContract k){
        if(k.switchInstitution()==null)throw fail("switch_institution_unavailable");return k.switchInstitution();
    }
    /** Deterministic identifiers: a retry of the same exchange yields the same ISO 20022 message and therefore
     * replays the stored receipt; a retry with different financial content conflicts instead of re-posting. */
    static String derivedId(String prefix,String seed){return prefix+sha256(seed).substring(0,32);}
    static UUID derivedUuid(String seed){
        byte[] h=HexFormat.of().parseHex(sha256("UETR|"+seed));
        h[6]=(byte)((h[6]&0x0f)|0x40);h[8]=(byte)((h[8]&0x3f)|0x80);
        var b=ByteBuffer.wrap(h);return new UUID(b.getLong(),b.getLong());
    }
    private static String sha256(String s){
        try{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(("IPN-INTEROP-ID-V1|"+s).getBytes(StandardCharsets.UTF_8)));}
        catch(NoSuchAlgorithmException e){throw new IllegalStateException(e);}
    }
    private static void lock(Connection c,String key)throws SQLException{
        try(var p=c.prepareStatement("SELECT pg_advisory_xact_lock(hashtextextended(?,0))")){p.setString(1,key);p.execute();}
    }
    private static void update(Connection c,String sql,Object... args)throws SQLException{
        try(var p=c.prepareStatement(sql)){for(int i=0;i<args.length;i++)p.setObject(i+1,args[i]);if(p.executeUpdate()!=1)throw new SQLException("unexpected interop write count");}
    }
    @FunctionalInterface private interface Read<T>{T get(ResultSet r)throws SQLException;}
    private static <T>T one(Connection c,String sql,Read<T> read,Object... args)throws SQLException{
        try(var p=c.prepareStatement(sql)){
            for(int i=0;i<args.length;i++)p.setObject(i+1,args[i]);
            try(var r=p.executeQuery()){if(!r.next())return null;T v=read.get(r);if(r.next())throw new SQLException("unexpected interop row count");return v;}
        }
    }
    private static ClearingException fail(String code){return new ClearingException("interop_"+code);}
}
