package com.elepay.ipn;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;
import javax.sql.DataSource;

/** Internal worker consuming only authenticated, committed inbox messages.
 * Synthetic PAN-free scheme; not a bank interface or card acquiring service. */
public final class Iso8583Router {
    public static final String RESERVE="iso8583.dev.reserve", DECIDE="iso8583.dev.decision", INQUIRE="iso8583.dev.inquiry", REVERSE="iso8583.dev.reverse";
    private static final Set<Integer> BASE=Set.of(3,4,7,11,37,41,48,49,62);
    private static final Set<Integer> REVERSE_FIELDS=Set.of(3,4,7,11,37,41,48,49,61,62,63);
    private static final Set<Integer> DECISION=Set.of(3,4,7,11,37,39,41,48,49,62);
    private static final DateTimeFormatter STAMP=DateTimeFormatter.ofPattern("MMddHHmmss").withZone(ZoneOffset.UTC);
    private static final Map<Integer,Iso8583Codec.Field> FIELDS=Map.ofEntries(
        Map.entry(3,n(6)),Map.entry(4,n(12)),Map.entry(7,n(10)),Map.entry(11,n(6)),
        Map.entry(37,t(12)),Map.entry(39,t(2)),Map.entry(41,t(8)),
        Map.entry(48,new Iso8583Codec.Field(Iso8583Codec.Kind.PRINTABLE_ASCII,Iso8583Codec.Length.LLVAR,32)),
        Map.entry(49,n(3)),Map.entry(61,t(18)),Map.entry(62,t(36)),Map.entry(63,t(36)));
    private final DataSource source;
    private final ParticipantMac mac;
    public record Result(UUID transfer,byte[] response,String error){
        public Result{response=response==null?null:response.clone();}
        @Override public byte[] response(){return response==null?null:response.clone();}
    }
    private record Inbox(String operation,byte[] body,Instant signedAt){}
    private record Config(Iso8583Codec.Bitmap bitmap,String terminal){}
    private record Ref(String sender,String receiver,String stan,String rrn,String hash){}
    private record Request(Iso8583Codec.Message message,UUID id,String peer,BigDecimal amount,String stan,String rrn,String code){}
    public Iso8583Router(DataSource source,ParticipantMac mac){this.source=Objects.requireNonNull(source);this.mac=Objects.requireNonNull(mac);}
    static Iso8583Codec codec(Iso8583Codec.Bitmap bitmap){return new Iso8583Codec(bitmap,FIELDS,4096);}
    /** Gateway-side debit derivation for the synthetic reserve/reverse frames (test-only, like this router). */
    static DebitMandates.Extractor mandates(ParticipantMac mac){
        return (c,actor,operation,request,signedAt,body)->{
            if(!RESERVE.equals(operation)&&!REVERSE.equals(operation))return null;
            try{
                Config cfg=config(c,actor);
                if(cfg==null)return null;
                var in=new Inbox(operation,mac.verify(c,actor,operation,request,signedAt,body),signedAt);
                Request q=parse(codec(cfg.bitmap()),in,cfg,actor);
                return new DebitMandates.Mandate(q.peer(),q.id(),q.amount());
            }catch(ClearingException|IllegalArgumentException|ArithmeticException e){
                return null;
            }
        };
    }
    public Result process(String actor,UUID requestId)throws SQLException{
        if(!"development".equals(System.getenv("IPN_ENV")))throw new IllegalStateException("development only");
        if(actor==null||!actor.matches("[A-Z0-9][A-Z0-9-]{0,31}")||requestId==null)throw bad("invalid_request");
        try(var c=source.getConnection()){
            c.setAutoCommit(false);c.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
            try{
                try(var s=c.createStatement()){s.execute("SET LOCAL lock_timeout='3s'");s.execute("SET LOCAL statement_timeout='5s'");}
                lock(c,"8583-request:"+actor+":"+requestId);
                Result prior=one(c,"SELECT transfer,response,error_code FROM iso8583_results WHERE participant=? AND request_id=?",
                    r->new Result(r.getObject(1,UUID.class),r.getBytes(2),r.getString(3)),actor,requestId);
                if(prior!=null){c.commit();return prior;}
                Inbox in=one(c,"SELECT * FROM read_iso_inbox(?,?)",r->new Inbox(r.getString("operation"),r.getBytes("body"),
                    r.getObject("signed_at",OffsetDateTime.class).toInstant()),actor,requestId);
                if(in==null)throw bad("request_not_found");
                if(!Set.of(RESERVE,DECIDE,INQUIRE,REVERSE).contains(in.operation()))throw bad("unsupported_operation");
                Result result;
                var savepoint=c.setSavepoint();
                try{
                    Config cfg=config(c,actor);
                    if(cfg==null)throw bad("profile_not_enabled");
                    in=new Inbox(in.operation(),mac.verify(c,actor,in.operation(),requestId,in.signedAt(),in.body()),in.signedAt());
                    var codec=codec(cfg.bitmap());
                    Request req=parse(codec,in,cfg,actor);
                    lock(c,"uetr:"+req.id());
                    result=apply(c,actor,requestId,in,req,codec);
                }catch(ClearingException e){
                    c.rollback(savepoint);
                    result=new Result(null,null,e.code());
                }
                c.releaseSavepoint(savepoint);
                update(c,"INSERT INTO iso8583_results(participant,request_id,transfer,response,error_code) VALUES(?,?,?,?,?)",
                    actor,requestId,result.transfer(),result.response(),result.error());
                c.commit();return result;
            }catch(SQLException|RuntimeException|Error e){
                try{c.rollback();}catch(SQLException rollback){e.addSuppressed(rollback);}throw e;
            }
        }
    }
    private static Request parse(Iso8583Codec codec,Inbox in,Config cfg,String actor){
        var m=codec.decode(in.body());
        String expected=switch(in.operation()){case RESERVE->"0200";case DECIDE->"0220";case INQUIRE->"0600";case REVERSE->"0420";default->throw bad("unsupported_operation");};
        if(!expected.equals(m.mti())||!m.fields().keySet().equals(DECIDE.equals(in.operation())?DECISION:REVERSE.equals(in.operation())?REVERSE_FIELDS:BASE))
            throw bad("invalid_message_profile");
        if(!"400000".equals(text(m,3))||!"936".equals(text(m,49)))throw bad("unsupported_processing_or_currency");
        if(!STAMP.format(in.signedAt()).equals(text(m,7)))throw bad("timestamp_mismatch");
        if(!cfg.terminal().equals(text(m,41)))throw bad("terminal_mismatch");
        String peer=text(m,48),rrn=text(m,37),idText=text(m,62);
        if(!peer.matches("[A-Z0-9][A-Z0-9-]{0,31}")||actor.equals(peer)||!rrn.matches("[A-Z0-9]{12}"))
            throw bad("invalid_reference");
        UUID id=uuid(idText);
        BigDecimal amount=new BigDecimal(text(m,4)).movePointLeft(2).setScale(4);
        if(amount.signum()<=0)throw bad("invalid_amount");
        String code=DECIDE.equals(in.operation())?text(m,39):null;
        if(code!=null&&!Set.of("00","05").contains(code))throw bad("decision_code");
        return new Request(m,id,peer,amount,text(m,11),rrn,code);
    }
    private Result apply(Connection c,String actor,UUID requestId,Inbox in,Request q,Iso8583Codec codec)throws SQLException{
        var ledger=new JdbcClearingStore(source).boundTo(c);
        Ref ref=one(c,"SELECT sender,receiver,stan,rrn,body_hash FROM iso8583_transfer_refs WHERE transfer=?",
            r->new Ref(r.getString(1),r.getString(2),r.getString(3),r.getString(4),r.getString(5)),q.id());
        JdbcClearingStore.Transfer transfer;
        if(RESERVE.equals(in.operation())||REVERSE.equals(in.operation())){
            boolean reversal=REVERSE.equals(in.operation());
            String responseMti=reversal?"0430":"0210";
            String hash=IsoProfile.digest(in.body());
            if(ref!=null){
                if(!actor.equals(ref.sender())||!q.peer().equals(ref.receiver()))throw bad("transfer_not_found");
                if(!hash.equals(ref.hash()))throw bad("duplicate_conflict");
                transfer=ledger.inquiry(actor,q.id());
                // A business retransmission receives the original admission outcome, not a new posting.
                return response(q,codec,responseMti,"09",transfer.id());
            }
            lock(c,"8583-rrn:"+actor+":"+q.rrn());
            if(one(c,"SELECT transfer FROM iso8583_transfer_refs WHERE sender=? AND rrn=?",r->r.getObject(1,UUID.class),actor,q.rrn())!=null)
                throw bad("duplicate_conflict");
            if(config(c,q.peer())==null)throw bad("participant_unavailable");
            if(one(c,"SELECT id FROM transfers WHERE id=?",r->r.getObject(1,UUID.class),q.id())!=null||
               one(c,"SELECT uetr FROM iso_rtp_requests WHERE uetr=?",r->r.getObject(1,UUID.class),q.id())!=null)
                throw bad("duplicate_conflict");
            UUID original=null;
            if(reversal){
                original=uuid(text(q.message(),63));
                if(original.equals(q.id()))throw bad("invalid_reference");
                // Only the original recipient can fund a compensating reverse transfer.
                Ref originalRef=one(c,"SELECT sender,receiver,stan,rrn,body_hash FROM iso8583_transfer_refs WHERE transfer=?",
                    r->new Ref(r.getString(1),r.getString(2),r.getString(3),r.getString(4),r.getString(5)),original);
                if(originalRef==null||!actor.equals(originalRef.receiver())||!q.peer().equals(originalRef.sender()))
                    throw bad("transfer_not_found");
                if(!(originalRef.stan()+originalRef.rrn()).equals(text(q.message(),61)))
                    throw bad("original_reference_mismatch");
                one(c,"SELECT lock_ipn_transfer(?)",r->r.getObject(1,UUID.class),original);
                var originalTransfer=ledger.inquiry(actor,original);
                if(originalTransfer.state()!=JdbcClearingStore.State.SETTLED_FINAL||
                   one(c,"SELECT original_transfer FROM iso8583_reversals WHERE reverse_transfer=?",r->r.getObject(1,UUID.class),original)!=null)
                    throw bad("original_not_reversible");
                var used=one(c,"SELECT coalesce(sum(t.amount),0) FROM iso8583_reversals r JOIN transfers t ON t.id=r.reverse_transfer WHERE r.original_transfer=? AND t.state<>'REJECTED'",
                    r->r.getBigDecimal(1),original);
                if(used.add(q.amount()).compareTo(originalTransfer.amount())>0)throw bad("reversal_limit");
            }
            transfer=ledger.reserve(actor,q.peer(),q.id(),q.amount().toPlainString(),hash,requestId);
            update(c,"INSERT INTO iso8583_transfer_refs(transfer,sender,receiver,stan,rrn,terminal,body_hash) VALUES(?,?,?,?,?,?,?)",
                q.id(),actor,q.peer(),q.stan(),q.rrn(),text(q.message(),41),hash);
            if(reversal)update(c,"INSERT INTO iso8583_reversals(reverse_transfer,original_transfer) VALUES(?,?)",q.id(),original);
            return response(q,codec,responseMti,"09",transfer.id());
        }
        if(ref==null||!(actor.equals(ref.sender())&&q.peer().equals(ref.receiver())||
                        actor.equals(ref.receiver())&&q.peer().equals(ref.sender())))throw bad("transfer_not_found");
        transfer=ledger.inquiry(actor,q.id());
        if(!q.stan().equals(ref.stan())||!q.rrn().equals(ref.rrn())||q.amount().compareTo(transfer.amount())!=0)
            throw bad("original_reference_mismatch");
        if(DECIDE.equals(in.operation())){
            if(!actor.equals(ref.receiver()))throw bad("transfer_not_found");
            transfer=ledger.decide(actor,q.id(),"00".equals(q.code())?JdbcClearingStore.Decision.ACCEPT:JdbcClearingStore.Decision.REJECT);
        }
        String code=switch(transfer.state()){case SETTLED_FINAL->"00";case REJECTED->"05";default->"09";};
        return response(q,codec,DECIDE.equals(in.operation())?"0230":"0610",code,transfer.id());
    }
    private static Result response(Request q,Iso8583Codec codec,String mti,String code,UUID transfer){
        var fields=new TreeMap<>(q.message().fields());fields.put(39,code.getBytes(StandardCharsets.US_ASCII));
        return new Result(transfer,codec.encode(new Iso8583Codec.Message(mti,fields)),null);
    }
    private static Config config(Connection c,String actor)throws SQLException{
        return one(c,"SELECT bitmap,terminal FROM iso8583_dev_profiles WHERE participant=?",
            r->new Config(Iso8583Codec.Bitmap.valueOf(r.getString(1)),r.getString(2)),actor);
    }
    private static UUID uuid(String value){
        try{UUID id=UUID.fromString(value);
            if(!id.toString().equals(value)||id.version()!=4||id.variant()!=2)throw bad("invalid_reference");
            return id;
        }catch(IllegalArgumentException e){throw bad("invalid_reference");}
    }
    private static String text(Iso8583Codec.Message m,int id){return new String(m.field(id),StandardCharsets.US_ASCII);}
    private static Iso8583Codec.Field n(int size){return new Iso8583Codec.Field(Iso8583Codec.Kind.NUMERIC,Iso8583Codec.Length.FIXED,size);}
    private static Iso8583Codec.Field t(int size){return new Iso8583Codec.Field(Iso8583Codec.Kind.PRINTABLE_ASCII,Iso8583Codec.Length.FIXED,size);}
    private static ClearingException bad(String code){return new ClearingException("iso8583_"+code);}
    private static void lock(Connection c,String key)throws SQLException{
        try(var p=c.prepareStatement("SELECT pg_advisory_xact_lock(hashtextextended(?,0))")){p.setString(1,key);p.execute();}
    }
    private static void update(Connection c,String sql,Object... args)throws SQLException{
        try(var p=c.prepareStatement(sql)){bind(p,args);if(p.executeUpdate()!=1)throw new SQLException("unexpected ISO8583 write count");}
    }
    private static <T>T one(Connection c,String sql,Read<T> read,Object... args)throws SQLException{
        try(var p=c.prepareStatement(sql)){bind(p,args);try(var r=p.executeQuery()){
            if(!r.next())return null;T value=read.get(r);if(r.next())throw new SQLException("unexpected ISO8583 row count");return value;}}
    }
    private static void bind(java.sql.PreparedStatement p,Object... args)throws SQLException{for(int i=0;i<args.length;i++)p.setObject(i+1,args[i]);}
    @FunctionalInterface private interface Read<T>{T get(ResultSet r)throws SQLException;}
}
