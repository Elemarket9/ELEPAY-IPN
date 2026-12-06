package com.elepay.ipn;

import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.util.Base64;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import javax.sql.DataSource;

/** Shared participant API contract. Invoke only after transport authentication and durable replay claim. */
public final class NativeParticipantApi {
    private static final Pattern ACTOR=Pattern.compile("[A-Z0-9][A-Z0-9-]{0,31}");
    private static final Set<String> NATIVE=Set.of("pacs.008","pacs.002","pacs.028","pacs.004");
    private final DataSource source;
    private final JdbcClearingStore ledger;
    public record Reply(int status,String json){}
    public NativeParticipantApi(DataSource source){
        this.source=Objects.requireNonNull(source);ledger=new JdbcClearingStore(source);
    }
    static void validateActor(String actor){
        if(actor==null||!ACTOR.matcher(actor).matches())throw new IllegalArgumentException("participant");
    }
    static boolean matches(String path,String op){
        return switch(path){
            case "/v1/messages" -> NATIVE.contains(op);
            case "/v1/requests/status" -> "ipn.status".equals(op);
            case "/v1/events" -> "ipn.events".equals(op);
            case "/v1/delivery" -> "ipn.delivery".equals(op);
            case "/v1/participants/resolve" -> "ipn.directory".equals(op);
            case "/v1/cop/request" -> "ipn.cop.request".equals(op);
            case "/v1/cop/pending" -> "ipn.cop.pending".equals(op);
            case "/v1/cop/answer" -> "ipn.cop.answer".equals(op);
            case "/v1/cop/status" -> "ipn.cop.status".equals(op);
            case "/v1/liquidity" -> "ipn.liquidity".equals(op);
            default -> false;
        };
    }
    static void validateBody(String op,byte[] body){
        if(NATIVE.contains(op))return;
        if(body.length>1024)throw new IllegalArgumentException("body");
        for(byte b:body)if(b<33||b>126)throw new IllegalArgumentException("body");
        String value=new String(body,StandardCharsets.US_ASCII);
        switch(op){
            case "ipn.status","ipn.delivery","ipn.cop.status" -> {
                if(!UUID.fromString(value).toString().equals(value))throw new IllegalArgumentException("uuid");
            }
            case "ipn.events" -> {
                if(!value.matches("0|[1-9][0-9]{0,18}")||Long.parseLong(value)<0)
                    throw new IllegalArgumentException("cursor");
            }
            case "ipn.directory" -> validateActor(value);
            case "ipn.cop.pending","ipn.liquidity" -> {
                if(!"0".equals(value))throw new IllegalArgumentException("body");
            }
            case "ipn.cop.request" -> {
                String[] parts=value.split("\\|",-1);
                if(parts.length!=2||!parts[1].matches("[A-Za-z0-9][A-Za-z0-9./-]{0,33}"))throw new IllegalArgumentException("account");
                validateActor(parts[0]);
            }
            case "ipn.cop.answer" -> {
                String[] parts=value.split("\\|",-1);
                if(parts.length!=3||!UUID.fromString(parts[0]).toString().equals(parts[0]))throw new IllegalArgumentException("lookup");
                if("FOUND".equals(parts[1])){
                    byte[] bytes=Base64.getDecoder().decode(parts[2]);
                    String name=new String(bytes,StandardCharsets.UTF_8);
                    if(!java.util.Arrays.equals(bytes,name.getBytes(StandardCharsets.UTF_8))||name.isBlank()||
                        name.codePointCount(0,name.length())>140||name.codePoints().anyMatch(Character::isISOControl))
                        throw new IllegalArgumentException("name");
                }else if(!"NOT_FOUND".equals(parts[1])||!"-".equals(parts[2]))throw new IllegalArgumentException("outcome");
            }
            default -> throw new IllegalArgumentException("operation");
        }
    }
    /** The actor and operation come exclusively from the authenticated message. */
    Reply respond(HybridVerifier.Message message)throws SQLException{
        String actor=message.participant(),op=message.operation();
        if(NATIVE.contains(op))return new Reply(202,"{\"admission\":\"ACCEPTED\",\"requestId\":"+quote(message.requestId().toString())+"}");
        String value=new String(message.body(),StandardCharsets.US_ASCII);
        return switch(op){
            case "ipn.status" -> status(actor,UUID.fromString(value));
            case "ipn.events" -> events(actor,Long.parseLong(value));
            case "ipn.delivery" -> delivery(actor,UUID.fromString(value));
            case "ipn.directory" -> directory(actor,value);
            case "ipn.cop.request" -> copStatus(actor,message.requestId());
            case "ipn.cop.pending" -> copPending(actor);
            case "ipn.cop.answer" -> new Reply(200,"{\"admission\":\"ACCEPTED\"}");
            case "ipn.cop.status" -> copStatus(actor,UUID.fromString(value));
            case "ipn.liquidity" -> liquidity(actor);
            default -> new Reply(400,"{\"error\":\"unsupported_operation\"}");
        };
    }
    private Reply status(String actor,UUID id)throws SQLException{
        try(var c=source.getConnection();var p=c.prepareStatement("""
            SELECT r.uetr,r.status,r.error_code,
                   EXISTS(SELECT 1 FROM read_iso_inbox(?,?) i
                     WHERE i.operation IN ('pacs.008','pacs.002','pacs.028','pacs.004')) AS admitted
            FROM (SELECT 1) x LEFT JOIN iso_processing_results r ON r.participant=? AND r.request_id=?
            """)){
            p.setQueryTimeout(5);p.setString(1,actor);p.setObject(2,id);p.setString(3,actor);p.setObject(4,id);
            try(var r=p.executeQuery()){
                r.next();
                if(!r.getBoolean("admitted"))return missing();
                String status=r.getString("status"),error=r.getString("error_code");
                if(status==null&&error==null)return new Reply(202,"{\"processing\":\"QUEUED\"}");
                UUID transfer=r.getObject("uetr",UUID.class);
                return new Reply(200,"{\"processing\":\"COMPLETE\",\"transferId\":"+quote(transfer==null?null:transfer.toString())
                    +",\"status\":"+quote(status)+",\"error\":"+quote(error)+"}");
            }
        }
    }
    private Reply events(String actor,long cursor)throws SQLException{
        var out=new StringBuilder("{\"events\":[");long next=cursor;boolean first=true;
        for(var e:ledger.events(actor,cursor,100)){
            if(!first)out.append(',');first=false;next=e.sequence();
            out.append("{\"sequence\":").append(e.sequence()).append(",\"transferId\":").append(quote(e.transferId().toString()))
                .append(",\"kind\":").append(quote(e.kind())).append(",\"sender\":").append(quote(e.sender()))
                .append(",\"receiver\":").append(quote(e.receiver())).append(",\"amount\":").append(quote(e.amount().toPlainString()))
                .append(",\"currency\":\"GHS\"}");
        }
        return new Reply(200,out.append("],\"nextCursor\":").append(next).append('}').toString());
    }
    private Reply delivery(String actor,UUID transfer)throws SQLException{
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT * FROM native_payment_delivery(?,?)")){
            p.setQueryTimeout(5);p.setString(1,actor);p.setObject(2,transfer);
            try(var r=p.executeQuery()){
                if(!r.next())return missing();
                return new Reply(200,"{\"transferId\":"+quote(transfer.toString())+",\"operation\":"+quote(r.getString("operation"))
                    +",\"sender\":"+quote(r.getString("sender"))+",\"sourceRequestId\":"+quote(r.getObject("source_request",UUID.class).toString())
                    +",\"envelopeBase64\":"+quote(Base64.getEncoder().encodeToString(r.getBytes("body")))+"}");
            }
        }
    }
    private Reply directory(String actor,String target)throws SQLException{
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT native_participant_available(?,?)")){
            p.setQueryTimeout(5);p.setString(1,actor);p.setString(2,target);
            try(var r=p.executeQuery()){r.next();return new Reply(200,"{\"participant\":"+quote(target)+",\"available\":"+r.getBoolean(1)+"}");}
        }
    }
    private Reply copStatus(String actor,UUID request)throws SQLException{
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT * FROM native_cop_status(?,?)")){
            p.setQueryTimeout(5);p.setString(1,actor);p.setObject(2,request);
            try(var r=p.executeQuery()){
                if(!r.next())return missing();
                String outcome=r.getString("outcome");
                return new Reply("PENDING".equals(outcome)?202:200,"{\"outcome\":"+quote(outcome)+",\"name\":"+quote(r.getString("name"))
                    +",\"recipient\":"+quote(r.getString("recipient"))+"}");
            }
        }
    }
    private Reply copPending(String actor)throws SQLException{
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT * FROM native_cop_pending(?)")){
            p.setQueryTimeout(5);p.setString(1,actor);
            try(var r=p.executeQuery()){
                var out=new StringBuilder("{\"lookups\":[");boolean first=true;
                while(r.next()){
                    if(!first)out.append(',');first=false;
                    out.append("{\"lookupId\":").append(quote(r.getObject("lookup_id",UUID.class).toString()))
                        .append(",\"requester\":").append(quote(r.getString("requester")))
                        .append(",\"account\":").append(quote(r.getString("account"))).append('}');
                }
                return new Reply(200,out.append("]}").toString());
            }
        }
    }
    private Reply liquidity(String actor)throws SQLException{
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT * FROM native_liquidity(?)")){
            p.setQueryTimeout(5);p.setString(1,actor);
            try(var r=p.executeQuery()){
                if(!r.next())return missing();
                return new Reply(200,"{\"currency\":\"GHS\",\"available\":"+quote(r.getBigDecimal("available").toPlainString())
                    +",\"reserved\":"+quote(r.getBigDecimal("reserved").toPlainString())+",\"lowLiquidity\":"+r.getBoolean("low")
                    +",\"openTransfers\":"+r.getLong("open_transfers")+",\"oldestPending\":"+quote(r.getString("oldest_pending"))+"}");
            }
        }
    }
    private static Reply missing(){return new Reply(404,"{\"error\":\"not_found\"}");}
    private static String quote(String value){
        if(value==null)return "null";
        var b=new StringBuilder("\"");
        for(int i=0;i<value.length();i++){
            char ch=value.charAt(i);
            if(ch=='"'||ch=='\\')b.append('\\').append(ch);
            else if(ch<32)b.append(String.format("\\u%04x",(int)ch));
            else b.append(ch);
        }
        return b.append('"').toString();
    }
}
