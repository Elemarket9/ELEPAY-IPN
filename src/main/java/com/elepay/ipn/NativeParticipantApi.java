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
    public record Reply(int status,String json){}
    public NativeParticipantApi(DataSource source){
        this.source=Objects.requireNonNull(source);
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
            case "/v1/finality" -> "ipn.finality".equals(op);
            case "/v1/risk/customer-alerts" -> "ipn.customer.alerts".equals(op);
            case "/v1/risk/customer-review" -> "ipn.customer.review".equals(op);
            case "/v1/risk/customer-review/status" -> "ipn.customer.review.status".equals(op);
            default -> false;
        };
    }
    static void validateBody(String op,byte[] body){
        if(NATIVE.contains(op))return;
        if(body.length>1024)throw new IllegalArgumentException("body");
        for(byte b:body)if(b<33||b>126)throw new IllegalArgumentException("body");
        String value=new String(body,StandardCharsets.US_ASCII);
        switch(op){
            case "ipn.status","ipn.delivery","ipn.cop.status","ipn.finality","ipn.customer.review.status" -> {
                if(!UUID.fromString(value).toString().equals(value))throw new IllegalArgumentException("uuid");
            }
            case "ipn.events","ipn.customer.alerts" -> {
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
            case "ipn.customer.review" -> {
                String[] fields=value.split("\\|",-1);
                if(fields.length<3||!UUID.fromString(fields[0]).toString().equals(fields[0])
                    ||!Set.of("APPROVE","DENY").contains(fields[1])||!UUID.fromString(fields[2]).toString().equals(fields[2]))
                    throw new IllegalArgumentException("review");
                if("DENY".equals(fields[1])){
                    if(fields.length!=3)throw new IllegalArgumentException("denial");
                }else{
                    if(fields.length!=6||!Set.of("REGISTERED_CONTACT_CALLBACK","IN_PERSON_NIA_BIOMETRIC","TRUSTED_DEVICE_CONFIRMATION").contains(fields[3])
                        ||!fields[5].matches("[0-9a-f]{64}"))throw new IllegalArgumentException("confirmation");
                    try{if(!java.time.Instant.parse(fields[4]).toString().equals(fields[4]))throw new IllegalArgumentException("confirmation timestamp");}
                    catch(java.time.DateTimeException e){throw new IllegalArgumentException("confirmation timestamp",e);}
                }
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
            case "ipn.cop.answer" -> copStatus(actor,message.requestId());
            case "ipn.cop.status" -> copStatus(actor,UUID.fromString(value));
            case "ipn.liquidity" -> liquidity(actor);
            case "ipn.finality" -> finality(actor,UUID.fromString(value));
            case "ipn.customer.alerts" -> customerAlerts(actor,Long.parseLong(value));
            case "ipn.customer.review" -> new Reply(202,"{\"processing\":\"QUEUED\",\"requestId\":"+quote(message.requestId().toString())+"}");
            case "ipn.customer.review.status" -> reviewStatus(actor,UUID.fromString(value));
            default -> new Reply(400,"{\"error\":\"unsupported_operation\"}");
        };
    }
    private Reply status(String actor,UUID id)throws SQLException{
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT * FROM gateway_status(?,?)")){
            p.setQueryTimeout(5);p.setString(1,actor);p.setObject(2,id);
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
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT * FROM gateway_events(?,?)")){
            p.setQueryTimeout(5);p.setString(1,actor);p.setLong(2,cursor);
            try(var r=p.executeQuery()){
                while(r.next()){
                    if(!first)out.append(',');first=false;next=r.getLong("sequence");
                    out.append("{\"sequence\":").append(next).append(",\"transferId\":").append(quote(r.getString("transfer")))
                        .append(",\"kind\":").append(quote(r.getString("kind"))).append(",\"sender\":").append(quote(r.getString("sender")))
                        .append(",\"receiver\":").append(quote(r.getString("receiver"))).append(",\"amount\":").append(quote(r.getBigDecimal("amount").toPlainString()))
                        .append(",\"currency\":\"GHS\"}");
                }
            }
        }
        return new Reply(200,out.append("],\"nextCursor\":").append(next).append('}').toString());
    }
    private Reply delivery(String actor,UUID transfer)throws SQLException{
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT * FROM gateway_delivery(?,?)")){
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
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT gateway_directory(?,?)")){
            p.setQueryTimeout(5);p.setString(1,actor);p.setString(2,target);
            try(var r=p.executeQuery()){r.next();return new Reply(200,"{\"participant\":"+quote(target)+",\"available\":"+r.getBoolean(1)+"}");}
        }
    }
    private Reply copStatus(String actor,UUID request)throws SQLException{
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT * FROM gateway_cop_status(?,?)")){
            p.setQueryTimeout(5);p.setString(1,actor);p.setObject(2,request);
            try(var r=p.executeQuery()){
                if(!r.next())return missing();
                String outcome=r.getString("outcome");
                return new Reply(("PENDING".equals(outcome)||"QUEUED".equals(outcome))?202:200,"{\"outcome\":"+quote(outcome)+",\"name\":"+quote(r.getString("name"))
                    +",\"recipient\":"+quote(r.getString("recipient"))+"}");
            }
        }
    }
    private Reply copPending(String actor)throws SQLException{
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT * FROM gateway_cop_pending(?)")){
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
    private Reply reviewStatus(String actor,UUID id)throws SQLException{
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT gateway_customer_review_status(?,?)")){
            p.setQueryTimeout(5);p.setString(1,actor);p.setObject(2,id);
            try(var r=p.executeQuery()){
                if(!r.next()||r.getString(1)==null)return missing();
                String state=r.getString(1);
                return new Reply("QUEUED".equals(state)?202:200,"{\"processing\":"+quote(state)+"}");
            }
        }
    }
    private Reply customerAlerts(String actor,long cursor)throws SQLException{
        var out=new StringBuilder("{\"alerts\":[");long next=cursor;boolean first=true;
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT * FROM gateway_customer_alerts(?,?)")){
            p.setQueryTimeout(5);p.setString(1,actor);p.setLong(2,cursor);
            try(var r=p.executeQuery()){
                while(r.next()){
                    if(!first)out.append(',');first=false;next=r.getLong("sequence");
                    out.append("{\"sequence\":").append(next).append(",\"transferId\":").append(quote(r.getString("transfer")))
                        .append(",\"reason\":").append(quote(r.getString("reason")))
                        .append(",\"amount\":").append(quote(r.getBigDecimal("amount").toPlainString()))
                        .append(",\"currency\":\"GHS\",\"action\":\"BANK_REVIEW\",\"reviewState\":").append(quote(r.getString("review_state"))).append(",\"paymentDigest\":").append(quote(r.getString("payment_digest"))).append("}");
                }
            }
        }
        return new Reply(200,out.append("],\"nextCursor\":").append(next).append('}').toString());
    }
    private Reply finality(String actor,UUID transfer)throws SQLException{
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT * FROM gateway_finality(?,?)")){
            p.setQueryTimeout(5);p.setString(1,actor);p.setObject(2,transfer);
            try(var r=p.executeQuery()){
                if(!r.next())return missing();
                var b64=Base64.getEncoder();
                return new Reply(200,"{\"keyId\":"+quote(r.getString("key_id"))
                    +",\"evidenceBase64\":"+quote(b64.encodeToString(r.getBytes("evidence")))
                    +",\"pqBase64\":"+quote(b64.encodeToString(r.getBytes("pq_signature")))
                    +",\"ecBase64\":"+quote(b64.encodeToString(r.getBytes("ec_signature")))+"}");
            }
        }
    }
    private Reply liquidity(String actor)throws SQLException{
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT * FROM gateway_liquidity(?)")){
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
