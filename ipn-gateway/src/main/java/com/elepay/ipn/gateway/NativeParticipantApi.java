package com.elepay.ipn.gateway;

import com.elepay.ipn.kernel.Settings;

import com.elepay.ipn.kernel.HybridVerifier;
import com.elepay.ipn.kernel.ParticipantProtocol;

import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.util.Base64;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import javax.sql.DataSource;

/** Shared participant API contract. Invoke only after transport authentication and durable replay claim. */
public final class NativeParticipantApi {
    private static final Set<String> NATIVE=ParticipantProtocol.NATIVE;
    private final DataSource source;
    public record Reply(int status,String json,UUID uetr){
        public Reply(int status,String json){this(status,json,null);}
    }
    private static final String NO_LOOKUPS="{\"lookups\":[]}";
    private final com.elepay.ipn.kernel.DatabaseWakeups wakeups;
    private final java.util.concurrent.Semaphore waiters;
    /** Answers every call at once (no waiting). */
    public NativeParticipantApi(DataSource source){this(source,null,0);}
    /** Lets up to {@code maxWaiters} cop pending/status calls wait for a push from the database (V042). */
    public NativeParticipantApi(DataSource source,com.elepay.ipn.kernel.DatabaseWakeups wakeups,int maxWaiters){
        this.source=Objects.requireNonNull(source);this.wakeups=wakeups;this.waiters=new java.util.concurrent.Semaphore(Math.max(0,maxWaiters));
    }
    @FunctionalInterface private interface Query{Reply run()throws SQLException;}
    /** Long poll: re-runs {@code query} when the database pushes a wake-up for this participant (or after
     * NOTIFY_RECHECK_MS), until it is {@code ready} or the requested wait, capped by settings, runs out. */
    private Reply waitFor(int seconds,Query query,java.util.function.Predicate<Reply> ready)throws SQLException{
        long seen=wakeups==null?0:wakeups.generation();
        Reply reply=query.run();
        int limit=Math.min(seconds,Settings.getInt(Settings.Key.GATEWAY_WAIT_MAX_SECONDS));
        if(ready.test(reply)||limit<=0||wakeups==null||!waiters.tryAcquire())return reply;
        try{
            long deadline=System.nanoTime()+java.util.concurrent.TimeUnit.SECONDS.toNanos(limit);
            while(true){
                long left=java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(deadline-System.nanoTime());
                if(left<=0)return reply;
                wakeups.awaitAfter(seen,Math.min(left,Settings.get(Settings.Key.NOTIFY_RECHECK_MS)));
                seen=wakeups.generation();
                reply=query.run();
                if(ready.test(reply))return reply;
            }
        }catch(InterruptedException e){Thread.currentThread().interrupt();return reply;}
        finally{waiters.release();}
    }
    static boolean matches(String path,String op){
        return switch(path){
            case "/v1/messages" -> NATIVE.contains(op);
            case "/v1/requests/status" -> "ipn.status".equals(op);
            case "/v1/events" -> "ipn.events".equals(op);
            case "/v1/delivery" -> "ipn.delivery".equals(op);
            case "/v1/participants/resolve" -> "ipn.directory".equals(op);
            case "/v1/participants" -> "ipn.directory.list".equals(op);
            case "/v1/cop/request" -> "ipn.cop.request".equals(op);
            case "/v1/cop/pending" -> "ipn.cop.pending".equals(op);
            case "/v1/cop/answer" -> "ipn.cop.answer".equals(op);
            case "/v1/cop/status" -> "ipn.cop.status".equals(op);
            case "/v1/liquidity" -> "ipn.liquidity".equals(op);
            case "/v1/liquidity/alerts" -> "ipn.liquidity.alerts".equals(op);
            case "/v1/liquidity/forecast" -> "ipn.liquidity.forecast".equals(op);
            case "/v1/finality" -> "ipn.finality".equals(op);
            case "/v1/claims/local-dispatch" -> "ipn.claim.local.dispatch".equals(op);
            case "/v1/claims/lookup" -> "ipn.claim.lookup".equals(op);
            case "/v1/claims/redeem" -> "ipn.claim.redeem".equals(op);
            case "/v1/claims/credit" -> "ipn.claim.credit.submit".equals(op);
            case "/v1/claims/result" -> "ipn.claim.result".equals(op);
            case "/v1/claims/status" -> "ipn.claim.status".equals(op);
            case "/v1/settlement-proof" -> "ipn.settlement.proof".equals(op);
            case "/v1/risk/customer-alerts" -> "ipn.customer.alerts".equals(op);
            case "/v1/risk/customer-review" -> "ipn.customer.review".equals(op);
            case "/v1/risk/customer-review/status" -> "ipn.customer.review.status".equals(op);
            case "/v1/disputes/list" -> "ipn.disputes.list".equals(op);
            case "/v1/disputes/get" -> "ipn.disputes.get".equals(op);
            case "/v1/disputes/evidence" -> "ipn.disputes.evidence.submit".equals(op);
            case "/v1/disputes/evidence/list" -> "ipn.disputes.evidence.list".equals(op);
            case "/v1/disputes/escalate" -> "ipn.disputes.escalate".equals(op);
            case "/v1/fraud/marks" -> "ipn.fraud.mark.submit".equals(op);
            case "/v1/fraud/marks/retract" -> "ipn.fraud.mark.retract".equals(op);
            case "/v1/fraud/marks/dispute" -> "ipn.fraud.mark.dispute".equals(op);
            case "/v1/fraud/marks/query" -> "ipn.fraud.mark.query".equals(op);
            case "/v1/sponsor/indirects" -> "ipn.sponsor.indirect.list".equals(op);
            case "/v1/sponsor/indirects/suspend" -> "ipn.sponsor.indirect.suspend".equals(op);
            case "/v1/sponsor/indirects/resume" -> "ipn.sponsor.indirect.resume".equals(op);
            case "/v1/sponsor/indirects/limits" -> "ipn.sponsor.indirect.limits".equals(op);
            default -> false;
        };
    }
    /** The actor and operation come exclusively from the authenticated message. */
    public Reply respond(HybridVerifier.Message message)throws SQLException{
        String actor=message.participant(),op=message.operation();
        if(NATIVE.contains(op))return new Reply(202,"{\"admission\":\"ACCEPTED\",\"requestId\":"+quote(message.requestId().toString())+"}");
        String value=new String(message.body(),StandardCharsets.US_ASCII);
        return switch(op){
            case "ipn.status" -> status(actor,UUID.fromString(value));
            case "ipn.events" -> events(actor,Long.parseLong(value));
            case "ipn.delivery" -> delivery(actor,UUID.fromString(value));
            case "ipn.directory" -> directory(actor,value);
            case "ipn.directory.list" -> participantList(actor);
            case "ipn.cop.request" -> copStatus(actor,message.requestId());
            case "ipn.cop.pending" -> waitFor(Integer.parseInt(value),()->copPending(actor),r->!r.json().equals(NO_LOOKUPS));
            case "ipn.cop.answer" -> copStatus(actor,message.requestId());
            case "ipn.cop.status" -> {
                String[] parts=value.split("\\|",-1);UUID request=UUID.fromString(parts[0]);
                yield waitFor(parts.length==2?Integer.parseInt(parts[1]):0,()->copStatus(actor,request),r->r.status()!=202);
            }
            case "ipn.liquidity" -> liquidity(actor);
            case "ipn.liquidity.forecast" -> liquidityForecast(actor);
            case "ipn.liquidity.alerts" -> {
                String[] parts=value.split("\\|",-1);long cursor=Long.parseLong(parts[0]);
                int wait=parts.length==2?Integer.parseInt(parts[1]):0;
                yield waitFor(wait,()->liquidityAlerts(actor,cursor),r->!r.json().startsWith("{\"alerts\":[]"));
            }
            case "ipn.finality" -> finality(actor,UUID.fromString(value));
            case "ipn.claim.local.dispatch" -> localDispatch(actor,UUID.fromString(value));
            // Evidence is verified by the separate claim gateway authority, never by this process.
            case "ipn.claim.lookup","ipn.claim.redeem","ipn.claim.credit.submit" ->
                new Reply(202,"{\"processing\":\"QUEUED\",\"requestId\":"+quote(message.requestId().toString())+"}");
            case "ipn.claim.result" -> claimResult(actor,UUID.fromString(value));
            case "ipn.claim.status" -> claimStatus(actor,UUID.fromString(value));
            case "ipn.settlement.proof" -> settlementProof(actor,UUID.fromString(value));
            case "ipn.customer.alerts" -> customerAlerts(actor,Long.parseLong(value));
            case "ipn.customer.review" -> new Reply(202,"{\"processing\":\"QUEUED\",\"requestId\":"+quote(message.requestId().toString())+"}");
            case "ipn.customer.review.status" -> reviewStatus(actor,UUID.fromString(value));
            case "ipn.disputes.list" -> disputeList(actor,"0".equals(value)?null:java.time.OffsetDateTime.ofInstant(java.time.Instant.parse(value),java.time.ZoneOffset.UTC));
            case "ipn.disputes.get" -> disputeGet(actor,UUID.fromString(value));
            case "ipn.disputes.evidence.list" -> disputeEvidenceList(actor,UUID.fromString(value));
            case "ipn.disputes.evidence.submit" -> {
                String[] parts=value.split("\\|",-1);
                String note="-".equals(parts[3])?null:new String(Base64.getDecoder().decode(parts[3]),StandardCharsets.UTF_8);
                yield disputeEvidenceSubmit(actor,UUID.fromString(parts[0]),parts[1],parts[2],note);
            }
            case "ipn.disputes.escalate" -> {
                String[] parts=value.split("\\|",-1);
                yield disputeEscalate(actor,UUID.fromString(parts[0]),parts[1]);
            }
            case "ipn.fraud.mark.submit" -> {
                String[] parts=value.split("\\|",-1);
                UUID uetr="-".equals(parts[4])?null:UUID.fromString(parts[4]);
                String targetInst=parts.length==6&&!parts[5].isEmpty()?parts[5]:null;
                yield fraudMarkSubmit(actor,parts[0],parts[1],parts[2],parts[3],uetr,targetInst);
            }
            case "ipn.fraud.mark.retract" -> {
                String[] parts=value.split("\\|",-1);
                yield fraudMarkRetract(actor,UUID.fromString(parts[0]),parts[1]);
            }
            case "ipn.fraud.mark.dispute" -> fraudMarkDispute(actor,UUID.fromString(value));
            case "ipn.fraud.mark.query" -> {
                String[] parts=value.split("\\|",-1);
                String targetInst=parts.length==3&&!parts[2].isEmpty()?parts[2]:null;
                yield fraudMarkQuery(actor,parts[0],parts[1],targetInst);
            }
            case "ipn.sponsor.indirect.list" -> sponsorIndirectList(actor);
            case "ipn.sponsor.indirect.suspend" -> sponsorIndirectStatus(actor,value,"SUSPENDED");
            case "ipn.sponsor.indirect.resume" -> sponsorIndirectStatus(actor,value,"ACTIVE");
            case "ipn.sponsor.indirect.limits" -> {
                String[] parts=value.split("\\|",-1);
                yield sponsorIndirectLimits(actor,parts[0],com.elepay.ipn.kernel.Money.parse(parts[1]),com.elepay.ipn.kernel.Money.parse(parts[2]));
            }
            default -> new Reply(400,"{\"error\":\"unsupported_operation\"}");
        };
    }
    /** Outcome of this participant's own claim lookup, redemption or credit submission. 202 while queued. */
    private Reply claimResult(String actor,UUID request)throws SQLException{
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT * FROM public.gateway_claim_result(?,?)")){
            p.setString(1,actor);p.setObject(2,request);p.setQueryTimeout(Settings.queryTimeoutSeconds());
            com.elepay.ipn.kernel.SigningDomain.current().requireDatabase(c);
            try(var r=p.executeQuery()){
                if(!r.next())return missing();
                String outcome=r.getString("outcome");
                if("QUEUED".equals(outcome))return new Reply(202,"{\"processing\":\"QUEUED\",\"requestId\":"+quote(request.toString())+"}");
                String result=r.getString("result");
                if(result!=null&&!validJsonObject(result))throw new SQLException("invalid stored claim result json","22023");
                return new Reply(200,"{\"processing\":\"COMPLETE\",\"requestId\":"+quote(request.toString())+",\"operation\":"+quote(r.getString("operation"))
                    +",\"outcome\":"+quote(outcome)+",\"error\":"+quote(r.getString("error_code"))+",\"result\":"+(result==null?"null":result)+"}");
            }
        }
    }
    /** Minimal strict validator ensuring a stored JSON object cannot inject outer keys into a gateway-signed response. */
    static boolean validJsonObject(String s){
        if(s==null||s.length()<2||s.charAt(0)!='{'||s.charAt(s.length()-1)!='}')return false;
        int depth=0;boolean inStr=false,esc=false;
        for(int i=0;i<s.length();i++){
            char c=s.charAt(i);
            if(c<0x20)return false;
            if(inStr){
                if(esc){esc=false;}
                else if(c=='\\'){esc=true;}
                else if(c=='"'){inStr=false;}
            }else{
                if(c=='"'){inStr=true;}
                else if(c=='{'||c=='['){depth++;}
                else if(c=='}'||c==']'){
                    depth--;
                    if(depth<0||(depth==0&&i!=s.length()-1))return false;
                }
            }
        }
        return !inStr&&!esc&&depth==0;
    }
    /** Where one redemption attempt stands, for the institution that requested it or the sponsor that funds it.
     * PAID only after the receiving institution's verified customer-ledger credit receipt. */
    private Reply claimStatus(String actor,UUID attempt)throws SQLException{
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT * FROM public.gateway_claim_status(?,?)")){
            p.setString(1,actor);p.setObject(2,attempt);p.setQueryTimeout(Settings.queryTimeoutSeconds());
            com.elepay.ipn.kernel.SigningDomain.current().requireDatabase(c);
            try(var r=p.executeQuery()){
                if(!r.next())return missing();
                var until=r.getObject("usable_until",java.time.OffsetDateTime.class);
                var paid=r.getObject("paid_at",java.time.OffsetDateTime.class);
                return new Reply(200,"{\"claimId\":"+quote(r.getString("claim_id"))+",\"attemptId\":"+quote(attempt.toString())
                    +",\"receiver\":"+quote(r.getString("receiver"))+",\"amount\":"+quote(r.getBigDecimal("amount").toPlainString())
                    +",\"currency\":"+quote(Settings.settlementCurrency())+",\"route\":"+quote(r.getString("route"))+",\"state\":"+quote(r.getString("state"))
                    +",\"usableUntil\":"+quote(until==null?null:until.toInstant().toString())
                    +",\"paidAt\":"+quote(paid==null?null:paid.toInstant().toString())+"}");
            }
        }
    }
    /** The bank's settlement proof for a settled credit it sent or received. The bank verifies it itself (ipn-proof). */
    private Reply localDispatch(String actor,UUID attempt)throws SQLException{
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT * FROM public.gateway_claim_local_dispatch(?,?)")){
            p.setString(1,actor);p.setObject(2,attempt);p.setQueryTimeout(Settings.queryTimeoutSeconds());
            com.elepay.ipn.kernel.SigningDomain.current().requireDatabase(c);
            try(var r=p.executeQuery()){
                if(!r.next())return missing();
                var deadline=r.getObject("post_until",java.time.OffsetDateTime.class);
                String state=r.getString("state");
                return new Reply(200,"{\"claimId\":"+quote(r.getString("claim_id"))+",\"attemptId\":"+quote(attempt.toString())+
                    ",\"receiver\":"+quote(r.getString("receiver"))+",\"amount\":"+quote(r.getBigDecimal("amount").toPlainString())+
                    ",\"currency\":"+quote(Settings.settlementCurrency())+",\"intentDigest\":"+quote(r.getString("intent_digest"))+",\"accountDigest\":"+quote(r.getString("account_digest"))+
                    ",\"identityReference\":"+quote(r.getString("identity_reference"))+",\"ownershipReference\":"+quote(r.getString("ownership_reference"))+
                    ",\"dispatchedAt\":"+quote(r.getObject("dispatched_at",java.time.OffsetDateTime.class).toInstant().toString())+
                    ",\"postUntil\":"+quote(deadline==null?null:deadline.toInstant().toString())+
                    ",\"action\":"+quote(deadline==null?"INQUIRY_ONLY":"POST_ONCE_IF_VERIFIED")+",\"state\":"+quote(state)+"}");
            }
        }
    }
    private Reply settlementProof(String actor,UUID transfer)throws SQLException{
        try(var c=source.getConnection()){
            com.elepay.ipn.kernel.SigningDomain.current().requireDatabase(c);
            var proof=com.elepay.ipn.proof.SettlementProofs.load(c,actor,transfer);
            if(proof==null)return new Reply(404,"{\"error\":\"proof_unavailable\"}");
            return new Reply(200,"{\"transferId\":"+quote(transfer.toString())+",\"proofBase64\":"+quote(java.util.Base64.getEncoder().encodeToString(proof.encode()))+"}");
        }
    }
    private Reply status(String actor,UUID id)throws SQLException{
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT * FROM gateway_status(?,?)")){
            p.setQueryTimeout(com.elepay.ipn.kernel.Settings.queryTimeoutSeconds());p.setString(1,actor);p.setObject(2,id);
            try(var r=p.executeQuery()){
                r.next();
                if(!r.getBoolean("admitted"))return missing();
                String status=r.getString("status"),error=r.getString("error_code");
                if(status==null&&error==null)return new Reply(202,"{\"processing\":\"QUEUED\"}");
                UUID transfer=r.getObject("uetr",UUID.class);
                return new Reply(200,"{\"processing\":\"COMPLETE\",\"transferId\":"+quote(transfer==null?null:transfer.toString())
                    +",\"status\":"+quote(status)+",\"error\":"+quote(error)+"}",transfer);
            }
        }
    }
    private Reply events(String actor,long cursor)throws SQLException{
        var out=new StringBuilder("{\"events\":[");long next=cursor;boolean first=true;
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT * FROM gateway_events(?,?)")){
            p.setQueryTimeout(com.elepay.ipn.kernel.Settings.queryTimeoutSeconds());p.setString(1,actor);p.setLong(2,cursor);
            try(var r=p.executeQuery()){
                while(r.next()){
                    if(!first)out.append(',');first=false;next=r.getLong("sequence");
                    out.append("{\"sequence\":").append(next).append(",\"transferId\":").append(quote(r.getString("transfer")))
                        .append(",\"kind\":").append(quote(r.getString("kind"))).append(",\"sender\":").append(quote(r.getString("sender")))
                        .append(",\"receiver\":").append(quote(r.getString("receiver"))).append(",\"amount\":").append(quote(r.getBigDecimal("amount").toPlainString()))
                        .append(",\"currency\":").append(quote(Settings.settlementCurrency())).append('}');
                }
            }
        }
        return new Reply(200,out.append("],\"nextCursor\":").append(next).append('}').toString());
    }
    private Reply delivery(String actor,UUID transfer)throws SQLException{
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT * FROM gateway_delivery(?,?)")){
            p.setQueryTimeout(com.elepay.ipn.kernel.Settings.queryTimeoutSeconds());p.setString(1,actor);p.setObject(2,transfer);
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
            p.setQueryTimeout(com.elepay.ipn.kernel.Settings.queryTimeoutSeconds());p.setString(1,actor);p.setString(2,target);
            try(var r=p.executeQuery()){r.next();return new Reply(200,"{\"participant\":"+quote(target)+",\"available\":"+r.getBoolean(1)+"}");}
        }
    }
    private Reply copStatus(String actor,UUID request)throws SQLException{
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT * FROM gateway_cop_status(?,?)")){
            p.setQueryTimeout(com.elepay.ipn.kernel.Settings.queryTimeoutSeconds());p.setString(1,actor);p.setObject(2,request);
            try(var r=p.executeQuery()){
                if(!r.next())return missing();
                String outcome=r.getString("outcome");
                var answered=r.getObject("answered_at",java.time.OffsetDateTime.class);
                return new Reply(("PENDING".equals(outcome)||"QUEUED".equals(outcome))?202:200,"{\"outcome\":"+quote(outcome)+",\"name\":"+quote(r.getString("name"))
                    +",\"recipient\":"+quote(r.getString("recipient"))+",\"institution\":"+quote(r.getString("institution"))
                    +",\"institutionType\":"+quote(r.getString("institution_type"))
                    +",\"answeredAt\":"+quote(answered==null?null:answered.toInstant().toString())+"}");
            }
        }
    }
    /** The banks and wallets this participant's customers can pay, for the "choose receiving bank/wallet" screen. */
    private Reply participantList(String actor)throws SQLException{
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT * FROM gateway_participant_list(?)")){
            p.setQueryTimeout(com.elepay.ipn.kernel.Settings.queryTimeoutSeconds());p.setString(1,actor);
            try(var r=p.executeQuery()){
                var out=new StringBuilder("{\"participants\":[");boolean first=true;
                while(r.next()){
                    if(!first)out.append(',');first=false;
                    out.append("{\"id\":").append(quote(r.getString("id")))
                        .append(",\"name\":").append(quote(r.getString("display_name")))
                        .append(",\"type\":").append(quote(r.getString("institution_type"))).append('}');
                }
                return new Reply(200,out.append("]}").toString());
            }
        }
    }
    private Reply copPending(String actor)throws SQLException{
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT * FROM gateway_cop_pending(?)")){
            p.setQueryTimeout(com.elepay.ipn.kernel.Settings.queryTimeoutSeconds());p.setString(1,actor);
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
            p.setQueryTimeout(com.elepay.ipn.kernel.Settings.queryTimeoutSeconds());p.setString(1,actor);p.setObject(2,id);
            try(var r=p.executeQuery()){
                if(!r.next()||r.getString(1)==null)return missing();
                String state=r.getString(1);
                return new Reply("QUEUED".equals(state)?202:200,"{\"processing\":"+quote(state)+"}");
            }
        }
    }
    /** Low-liquidity alerts for the caller's own position (V066), oldest first from the cursor. */
    private Reply liquidityAlerts(String actor,long cursor)throws SQLException{
        var out=new StringBuilder("{\"alerts\":[");long next=cursor;boolean first=true;
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT * FROM gateway_liquidity_alerts(?,?)")){
            p.setQueryTimeout(com.elepay.ipn.kernel.Settings.queryTimeoutSeconds());p.setString(1,actor);p.setLong(2,cursor);
            try(var r=p.executeQuery()){
                while(r.next()){
                    if(!first)out.append(',');first=false;next=r.getLong("sequence");
                    out.append("{\"sequence\":").append(next).append(",\"kind\":").append(quote(r.getString("kind")))
                        .append(",\"available\":").append(quote(r.getBigDecimal("available").toPlainString()))
                        .append(",\"floor\":").append(quote(r.getBigDecimal("floor").toPlainString()))
                        .append(",\"currency\":").append(quote(Settings.settlementCurrency())).append(",\"raisedAt\":").append(quote(r.getObject("raised_at",java.time.OffsetDateTime.class).toInstant().toString())).append("}");
                }
            }
        }
        return new Reply(200,out.append("],\"nextCursor\":").append(next).append('}').toString());
    }
    private Reply customerAlerts(String actor,long cursor)throws SQLException{
        var out=new StringBuilder("{\"alerts\":[");long next=cursor;boolean first=true;
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT * FROM gateway_customer_alerts(?,?)")){
            p.setQueryTimeout(com.elepay.ipn.kernel.Settings.queryTimeoutSeconds());p.setString(1,actor);p.setLong(2,cursor);
            try(var r=p.executeQuery()){
                while(r.next()){
                    if(!first)out.append(',');first=false;next=r.getLong("sequence");
                    out.append("{\"sequence\":").append(next).append(",\"transferId\":").append(quote(r.getString("transfer")))
                        .append(",\"reason\":").append(quote(r.getString("reason")))
                        .append(",\"amount\":").append(quote(r.getBigDecimal("amount").toPlainString()))
                        .append(",\"currency\":").append(quote(Settings.settlementCurrency())).append(",\"action\":\"BANK_REVIEW\",\"reviewState\":").append(quote(r.getString("review_state"))).append(",\"paymentDigest\":").append(quote(r.getString("payment_digest"))).append("}");
                }
            }
        }
        return new Reply(200,out.append("],\"nextCursor\":").append(next).append('}').toString());
    }
    private Reply finality(String actor,UUID transfer)throws SQLException{
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT * FROM gateway_finality(?,?)")){
            p.setQueryTimeout(com.elepay.ipn.kernel.Settings.queryTimeoutSeconds());p.setString(1,actor);p.setObject(2,transfer);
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
            p.setQueryTimeout(com.elepay.ipn.kernel.Settings.queryTimeoutSeconds());p.setString(1,actor);
            try(var r=p.executeQuery()){
                if(!r.next())return missing();
                return new Reply(200,"{\"currency\":"+quote(Settings.settlementCurrency())+",\"available\":"+quote(r.getBigDecimal("available").toPlainString())
                    +",\"reserved\":"+quote(r.getBigDecimal("reserved").toPlainString())+",\"lowLiquidity\":"+r.getBoolean("low")
                    +",\"openTransfers\":"+r.getLong("open_transfers")+",\"oldestPending\":"+quote(r.getString("oldest_pending"))+"}");
            }
        }
    }
    /** Live predictive liquidity forecast for the caller's own position (V104). */
    private Reply liquidityForecast(String actor)throws SQLException{
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT * FROM gateway_liquidity_forecast(?)")){
            p.setQueryTimeout(com.elepay.ipn.kernel.Settings.queryTimeoutSeconds());p.setString(1,actor);
            try(var r=p.executeQuery()){
                if(!r.next())return missing();
                long runway=r.getLong("projected_runway_seconds");
                String runwayJson=r.wasNull()?"null":Long.toString(runway);
                return new Reply(200,"{\"currency\":"+quote(Settings.settlementCurrency())
                    +",\"severity\":"+quote(r.getString("severity"))
                    +",\"available\":"+quote(r.getBigDecimal("available").toPlainString())
                    +",\"reserved\":"+quote(r.getBigDecimal("reserved").toPlainString())
                    +",\"opening\":"+quote(r.getBigDecimal("opening").toPlainString())
                    +",\"floor\":"+quote(r.getBigDecimal("floor_value").toPlainString())
                    +",\"netOutflowPerMinute\":"+quote(r.getBigDecimal("net_outflow_per_minute").toPlainString())
                    +",\"projectedRunwaySeconds\":"+runwayJson
                    +",\"recommendedTopup\":"+quote(r.getBigDecimal("recommended_topup").toPlainString())
                    +",\"burnWindowSeconds\":"+r.getInt("burn_window_seconds")
                    +",\"measuredAt\":"+quote(r.getObject("measured_at",java.time.OffsetDateTime.class).toInstant().toString())+"}");
            }
        }
    }
    /** Party-scoped dispute case retrieval (V105). */
    private Reply disputeGet(String actor,UUID uetr)throws SQLException{
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT * FROM gateway_dispute_get(?,?)")){
            p.setQueryTimeout(Settings.queryTimeoutSeconds());p.setString(1,actor);p.setObject(2,uetr);
            try(var r=p.executeQuery()){
                if(!r.next())return missing();
                var escAt=r.getObject("escalated_at",java.time.OffsetDateTime.class);
                return new Reply(200,"{\"originalUetr\":"+quote(r.getString("original_uetr"))
                    +",\"requester\":"+quote(r.getString("requester"))
                    +",\"recipient\":"+quote(r.getString("recipient"))
                    +",\"reason\":"+quote(r.getString("reason"))
                    +",\"kind\":"+quote(r.getString("kind"))
                    +",\"originalState\":"+quote(r.getString("original_state"))
                    +",\"currentState\":"+quote(r.getString("current_state"))
                    +",\"caseOutcome\":"+quote(r.getString("case_outcome"))
                    +",\"resolutionReason\":"+quote(r.getString("resolution_reason"))
                    +",\"openedAt\":"+quote(r.getObject("opened_at",java.time.OffsetDateTime.class).toInstant().toString())
                    +",\"responseDeadlineAt\":"+quote(r.getObject("response_deadline_at",java.time.OffsetDateTime.class).toInstant().toString())
                    +",\"escalatedAt\":"+quote(escAt==null?null:escAt.toInstant().toString())
                    +",\"escalationReason\":"+quote(r.getString("escalation_reason"))
                    +",\"returnedAmount\":"+quote(r.getBigDecimal("returned_amount").toPlainString())
                    +",\"evidenceCount\":"+r.getLong("evidence_count")+"}",uetr);
            }
        }
    }
    private Reply disputeList(String actor,java.time.OffsetDateTime after)throws SQLException{
        var out=new StringBuilder("{\"disputes\":[");String nextCursor=after==null?"0":after.toInstant().toString();boolean first=true;
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT * FROM gateway_dispute_list(?,?)")){
            p.setQueryTimeout(Settings.queryTimeoutSeconds());p.setString(1,actor);p.setObject(2,after);
            try(var r=p.executeQuery()){
                while(r.next()){
                    if(!first)out.append(',');first=false;
                    String opened=r.getObject("opened_at",java.time.OffsetDateTime.class).toInstant().toString();
                    nextCursor=opened;
                    var escAt=r.getObject("escalated_at",java.time.OffsetDateTime.class);
                    out.append("{\"originalUetr\":").append(quote(r.getString("original_uetr")))
                        .append(",\"requester\":").append(quote(r.getString("requester")))
                        .append(",\"recipient\":").append(quote(r.getString("recipient")))
                        .append(",\"reason\":").append(quote(r.getString("reason")))
                        .append(",\"kind\":").append(quote(r.getString("kind")))
                        .append(",\"caseOutcome\":").append(quote(r.getString("case_outcome")))
                        .append(",\"openedAt\":").append(quote(opened))
                        .append(",\"responseDeadlineAt\":").append(quote(r.getObject("response_deadline_at",java.time.OffsetDateTime.class).toInstant().toString()))
                        .append(",\"escalatedAt\":").append(quote(escAt==null?null:escAt.toInstant().toString()))
                        .append(",\"escalationReason\":").append(quote(r.getString("escalation_reason")))
                        .append(",\"evidenceCount\":").append(r.getLong("evidence_count")).append('}');
                }
            }
        }
        return new Reply(200,out.append("],\"nextCursor\":").append(quote(nextCursor)).append('}').toString());
    }
    private Reply disputeEvidenceSubmit(String actor,UUID uetr,String type,String sha256,String note)throws SQLException{
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT gateway_dispute_evidence_submit(?,?,?,?,?)")){
            p.setQueryTimeout(Settings.queryTimeoutSeconds());p.setString(1,actor);p.setObject(2,uetr);
            p.setString(3,type);p.setString(4,sha256);p.setString(5,note);
            try(var r=p.executeQuery()){r.next();return new Reply(201,"{\"originalUetr\":"+quote(uetr.toString())+",\"sequence\":"+r.getLong(1)+"}",uetr);}
        }catch(SQLException e){
            if("P0002".equals(e.getSQLState()))return missing();
            if("23514".equals(e.getSQLState()))return new Reply(409,"{\"error\":\"dispute_already_resolved\"}",uetr);
            if("P0001".equals(e.getSQLState()))return new Reply(429,"{\"error\":\"evidence_limit_reached\"}",uetr);
            throw e;
        }
    }
    private Reply disputeEvidenceList(String actor,UUID uetr)throws SQLException{
        var out=new StringBuilder("{\"evidence\":[");boolean first=true;
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT * FROM gateway_dispute_evidence_list(?,?)")){
            p.setQueryTimeout(Settings.queryTimeoutSeconds());p.setString(1,actor);p.setObject(2,uetr);
            try(var r=p.executeQuery()){
                while(r.next()){
                    if(!first)out.append(',');first=false;
                    out.append("{\"sequence\":").append(r.getLong("sequence"))
                        .append(",\"submittedBy\":").append(quote(r.getString("submitted_by")))
                        .append(",\"evidenceType\":").append(quote(r.getString("evidence_type")))
                        .append(",\"contentSha256\":").append(quote(r.getString("content_sha256")))
                        .append(",\"referenceNote\":").append(quote(r.getString("reference_note")))
                        .append(",\"submittedAt\":").append(quote(r.getObject("submitted_at",java.time.OffsetDateTime.class).toInstant().toString())).append('}');
                }
            }
        }catch(SQLException e){
            if("P0002".equals(e.getSQLState()))return missing();
            throw e;
        }
        return new Reply(200,out.append("]}").toString(),uetr);
    }
    private Reply disputeEscalate(String actor,UUID uetr,String reason)throws SQLException{
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT * FROM gateway_dispute_escalate(?,?,?)")){
            p.setQueryTimeout(Settings.queryTimeoutSeconds());p.setString(1,actor);p.setObject(2,uetr);p.setString(3,reason);
            try(var r=p.executeQuery()){
                r.next();
                return new Reply(200,"{\"originalUetr\":"+quote(uetr.toString())
                    +",\"escalatedAt\":"+quote(r.getObject("escalated_at",java.time.OffsetDateTime.class).toInstant().toString())
                    +",\"reason\":"+quote(r.getString("escalation_reason"))+"}",uetr);
            }
        }catch(SQLException e){
            if("P0002".equals(e.getSQLState()))return missing();
            if("23514".equals(e.getSQLState()))return new Reply(409,"{\"error\":\"dispute_already_resolved\"}",uetr);
            throw e;
        }
    }
    /** Interbank fraud mark submission, retraction, dispute, and privacy-preserving query (V106/V111). */
    private Reply fraudMarkSubmit(String actor,String target,String account,String typology,String evidenceSha,UUID uetr,String targetInst)throws SQLException{
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT * FROM gateway_fraud_mark_submit(?,?,?,?,?,?,?)")){
            p.setQueryTimeout(Settings.queryTimeoutSeconds());p.setString(1,actor);p.setString(2,target);
            p.setString(3,account);p.setString(4,typology);p.setString(5,evidenceSha);p.setObject(6,uetr);p.setString(7,targetInst);
            try(var r=p.executeQuery()){
                r.next();
                return new Reply(201,"{\"markId\":"+quote(r.getString("mark_id"))
                    +",\"expiresAt\":"+quote(r.getObject("expires_at",java.time.OffsetDateTime.class).toInstant().toString())+"}");
            }
        }catch(SQLException e){
            if("P0001".equals(e.getSQLState()))return new Reply(429,"{\"error\":\"rate_limit_exceeded\"}");
            if("42501".equals(e.getSQLState()))return new Reply(403,"{\"error\":\"forbidden\"}");
            if("23505".equals(e.getSQLState()))return new Reply(409,"{\"error\":\"duplicate_active_mark\"}");
            throw e;
        }
    }
    private Reply fraudMarkRetract(String actor,UUID markId,String reason)throws SQLException{
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT * FROM gateway_fraud_mark_retract(?,?,?)")){
            p.setQueryTimeout(Settings.queryTimeoutSeconds());p.setString(1,actor);p.setObject(2,markId);p.setString(3,reason);
            try(var r=p.executeQuery()){
                r.next();
                return new Reply(200,"{\"markId\":"+quote(markId.toString())
                    +",\"retractedAt\":"+quote(r.getObject("retracted_at",java.time.OffsetDateTime.class).toInstant().toString())
                    +",\"reason\":"+quote(r.getString("retraction_reason"))+"}");
            }
        }catch(SQLException e){
            if("P0002".equals(e.getSQLState()))return missing();
            throw e;
        }
    }
    private Reply fraudMarkDispute(String actor,UUID markId)throws SQLException{
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT gateway_fraud_mark_dispute(?,?)")){
            p.setQueryTimeout(Settings.queryTimeoutSeconds());p.setString(1,actor);p.setObject(2,markId);
            try(var r=p.executeQuery()){
                r.next();
                return new Reply(200,"{\"markId\":"+quote(markId.toString())
                    +",\"disputedAt\":"+quote(r.getObject(1,java.time.OffsetDateTime.class).toInstant().toString())+"}");
            }
        }catch(SQLException e){
            if("P0002".equals(e.getSQLState()))return missing();
            throw e;
        }
    }
    private Reply fraudMarkQuery(String actor,String target,String account,String targetInst)throws SQLException{
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT * FROM gateway_fraud_mark_query(?,?,?,?)")){
            p.setQueryTimeout(Settings.queryTimeoutSeconds());p.setString(1,actor);p.setString(2,target);p.setString(3,account);p.setString(4,targetInst);
            try(var r=p.executeQuery()){
                r.next();
                var arr=r.getArray("typologies");
                String[] typos=arr==null?new String[0]:(String[])arr.getArray();
                var tJson=new StringBuilder("[");
                for(int i=0;i<typos.length;i++){if(i>0)tJson.append(',');tJson.append(quote(typos[i]));}
                tJson.append(']');
                var latest=r.getObject("latest_reported_at",java.time.OffsetDateTime.class);
                return new Reply(200,"{\"riskTier\":"+quote(r.getString("risk_tier"))
                    +",\"distinctReporters\":"+r.getInt("distinct_reporters")
                    +",\"typologies\":"+tJson
                    +",\"hasFradRecall\":"+r.getBoolean("has_frad_recall")
                    +",\"latestReportedAt\":"+quote(latest==null?null:latest.toInstant().toString())+"}");
            }
        }catch(SQLException e){
            if("P0001".equals(e.getSQLState()))return new Reply(429,"{\"error\":\"rate_limit_exceeded\"}");
            throw e;
        }
    }
    /** Direct-sponsor management of its own indirect institutions (V107). */
    private Reply sponsorIndirectList(String actor)throws SQLException{
        var out=new StringBuilder("{\"indirects\":[");boolean first=true;
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT * FROM gateway_sponsor_indirect_list(?)")){
            p.setQueryTimeout(Settings.queryTimeoutSeconds());p.setString(1,actor);
            try(var r=p.executeQuery()){
                while(r.next()){
                    if(!first)out.append(',');first=false;
                    var since=r.getObject("since",java.time.LocalDate.class);
                    var until=r.getObject("until",java.time.LocalDate.class);
                    out.append("{\"indirectId\":").append(quote(r.getString("indirect_id")))
                        .append(",\"status\":").append(quote(r.getString("status")))
                        .append(",\"displayName\":").append(quote(r.getString("display_name")))
                        .append(",\"institutionType\":").append(quote(r.getString("institution_type")))
                        .append(",\"perTransferLimit\":").append(quote(r.getBigDecimal("per_transfer_limit").toPlainString()))
                        .append(",\"dailyLimit\":").append(quote(r.getBigDecimal("daily_limit").toPlainString()))
                        .append(",\"version\":").append(r.getLong("version"))
                        .append(",\"since\":").append(quote(since==null?null:since.toString()))
                        .append(",\"until\":").append(quote(until==null?null:until.toString()))
                        .append(",\"todayAdmitted\":").append(quote(r.getBigDecimal("today_admitted").toPlainString()))
                        .append('}');
                }
            }
        }
        return new Reply(200,out.append("]}").toString());
    }
    private Reply sponsorIndirectStatus(String actor,String indirectId,String status)throws SQLException{
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT gateway_sponsor_set_indirect_status(?,?,?)")){
            p.setQueryTimeout(Settings.queryTimeoutSeconds());p.setString(1,actor);p.setString(2,indirectId);p.setString(3,status);
            try(var r=p.executeQuery()){
                r.next();
                return new Reply(200,"{\"indirectId\":"+quote(indirectId)+",\"status\":"+quote(status)+",\"version\":"+r.getLong(1)+"}");
            }
        }catch(SQLException e){
            if("P0002".equals(e.getSQLState()))return missing();
            if("23514".equals(e.getSQLState()))return new Reply(409,"{\"error\":\"sponsorship_ended\"}");
            throw e;
        }
    }
    private Reply sponsorIndirectLimits(String actor,String indirectId,java.math.BigDecimal perTransfer,java.math.BigDecimal daily)throws SQLException{
        try(var c=source.getConnection();var p=c.prepareStatement("SELECT gateway_sponsor_set_indirect_limits(?,?,?,?)")){
            p.setQueryTimeout(Settings.queryTimeoutSeconds());p.setString(1,actor);p.setString(2,indirectId);
            p.setBigDecimal(3,perTransfer);p.setBigDecimal(4,daily);
            try(var r=p.executeQuery()){
                r.next();
                return new Reply(200,"{\"indirectId\":"+quote(indirectId)
                    +",\"perTransferLimit\":"+quote(perTransfer.toPlainString())
                    +",\"dailyLimit\":"+quote(daily.toPlainString())
                    +",\"version\":"+r.getLong(1)+"}");
            }
        }catch(SQLException e){
            if("P0002".equals(e.getSQLState()))return missing();
            if("22023".equals(e.getSQLState()))return new Reply(400,"{\"error\":\"invalid_indirect_limits\"}");
            if("23514".equals(e.getSQLState()))return new Reply(409,"{\"error\":\"indirect_limit_or_status_refused\"}");
            throw e;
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
