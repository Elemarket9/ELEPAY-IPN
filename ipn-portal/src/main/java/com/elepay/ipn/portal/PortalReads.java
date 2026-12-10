package com.elepay.ipn.portal;

import com.elepay.ipn.proof.*;

import com.elepay.ipn.kernel.ParticipantProtocol;
import com.elepay.ipn.kernel.Settings;
import java.nio.charset.StandardCharsets;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.util.Base64;
import java.util.Objects;
import java.util.UUID;

/**
 * Bank-side integration helper, not an HTTP server, authentication service, or signing authority.
 * The institution authorizes each staff request and binds the transport to that institution BEFORE calling.
 * Keep the participant signer in the existing trusted bank process, outside any browser-facing process.
 */
public final class PortalReads {
    public enum Read {
        LIQUIDITY("liquidity",ParticipantClient.Operation.LIQUIDITY,"ipn.liquidity",false),
        EVENTS("events",ParticipantClient.Operation.EVENTS,"ipn.events",true),
        RISK("risk",ParticipantClient.Operation.RISK_ALERTS,"ipn.customer.alerts",true),
        LIQUIDITY_ALERTS("liquidityAlerts",ParticipantClient.Operation.LIQUIDITY_ALERTS,"ipn.liquidity.alerts",true),
        DIRECTORY("directory",ParticipantClient.Operation.DIRECTORY,"ipn.directory.list",false);
        private final String section,protocol;
        private final ParticipantClient.Operation operation;
        private final boolean paged;
        Read(String section,ParticipantClient.Operation operation,String protocol,boolean paged){
            this.section=section;this.operation=operation;this.protocol=protocol;this.paged=paged;
        }
    }
    /**
     * Implement inside the institution's trusted connector. Return only results authenticated by
     * ParticipantClient.send, with its current participant-specific response trust metadata.
     * The connector must independently restrict this entry point to these exact read operations.
     */
    @FunctionalInterface public interface VerifiedReadTransport {
        ParticipantClient.VerifiedResponse read(ParticipantClient.Operation operation,byte[] body)
            throws IOException,InterruptedException,GeneralSecurityException;
    }
    public enum Inquiry {
        REQUEST("request",ParticipantClient.Operation.STATUS,"ipn.status"),
        REVIEW("review",ParticipantClient.Operation.REVIEW_STATUS,"ipn.customer.review.status"),
        FINALITY("finality",ParticipantClient.Operation.FINALITY,"ipn.finality"),
        CLAIM_STATUS("claimStatus",ParticipantClient.Operation.CLAIM_STATUS,"ipn.claim.status"),
        CLAIM_RESULT("claimResult",ParticipantClient.Operation.CLAIM_RESULT,"ipn.claim.result"),
        CLAIM_LOCAL_DISPATCH("claimLocalDispatch",ParticipantClient.Operation.CLAIM_LOCAL_DISPATCH,"ipn.claim.local.dispatch");
        private final String kind,protocol;
        private final ParticipantClient.Operation operation;
        Inquiry(String kind,ParticipantClient.Operation operation,String protocol){
            this.kind=kind;this.operation=operation;this.protocol=protocol;
        }
    }
    private final VerifiedReadTransport transport;
    private final Clock clock;
    public PortalReads(VerifiedReadTransport transport,Clock clock){
        this.transport=Objects.requireNonNull(transport);this.clock=Objects.requireNonNull(clock);
    }
    /**
     * Use within the already-authorized institution connector, never in a browser-facing signer service.
     * Each allowed read receives a fresh transport UUID; no financial instruction is submitted or retried.
     */
    public static PortalReads forClient(ParticipantClient client,Clock clock){
        Objects.requireNonNull(client);
        return new PortalReads((operation,body)->client.send(client.prepare(operation,body)),clock);
    }
    /**
     * scope is an opaque authenticated session identifier provided by the host, never a browser-selected actor.
     * It is not an IPN participant ID or a credential. This helper cannot establish a staff session itself.
     */
    public String section(Read read,String scope,String cursor)
            throws IOException,InterruptedException,GeneralSecurityException{
        Objects.requireNonNull(read);checkScope(scope);
        if(cursor==null)cursor="0";
        if(!read.paged&&!"0".equals(cursor))throw new IllegalArgumentException("section is not paginated");
        byte[] body=cursor.getBytes(StandardCharsets.US_ASCII);
        ParticipantProtocol.validateBody(read.protocol,body);
        var result=transport.read(read.operation,body);
        if(result==null||result.status()!=200)throw new IOException("native read unavailable");
        byte[] verified=result.body();
        if(verified.length==0||verified.length>Settings.getInt(Settings.Key.CLIENT_MAX_REPLY_BYTES))throw new IOException("invalid native read length");
        // Base64 preserves the original JSON bytes and avoids re-parsing signed monetary/cursor values in Java.
        // The browser decodes only a fixed read contract and never receives signing material.
        return "{\"schema\":\"ipn-portal-native-read-v1\",\"scope\":\""+scope+
            "\",\"section\":\""+read.section+"\",\"cursor\":\""+cursor+"\",\"asOf\":\""+clock.instant()+
            "\",\"nativeBodyBase64\":\""+Base64.getEncoder().encodeToString(verified)+"\"}";
    }
    /** Native signed status inquiries. A verified 404 is absence, never a rejection.
     * Finality inquiry reports only that evidence was returned, not that it passed independent verification.
     * Raw finality signatures, proof bytes and keys are deliberately not forwarded to the browser.
     */
    public String inquiry(Inquiry inquiry,String scope,String reference)
            throws IOException,InterruptedException,GeneralSecurityException{
        Objects.requireNonNull(inquiry);checkScope(scope);checkUuid(reference);
        byte[] body=reference.getBytes(StandardCharsets.US_ASCII);
        ParticipantProtocol.validateBody(inquiry.protocol,body);
        var result=transport.read(inquiry.operation,body);
        if(result==null)throw new IOException("native inquiry unavailable");
        int status=result.status();byte[] verified=result.body();
        if(verified.length==0||verified.length>Settings.getInt(Settings.Key.CLIENT_MAX_REPLY_BYTES))throw new IOException("invalid native inquiry length");
        if(status==404){
            if(!java.util.Arrays.equals(verified,"{\"error\":\"not_found\"}".getBytes(StandardCharsets.UTF_8)))
                throw new IOException("unrecognized native absence");
            return normalized(inquiry,scope,reference,"absent","{}");
        }
        if(status!=200&&(status!=202||inquiry==Inquiry.FINALITY||inquiry==Inquiry.CLAIM_STATUS||inquiry==Inquiry.CLAIM_LOCAL_DISPATCH))throw new IOException("native inquiry unavailable");
        if(inquiry==Inquiry.CLAIM_RESULT)
            return normalized(inquiry,scope,reference,"found",claimResultSummary(verified,reference,status));
        if(inquiry==Inquiry.CLAIM_LOCAL_DISPATCH)
            return normalized(inquiry,scope,reference,"found",localDispatchSummary(verified,reference));
        if(inquiry==Inquiry.FINALITY)
            return normalized(inquiry,scope,reference,"found","{\"evidenceState\":\"Gateway returned evidence\",\"verificationState\":\"Independent verification not performed by this helper\"}");
        return "{\"schema\":\"ipn-portal-native-inquiry-v1\",\"scope\":\""+scope+"\",\"kind\":\""+inquiry.kind+
            "\",\"reference\":\""+reference+"\",\"asOf\":\""+clock.instant()+"\",\"nativeStatus\":"+status+
            ",\"nativeBodyBase64\":\""+Base64.getEncoder().encodeToString(verified)+"\"}";
    }
    /** Strict allowlist projection of the native claim result, BEFORE it crosses the browser boundary.
     * Unknown fields, extra fields, or malformed replies fail closed. Native partner APIs retain full evidence. */
    static String claimResultSummary(byte[] bytes,String expected,int status)throws IOException{
        if(bytes.length>Settings.getInt(Settings.Key.EVIDENCE_MAX_PAYLOAD_BYTES))throw new IOException("claim result too large");
        for(byte b:bytes)if(b<32||b>126)throw new IOException("invalid claim result encoding");
        String json=new String(bytes,StandardCharsets.US_ASCII);
        String id="[0-9a-f-]{36}", time="[0-9TZ:.-]{1,40}", actor="[A-Za-z0-9][A-Za-z0-9_-]{0,31}";
        String prefix="{\"processing\":\"QUEUED\",\"requestId\":\""+expected+"\"}";
        if(status==202){
            if(!prefix.equals(json))throw new IOException("queued claim result mismatch");
            return prefix;
        }
        if(status!=200)throw new IOException("invalid claim result status");
        var outer=java.util.regex.Pattern.compile("\\{\"processing\":\"COMPLETE\",\"requestId\":\"("+id+")\",\"operation\":\"(ipn\\.claim\\.(?:lookup|redeem|credit\\.submit))\",\"outcome\":\"(COMPLETED|REJECTED)\",\"error\":(null|\"[a-z_]{1,40}\"),\"result\":(.*)\\}").matcher(json);
        if(!outer.matches()||!expected.equals(outer.group(1)))throw new IOException("claim result correlation mismatch");
        String op=outer.group(2),outcome=outer.group(3),error=outer.group(4),result=outer.group(5);
        String summary;
        try{
            if("REJECTED".equals(outcome)){
                if(!"null".equals(result)||!error.matches("\"(?:evidence_rejected|evidence_expired|malformed|conflict|claim_busy|unavailable|not_permitted|rejected|signature_invalid|operation_mismatch)\""))
                    throw new IOException("invalid claim rejection");
                summary="null";
            }else{
                if(!"null".equals(error))throw new IOException("invalid completed claim result");
                if("ipn.claim.lookup".equals(op)){
                    var page=java.util.regex.Pattern.compile("\\{\"lookupId\":\"("+id+")\",\"claims\":\\[(.*)\\],\"nextAfter\":(null|\""+id+"\")\\}").matcher(result);
                    if(!page.matches())throw new IOException("invalid discovery page");
                    checkUuid(page.group(1));
                    String rows=page.group(2),cursor=page.group(3);
                    String currency=Settings.settlementCurrency();
                    int maxPage=Settings.getInt(Settings.Key.EVENT_PAGE_LIMIT);
                    var row=java.util.regex.Pattern.compile("\\{\"claimId\":\"("+id+")\",\"platform\":\"("+actor+")\",\"amount\":\"([0-9]{1,16}\\.[0-9]{4})\",\"currency\":\""+currency+"\",\"purpose\":\"(REMITTANCE|CREATOR_EARNINGS|FREELANCER_EARNINGS|SALARY|MERCHANT_SETTLEMENT|GOVERNMENT_DISBURSEMENT|OTHER_APPROVED_PAYOUT)\",\"expiresAt\":\"("+time+")\",\"intentDigest\":\"[0-9a-f]{64}\"\\}");
                    var seen=new java.util.HashSet<String>();var out=new StringBuilder("{\"lookupId\":\"").append(page.group(1)).append("\",\"claims\":[");
                    String last=null;int pos=0;
                    while(pos<rows.length()){
                        var m=row.matcher(rows).region(pos,rows.length());
                        if(!m.lookingAt())throw new IOException("invalid discovery row");
                        last=m.group(1);checkUuid(last);
                        if(!seen.add(last)||seen.size()>maxPage)throw new IOException("invalid discovery count");
                        com.elepay.ipn.kernel.Money.parse(m.group(3));java.time.Instant.parse(m.group(5));
                        if(seen.size()>1)out.append(',');
                        out.append("{\"claimId\":\"").append(last).append("\",\"platform\":\"").append(m.group(2))
                            .append("\",\"amount\":\"").append(m.group(3)).append("\",\"currency\":\"").append(currency).append("\",\"purpose\":\"").append(m.group(4))
                            .append("\",\"expiresAt\":\"").append(m.group(5)).append("\"}");
                        pos=m.end();if(pos<rows.length()){if(rows.charAt(pos++)!=','||pos==rows.length())throw new IOException("invalid discovery separator");}
                    }
                    if(!"null".equals(cursor)&&!cursor.equals("\""+last+"\""))throw new IOException("invalid discovery cursor");
                    summary=out.append("],\"nextAfter\":").append(cursor).append('}').toString();
                }else{
                    String fields="ipn.claim.redeem".equals(op)
                        ? "\\{\"claimId\":\"("+id+")\",\"attemptId\":\"("+id+")\",\"state\":\"AUTHORIZED_NOT_PAID\",\"usableUntil\":\"("+time+")\"\\}"
                        : "\\{\"claimId\":\"("+id+")\",\"attemptId\":\"("+id+")\",(?:\"evidence\":\"("+id+")\",\"state\":\"(?:BENEFICIARY_CREDIT_ATTESTED|LOCAL_CREDIT_ATTESTED)\"|\"closure\":\"("+id+")\",\"state\":\"LOCAL_NONCREDIT_ATTESTED\")\\}";
                    var m=java.util.regex.Pattern.compile(fields).matcher(result);
                    if(!m.matches())throw new IOException("invalid claim receipt");
                    checkUuid(m.group(1));checkUuid(m.group(2));
                    if("ipn.claim.redeem".equals(op))java.time.Instant.parse(m.group(3));
                    else checkUuid(m.group(3)!=null?m.group(3):m.group(4));
                    summary=result; // exact safe allowlist above, no additional properties
                }
            }
        }catch(RuntimeException invalid){throw new IOException("invalid claim result fields");}
        return "{\"processing\":\"COMPLETE\",\"requestId\":\""+expected+"\",\"operation\":\""+op+"\",\"outcome\":\""+outcome+"\",\"error\":"+error+",\"result\":"+summary+"}";
    }
    /** Native reply has a fixed JSON contract. Redact proof references and protected digests before returning to staff browsers. */
    static String localDispatchSummary(byte[] verified,String expected)throws IOException{
        if(verified.length>4096)throw new IOException("invalid local dispatch length");
        String currency=Settings.settlementCurrency();
        String id="[0-9a-f-]{36}", instant="[0-9TZ:.-]{1,40}";
        String pattern="\\{\"claimId\":\"("+id+")\",\"attemptId\":\"("+id+")\",\"receiver\":\"([A-Za-z0-9][A-Za-z0-9_-]{0,31})\","+
            "\"amount\":\"([0-9]{1,16}\\.[0-9]{4})\",\"currency\":\""+currency+"\",\"intentDigest\":\"[0-9a-f]{64}\",\"accountDigest\":\"[0-9a-f]{64}\","+
            "\"identityReference\":\""+id+"\",\"ownershipReference\":\""+id+"\",\"dispatchedAt\":\"("+instant+")\","+
            "\"postUntil\":(null|\""+instant+"\"),\"action\":\"(INQUIRY_ONLY|POST_ONCE_IF_VERIFIED)\",\"state\":\"(LOCAL_PENDING|LOCAL_CREDIT_ATTESTED|LOCAL_COMPLETED|LOCAL_NONCREDIT_ATTESTED)\"\\}";
        var m=java.util.regex.Pattern.compile(pattern).matcher(new String(verified,StandardCharsets.US_ASCII));
        if(!m.matches())throw new IOException("invalid local dispatch contract");
        try{
            checkUuid(m.group(1));checkUuid(m.group(2));
            if(!expected.equals(m.group(2)))throw new IOException("local dispatch correlation mismatch");
            com.elepay.ipn.kernel.Money.parse(m.group(4));
            var dispatched=java.time.Instant.parse(m.group(5));
            boolean deadline=!"null".equals(m.group(6));
            if(deadline!=m.group(7).equals("POST_ONCE_IF_VERIFIED")||
                (deadline&&(!m.group(8).equals("LOCAL_PENDING")||!java.time.Instant.parse(m.group(6).substring(1,m.group(6).length()-1)).isAfter(dispatched))))
                throw new IOException("invalid local dispatch state");
            return "{\"claimId\":\""+m.group(1)+"\",\"attemptId\":\""+m.group(2)+"\",\"receiver\":\""+m.group(3)+
                "\",\"amount\":\""+m.group(4)+"\",\"currency\":\""+currency+"\",\"dispatchedAt\":\""+m.group(5)+
                "\",\"postUntil\":"+m.group(6)+",\"action\":\""+m.group(7)+"\",\"state\":\""+m.group(8)+"\"}";
        }catch(RuntimeException invalid){throw new IOException("invalid local dispatch evidence");}
    }
    private String normalized(Inquiry inquiry,String scope,String reference,String outcome,String data){
        return "{\"schema\":\"ipn-portal-inquiry-v1\",\"scope\":\""+scope+"\",\"kind\":\""+inquiry.kind+
            "\",\"reference\":\""+reference+"\",\"asOf\":\""+clock.instant()+"\",\"outcome\":\""+outcome+"\",\"data\":"+data+"}";
    }
    private static void checkUuid(String value){
        if(value==null||!UUID.fromString(value).toString().equals(value))throw new IllegalArgumentException("canonical UUID required");
    }
    private static void checkScope(String scope){
        // Canonical UUID is safe to serialize without user-controlled JSON escaping.
        checkUuid(scope);
    }
}
