package com.elepay.ipn.portal;

import com.elepay.ipn.proof.*;

import com.elepay.ipn.kernel.ParticipantProtocol;
import com.elepay.ipn.kernel.Settings;
import java.nio.charset.StandardCharsets;
import java.time.*;
import java.util.*;

/** API metadata and fixed read-only transport diagnostics. Never a signing or payment API for browsers. */
public final class DeveloperIntegration {
    private DeveloperIntegration(){}
    private static String uuid(String s){
        if(!UUID.fromString(s).toString().equals(s))throw new IllegalArgumentException("canonical UUID required");return s;
    }
    private static String id(String s){
        if(s==null||!s.matches("[A-Za-z0-9._-]{1,128}"))throw new IllegalArgumentException("unsupported identifier");return s;
    }
    public static String catalogue(String scope,Instant now){
        uuid(scope);var rows=new StringJoiner(",","[","]");
        for(var op:ParticipantClient.Operation.values()){
            String description=switch(op){
                case CREDIT -> "Exact ISO envelope; authorized credit instruction";
                case DECISION -> "Exact ISO envelope; receiver decision";
                case INQUIRY -> "Exact ISO envelope; payment inquiry";
                case RETURN -> "Exact ISO envelope; return instruction";
                case RECALL -> "Exact ISO envelope; payment recall request (camt.056)";
                case RECALL_RESOLUTION -> "Exact ISO envelope; recall resolution response (camt.029)";
                case RTP -> "Exact ISO envelope; creditor request to pay (pain.013)";
                case RTP_DECISION -> "Exact ISO envelope; payer request-to-pay decision (pain.014)";
                case STATUS -> "Original request UUID; admission receipt, not finality";
                case EVENTS -> "Decimal cursor; own ordered transaction events";
                case DELIVERY -> "Transfer UUID; receiver-only original envelope";
                case DIRECTORY -> "Body 0; routable participant directory";
                case RESOLVE -> "Participant ID; routability inquiry";
                case COP_REQUEST -> "Destination participant and account identifier";
                case COP_PENDING -> "Bounded wait seconds; own pending enquiries";
                case COP_ANSWER -> "Lookup UUID and authorized name response";
                case COP_STATUS -> "Original request UUID; optional wait";
                case LIQUIDITY -> "Body 0; own settlement liquidity";
                case LIQUIDITY_ALERTS -> "Decimal cursor (optional |waitSeconds); own liquidity alerts";
                case LIQUIDITY_FORECAST -> "Body 0; own predictive burn-rate and runway liquidity forecast";
                case FINALITY -> "Transfer UUID; independent evidence verification required";
                case SETTLEMENT_PROOF -> "Transfer UUID; settlement proof, verify independently";
                case RISK_ALERTS -> "Decimal cursor; own customer risk alerts";
                case REVIEW -> "Exact bank review command; dedicated authority required";
                case REVIEW_STATUS -> "Original review request UUID";
                case CLAIM_LOOKUP -> "Signed recipient identity and lookup evidence; admission is queued";
                case CLAIM_REDEEM -> "Signed identity and destination ownership evidence; admission is queued";
                case CLAIM_CREDIT -> "Receiving institution credit evidence; admission is queued";
                case CLAIM_RESULT -> "Original claim submission request UUID; scoped result";
                case CLAIM_LOCAL_DISPATCH -> "Original claim attempt UUID; authorized sponsor only";
                case CLAIM_STATUS -> "Original claim attempt UUID; sponsor or receiving institution only";
                case DISPUTES_LIST -> "Body 0 or ISO-8601 cursor; own recall and dispute cases";
                case DISPUTES_GET -> "Original transfer UETR; party-scoped dispute case and SLA state";
                case DISPUTES_EVIDENCE_SUBMIT -> "Original UETR, type, SHA-256 digest and optional Base64 note; party-scoped";
                case DISPUTES_EVIDENCE_LIST -> "Original transfer UETR; party-scoped evidence log";
                case DISPUTES_ESCALATE -> "Original UETR and escalation reason; escalates unresolved dispute";
                case FRAUD_MARK_SUBMIT -> "Target participant, account ref, typology, evidence SHA-256 and optional UETR; tokenized";
                case FRAUD_MARK_RETRACT -> "Mark UUID and retraction reason; reporting institution only";
                case FRAUD_MARK_DISPUTE -> "Mark UUID; target account-servicing institution disputes mark";
                case FRAUD_MARK_QUERY -> "Target participant and account ref; privacy-preserving aggregated risk tier";
                case SPONSOR_INDIRECT_LIST -> "Body 0; own sponsored indirect institutions and daily usage";
                case SPONSOR_INDIRECT_SUSPEND -> "Indirect institution ID; scoped suspension without suspending sponsor";
                case SPONSOR_INDIRECT_RESUME -> "Indirect institution ID; resumes own suspended indirect institution";
                case SPONSOR_INDIRECT_LIMITS -> "Indirect ID, per-transfer limit and daily limit; updates sub-limits";
            };
            rows.add("{\"method\":\"POST\",\"path\":\""+op.path()+"\",\"operation\":\""+op.code()+"\",\"description\":\""+description+"\"}");
        }
        return "{\"schema\":\"ipn-portal-data-v1\",\"scope\":\""+scope+"\",\"asOf\":\""+now+"\",\"data\":{\"endpoints\":"+rows+"}}";
    }
    public static String connection(String scope,String reference,String participant,String ingressKey,
            PortalReads.VerifiedReadTransport transport,Clock clock)throws Exception{
        uuid(scope);uuid(reference);id(participant);id(ingressKey);
        byte[] body="0".getBytes(StandardCharsets.US_ASCII);
        ParticipantProtocol.validateBody("ipn.directory.list",body);
        // Single fixed native operation. The production caller verifies both response signatures, freshness and correlation.
        var result=transport.read(ParticipantClient.Operation.DIRECTORY,body);
        if(result==null||result.status()!=200||result.body().length==0||result.body().length>Settings.getInt(Settings.Key.CLIENT_MAX_REPLY_BYTES))
            throw new java.io.IOException("verified directory response unavailable");
        return prefix(scope,reference,participant,ingressKey,clock.instant(),"connection")+
            ",\"outcome\":\"VERIFIED_DIRECTORY_RESPONSE\"}";
    }
    public static String credentials(String scope,String reference,String participant,String ingressKey,ParticipantClient.ResponseKey pin,Instant now){
        uuid(scope);uuid(reference);id(participant);id(ingressKey);id(pin.id());
        if(pin.from()==null||pin.until()==null||!pin.from().isBefore(pin.until()))throw new IllegalArgumentException("invalid configured trust interval");
        String state=pin.revoked()?"REVOKED_IN_LOCAL_PIN":now.isBefore(pin.from())?"NOT_YET_VALID":now.isBefore(pin.until())?"VALID_INTERVAL":"EXPIRED";
        return prefix(scope,reference,participant,ingressKey,now,"credentials")+
            ",\"responseKeyId\":\""+pin.id()+"\",\"validFrom\":\""+pin.from()+"\",\"validUntil\":\""+pin.until()+
            "\",\"pinState\":\""+state+"\"}";
    }
    private static String prefix(String scope,String reference,String participant,String key,Instant now,String kind){
        return "{\"schema\":\"ipn-developer-check-v1\",\"scope\":\""+scope+"\",\"reference\":\""+reference+
            "\",\"kind\":\""+kind+"\",\"participant\":\""+participant+"\",\"configuredIngressKey\":\""+key+"\",\"asOf\":\""+now+"\"";
    }
}
