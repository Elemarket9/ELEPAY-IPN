package com.elepay.ipn.proof;

import com.elepay.ipn.kernel.ParticipantProtocol;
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
        CLAIM_RESULT("claimResult",ParticipantClient.Operation.CLAIM_RESULT,"ipn.claim.result");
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
        if(verified.length==0||verified.length>1_048_576)throw new IOException("invalid native read length");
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
        if(verified.length==0||verified.length>1_048_576)throw new IOException("invalid native inquiry length");
        if(status==404){
            if(!java.util.Arrays.equals(verified,"{\"error\":\"not_found\"}".getBytes(StandardCharsets.UTF_8)))
                throw new IOException("unrecognized native absence");
            return normalized(inquiry,scope,reference,"absent","{}");
        }
        if(status!=200&&(status!=202||inquiry==Inquiry.FINALITY||inquiry==Inquiry.CLAIM_STATUS))throw new IOException("native inquiry unavailable");
        if(inquiry==Inquiry.FINALITY)
            return normalized(inquiry,scope,reference,"found","{\"evidenceState\":\"Gateway returned evidence\",\"verificationState\":\"Independent verification not performed by this helper\"}");
        return "{\"schema\":\"ipn-portal-native-inquiry-v1\",\"scope\":\""+scope+"\",\"kind\":\""+inquiry.kind+
            "\",\"reference\":\""+reference+"\",\"asOf\":\""+clock.instant()+"\",\"nativeStatus\":"+status+
            ",\"nativeBodyBase64\":\""+Base64.getEncoder().encodeToString(verified)+"\"}";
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
