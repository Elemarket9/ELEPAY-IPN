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
    private final VerifiedReadTransport transport;
    private final Clock clock;
    public PortalReads(VerifiedReadTransport transport,Clock clock){
        this.transport=Objects.requireNonNull(transport);this.clock=Objects.requireNonNull(clock);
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
    private static void checkScope(String scope){
        // Canonical UUID is safe to serialize without user-controlled JSON escaping.
        if(scope==null||!UUID.fromString(scope).toString().equals(scope))throw new IllegalArgumentException("canonical scope UUID required");
    }
}
