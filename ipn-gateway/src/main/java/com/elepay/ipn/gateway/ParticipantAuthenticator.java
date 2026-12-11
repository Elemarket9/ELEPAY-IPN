package com.elepay.ipn.gateway;

import com.elepay.ipn.kernel.ProtocolLimits;
import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.kernel.HybridVerifier;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.security.spec.X509EncodedKeySpec;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Clock;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.HexFormat;
import java.util.Objects;
import java.util.regex.Pattern;
import javax.sql.DataSource;

/**
 * Internal authentication gate. The transport must already validate the peer
 * certificate chain, intended participant identity, EKU and TLS handshake.
 * Never pass a certificate or fingerprint taken from an HTTP request header.
 */
public final class ParticipantAuthenticator {
    private static final Pattern FINGERPRINT=Pattern.compile("[0-9a-f]{64}");
    private static final java.util.Set<String> ALLOWED_OPERATIONS=java.util.Set.of(
        "pacs.008","pacs.002","pacs.028","pacs.004","camt.056","camt.029","pain.013","pain.014",
        "ipn.status","ipn.events","ipn.delivery","ipn.directory","ipn.directory.list",
        "ipn.cop.request","ipn.cop.pending","ipn.cop.answer","ipn.cop.status",
        "ipn.liquidity","ipn.liquidity.alerts","ipn.liquidity.forecast",
        "ipn.finality","ipn.customer.alerts","ipn.customer.review","ipn.customer.review.status",
        "ipn.settlement.proof",
        "ipn.disputes.list","ipn.disputes.get","ipn.disputes.evidence.submit","ipn.disputes.evidence.list","ipn.disputes.escalate",
        "ipn.fraud.mark.submit","ipn.fraud.mark.retract","ipn.fraud.mark.dispute","ipn.fraud.mark.query",
        "ipn.sponsor.indirect.list","ipn.sponsor.indirect.suspend","ipn.sponsor.indirect.resume","ipn.sponsor.indirect.limits",
        "ipn.claim.local.dispatch","ipn.claim.lookup","ipn.claim.redeem","ipn.claim.credit.submit","ipn.claim.result","ipn.claim.status"
    );
    private enum Claim { NEW, EXISTING, DENIED }
    private final DataSource source;
    private final DebitMandates.Extractor mandates;

    /** The participant's gateway login. Records ISO 20022 debit mandates (pacs.008, pacs.004). */
    public ParticipantAuthenticator(DataSource source) { this(source,DebitMandates.standard()); }

    /** The extractor derives, from the verified signed body, the debit it instructs; the mandate commits
     * atomically with the replay claim and the inbox entry (V034). The clearing runtime cannot record one. */
    public ParticipantAuthenticator(DataSource source,DebitMandates.Extractor mandates) {
        this.source=Objects.requireNonNull(source); this.mandates=Objects.requireNonNull(mandates);
    }

    public boolean authenticate(String verifiedParticipant,X509Certificate verifiedPeer,
                                HybridVerifier.Message message,byte[] pq,byte[] classical)
            throws SQLException {
        return authenticatePeer(verifiedParticipant,verifiedPeer,message,pq,classical,false);
    }
    /** HTTP native retries recover an admission receipt only; no second claim or debit mandate is created. */
    public boolean authenticateForHttp(String verifiedParticipant,X509Certificate verifiedPeer,
                                HybridVerifier.Message message,byte[] pq,byte[] classical)throws SQLException {
        return authenticatePeer(verifiedParticipant,verifiedPeer,message,pq,classical,true);
    }
    private boolean authenticatePeer(String verifiedParticipant,X509Certificate verifiedPeer,
                                HybridVerifier.Message message,byte[] pq,byte[] classical,boolean receiptRetry)throws SQLException {
        if (verifiedPeer==null) return false;
        try {
            String fingerprint=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(verifiedPeer.getEncoded()));
            return authenticateFingerprint(verifiedParticipant,fingerprint,message,pq,classical,receiptRetry);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    /**
     * Pre-check run right after the TLS handshake, before any header or body is read (V049): the peer
     * certificate's SHA-256 fingerprint must be a registered, unrevoked, currently valid certificate of this
     * participant, and the participant must be active. Lock-free; authentication re-checks under row locks.
     */
    public boolean certificateRegistered(String verifiedParticipant,X509Certificate verifiedPeer) throws SQLException {
        if (verifiedPeer==null) return false;
        String fingerprint;
        try { fingerprint=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(verifiedPeer.getEncoded())); }
        catch (GeneralSecurityException e) { return false; }
        try (var c=source.getConnection(); var p=c.prepareStatement("SELECT gateway_certificate_active(?,?)")) {
            p.setQueryTimeout(com.elepay.ipn.kernel.Settings.queryTimeoutSeconds());
            com.elepay.ipn.kernel.SigningDomain.current().requireDatabase(c);
            p.setString(1,verifiedParticipant); p.setString(2,fingerprint);
            try (var r=p.executeQuery()) { return r.next() && r.getBoolean(1); }
        }
    }

    // Package-private transport seam for integration tests with synthetic fingerprints.
    public boolean authenticateTrustedFingerprint(String actor,String cert,HybridVerifier.Message message,
                                           byte[] pq,byte[] classical) throws SQLException {
        return authenticateFingerprint(actor,cert,message,pq,classical,false);
    }
    private boolean authenticateFingerprint(String actor,String cert,HybridVerifier.Message message,
                                           byte[] pq,byte[] classical,boolean receiptRetry)throws SQLException {
        if (message==null || !ALLOWED_OPERATIONS.contains(message.operation()) || actor==null || !actor.equals(message.participant()) ||
                cert==null || !FINGERPRINT.matcher(cert).matches() || pq==null || classical==null ||
                pq.length!=ProtocolLimits.ML_DSA_65_SIGNATURE_BYTES || classical.length<ProtocolLimits.ECDSA_MIN_SIGNATURE_BYTES || classical.length>ProtocolLimits.ECDSA_MAX_SIGNATURE_BYTES) return false;
        byte[] pqCopy=pq.clone(), ecCopy=classical.clone();
        try(Connection c=source.getConnection()) {
            c.setAutoCommit(false);
            c.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
            try {
                Settings.applyTransactionTimeouts(c);
                Claim claim=verifyAndClaim(c,actor,cert,message,pqCopy,ecCopy,receiptRetry);
                if (claim==Claim.DENIED || (claim==Claim.NEW&&!mandate(c,actor,message))) {
                    c.rollback();
                    return false;
                }
                c.commit();
                if (claim==Claim.NEW) com.elepay.ipn.kernel.Database.wakeAfterCommit(c,"SELECT gateway_wake(?,?)",actor,message.requestId());
                return true;
            } catch (SQLException | RuntimeException | Error e) {
                try { c.rollback(); } catch (SQLException rollback) { e.addSuppressed(rollback); }
                throw e;
            }
        }
    }

    /** Records the debit the admitted message instructs, if any, in the same transaction as the claim. */
    private boolean mandate(Connection c,String actor,HybridVerifier.Message msg) throws SQLException {
        var debit=mandates.extract(c,actor,msg.operation(),msg.requestId(),msg.timestamp(),msg.body());
        if (debit==null) return true;
        try(var p=c.prepareStatement("SELECT gateway_mandate(?,?,?,?,?)")) {
            p.setString(1,actor); p.setObject(2,msg.requestId()); p.setString(3,debit.receiver());
            p.setObject(4,debit.transferId()); p.setBigDecimal(5,debit.amount());
            p.execute();
            return true;
        }
    }

    private static Claim verifyAndClaim(Connection c,String actor,String cert,HybridVerifier.Message msg,
                                          byte[] pq,byte[] classical,boolean receiptRetry) throws SQLException {
        com.elepay.ipn.kernel.SigningDomain.current().requireDatabase(c);
        try(var p=c.prepareStatement("SELECT * FROM gateway_credentials(?,?,?)")) {
            p.setString(1,actor); p.setString(2,msg.keyId()); p.setString(3,cert);
            try(var r=p.executeQuery()) {
                if (!r.next()) return Claim.DENIED;
                try {
                    var keys=new HybridVerifier.Keys(actor,msg.keyId(),
                        KeyFactory.getInstance("ML-DSA-65").generatePublic(new X509EncodedKeySpec(r.getBytes("ml_dsa"))),
                        KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(r.getBytes("ecdsa"))),
                        r.getObject("valid_from",OffsetDateTime.class).toInstant(),
                        r.getObject("valid_until",OffsetDateTime.class).toInstant(),false);
                    var verifier=new HybridVerifier(Clock.fixed(r.getObject("checked_at",OffsetDateTime.class).toInstant(),ZoneOffset.UTC));
                    if (!verifier.verify(actor,keys,msg,pq,classical)) return Claim.DENIED;
                    byte[] digest=MessageDigest.getInstance("SHA-256").digest(HybridVerifier.signingInput(msg));
                    boolean recover=receiptRetry&&com.elepay.ipn.kernel.ParticipantProtocol.NATIVE.contains(msg.operation());
                    if(recover&&existingReceipt(c,actor,cert,msg,digest,pq,classical))return Claim.EXISTING;
                    try(var claim=c.prepareStatement("SELECT gateway_claim(?,?,?,?,?,?,?,?,?,?,?)")){
                        claim.setString(1,actor);claim.setObject(2,msg.requestId());claim.setString(3,msg.keyId());
                        claim.setString(4,cert);claim.setString(5,msg.operation());claim.setBytes(6,digest);
                        claim.setString(7,msg.timestamp().toString());claim.setObject(8,r.getObject("checked_at",OffsetDateTime.class));
                        claim.setBytes(9,msg.body());claim.setBytes(10,pq);claim.setBytes(11,classical);
                        try(var result=claim.executeQuery()){
                            if(result.next()&&result.getBoolean(1))return Claim.NEW;
                        }
                    }
                    return recover&&existingReceipt(c,actor,cert,msg,digest,pq,classical)?Claim.EXISTING:Claim.DENIED;
                } catch (GeneralSecurityException | IllegalArgumentException e) {
                    return Claim.DENIED;
                }
            }
        }
    }
    private static boolean existingReceipt(Connection c,String actor,String cert,HybridVerifier.Message msg,
                                           byte[] digest,byte[] pq,byte[] ec)throws SQLException {
        try(var p=c.prepareStatement("SELECT gateway_admission_exists(?,?,?,?,?,?,?,?,?,?)")){
            p.setString(1,actor);p.setObject(2,msg.requestId());p.setString(3,msg.keyId());p.setString(4,cert);
            p.setString(5,msg.operation());p.setBytes(6,digest);p.setString(7,msg.timestamp().toString());
            p.setBytes(8,msg.body());p.setBytes(9,pq);p.setBytes(10,ec);
            try(var r=p.executeQuery()){return r.next()&&r.getBoolean(1);}
        }
    }
}
