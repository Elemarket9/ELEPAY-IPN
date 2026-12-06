package com.elepay.ipn;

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
    private static final java.util.Set<String> ALLOWED_OPERATIONS=java.util.Set.of("pacs.008","pacs.002","pacs.028","pacs.004","camt.056","camt.029","pain.013","pain.014","ipn.status","ipn.events","ipn.delivery","ipn.directory","ipn.cop.request","ipn.cop.pending","ipn.cop.answer","ipn.cop.status","ipn.liquidity");
    private final DataSource source;

    public ParticipantAuthenticator(DataSource source) { this.source=Objects.requireNonNull(source); }

    public boolean authenticate(String verifiedParticipant,X509Certificate verifiedPeer,
                                HybridVerifier.Message message,byte[] pq,byte[] classical)
            throws SQLException {
        if (verifiedPeer==null) return false;
        try {
            String fingerprint=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(verifiedPeer.getEncoded()));
            return authenticateTrustedFingerprint(verifiedParticipant,fingerprint,message,pq,classical);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    // Package-private transport seam for integration tests with synthetic fingerprints.
    boolean authenticateTrustedFingerprint(String actor,String cert,HybridVerifier.Message message,
                                           byte[] pq,byte[] classical) throws SQLException {
        if (message==null || !ALLOWED_OPERATIONS.contains(message.operation()) || actor==null || !actor.equals(message.participant()) ||
                cert==null || !FINGERPRINT.matcher(cert).matches() || pq==null || classical==null ||
                pq.length!=3309 || classical.length<8 || classical.length>72) return false;
        byte[] pqCopy=pq.clone(), ecCopy=classical.clone();
        try(Connection c=source.getConnection()) {
            c.setAutoCommit(false);
            c.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
            try {
                try(var s=c.createStatement()) {
                    s.execute("SET LOCAL lock_timeout='3s'");
                    s.execute("SET LOCAL statement_timeout='5s'");
                }
                if (!verifyAndClaim(c,actor,cert,message,pqCopy,ecCopy)) {
                    c.rollback();
                    return false;
                }
                c.commit();
                return true;
            } catch (SQLException | RuntimeException | Error e) {
                try { c.rollback(); } catch (SQLException rollback) { e.addSuppressed(rollback); }
                throw e;
            }
        }
    }

    private static boolean verifyAndClaim(Connection c,String actor,String cert,HybridVerifier.Message msg,
                                          byte[] pq,byte[] classical) throws SQLException {
        try(var p=c.prepareStatement("SELECT * FROM locked_ingress_credentials(?,?,?)")) {
            p.setString(1,actor); p.setString(2,msg.keyId()); p.setString(3,cert);
            try(var r=p.executeQuery()) {
                if (!r.next()) return false;
                try {
                    var keys=new HybridVerifier.Keys(actor,msg.keyId(),
                        KeyFactory.getInstance("ML-DSA-65").generatePublic(new X509EncodedKeySpec(r.getBytes("ml_dsa"))),
                        KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(r.getBytes("ecdsa"))),
                        r.getObject("valid_from",OffsetDateTime.class).toInstant(),
                        r.getObject("valid_until",OffsetDateTime.class).toInstant(),false);
                    var verifier=new HybridVerifier(Clock.fixed(r.getObject("checked_at",OffsetDateTime.class).toInstant(),ZoneOffset.UTC));
                    if (!verifier.verify(actor,keys,msg,pq,classical)) return false;
                    byte[] digest=MessageDigest.getInstance("SHA-256").digest(HybridVerifier.signingInput(msg));
                    try(var insert=c.prepareStatement("""
                        INSERT INTO authenticated_requests(participant,request_id,key_id,cert_fingerprint,operation,message_digest,signed_at,signed_at_exact,verified_at)
                        VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING
                        """)) {
                        insert.setString(1,actor); insert.setObject(2,msg.requestId()); insert.setString(3,msg.keyId());
                        insert.setString(4,cert); insert.setString(5,msg.operation()); insert.setBytes(6,digest);
                        insert.setObject(7,OffsetDateTime.ofInstant(msg.timestamp(),ZoneOffset.UTC));
                        insert.setString(8,msg.timestamp().toString());
                        insert.setObject(9,r.getObject("checked_at",OffsetDateTime.class));
                        if (insert.executeUpdate()!=1) return false;
                    }
                    try(var inbox=c.prepareStatement("""
                        INSERT INTO ingress_inbox(participant,request_id,body,pq_signature,ec_signature)
                        VALUES (?,?,?,?,?)
                        """)) {
                        inbox.setString(1,actor); inbox.setObject(2,msg.requestId());
                        inbox.setBytes(3,msg.body()); inbox.setBytes(4,pq); inbox.setBytes(5,classical);
                        if(inbox.executeUpdate()!=1) throw new SQLException("inbox insert failed");
                        return true;
                    }
                } catch (GeneralSecurityException | IllegalArgumentException e) {
                    return false;
                }
            }
        }
    }
}
