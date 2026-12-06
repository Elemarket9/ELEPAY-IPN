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
    private final DataSource source;
    private final DebitMandates.Extractor mandates;

    /** The gateway role's data source. Records canonical "ipn.transfer" debit mandates only. */
    public ParticipantAuthenticator(DataSource gateway) { this(gateway,DebitMandates.transfers()); }

    /** The extractor derives, from the verified signed body, the debit it instructs. The mandate commits
     * atomically with the replay claim and the inbox entry. The clearing runtime can write none of them. */
    public ParticipantAuthenticator(DataSource gateway,DebitMandates.Extractor mandates) {
        this.source=Objects.requireNonNull(gateway); this.mandates=Objects.requireNonNull(mandates);
    }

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
        if (message==null || actor==null || !actor.equals(message.participant()) ||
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
                if (!verifyAndClaim(c,actor,cert,message,pqCopy,ecCopy,mandates)) {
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
                                          byte[] pq,byte[] classical,DebitMandates.Extractor mandates)
            throws SQLException {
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
                        INSERT INTO authenticated_requests(participant,request_id,key_id,cert_fingerprint,operation,message_digest,signed_at,signed_instant)
                        VALUES (?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING
                        """)) {
                        insert.setString(1,actor); insert.setObject(2,msg.requestId()); insert.setString(3,msg.keyId());
                        insert.setString(4,cert); insert.setString(5,msg.operation()); insert.setBytes(6,digest);
                        insert.setObject(7,OffsetDateTime.ofInstant(msg.timestamp(),ZoneOffset.UTC));
                        insert.setString(8,msg.timestamp().toString());
                        if (insert.executeUpdate()!=1) return false;
                    }
                    try(var inbox=c.prepareStatement("""
                        INSERT INTO ingress_inbox(participant,request_id,body,pq_signature,ec_signature)
                        VALUES (?,?,?,?,?)
                        """)) {
                        inbox.setString(1,actor); inbox.setObject(2,msg.requestId());
                        inbox.setBytes(3,msg.body()); inbox.setBytes(4,pq); inbox.setBytes(5,classical);
                        if(inbox.executeUpdate()!=1) throw new SQLException("inbox insert failed");
                    }
                    var mandate=mandates.extract(c,actor,msg.operation(),msg.requestId(),msg.timestamp(),msg.body());
                    if(mandate!=null){
                        try(var debit=c.prepareStatement("""
                            INSERT INTO debit_mandates(participant,request_id,receiver,transfer_id,amount) VALUES (?,?,?,?,?)
                            """)){
                            debit.setString(1,actor); debit.setObject(2,msg.requestId());
                            debit.setString(3,mandate.receiver()); debit.setObject(4,mandate.transferId());
                            debit.setBigDecimal(5,mandate.amount());
                            if(debit.executeUpdate()!=1) throw new SQLException("mandate insert failed");
                        }
                    }
                    return true;
                } catch (GeneralSecurityException | IllegalArgumentException e) {
                    return false;
                }
            }
        }
    }
}
