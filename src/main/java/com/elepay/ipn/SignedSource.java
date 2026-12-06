package com.elepay.ipn;

import java.math.BigDecimal;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.spec.X509EncodedKeySpec;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Clock;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.UUID;

/**
 * Clearing-side re-verification of the participant's own signature on the message a debit is based on.
 * The gateway verified it on admission; the clearing runtime checks it again, independently, so that a
 * compromised gateway that forges an admission or a mandate is refused here. The database separately
 * refuses any debit that does not match the gateway's mandate, so a compromised clearing runtime is
 * refused there. Moving funds without the participant's signature needs both compromised at once.
 */
final class SignedSource {
    private SignedSource() {}

    private static java.time.Instant parseInstant(String text) {
        try { return java.time.Instant.parse(text); } catch (java.time.format.DateTimeParseException e) { return null; }
    }

    static void verify(Connection c,String sender,UUID request,String receiver,UUID transfer,BigDecimal amount)
            throws SQLException {
        try (var p = c.prepareStatement("SELECT * FROM read_signed_request(?,?)")) {
            p.setString(1,sender); p.setObject(2,request);
            try (var r = p.executeQuery()) {
                if (!r.next()) throw new ClearingException("debit_not_authorized");
                String operation = r.getString("operation");
                byte[] body = r.getBytes("body");
                String exact = r.getString("signed_instant");
                var signedAt = exact != null ? parseInstant(exact) : r.getObject("signed_at",OffsetDateTime.class).toInstant();
                // The exact text must denote the stored instant (which the database rounds to microseconds).
                if (signedAt == null || java.time.Duration.between(signedAt,
                        r.getObject("signed_at",OffsetDateTime.class).toInstant()).abs().toNanos() >= 1000)
                    throw new ClearingException("debit_not_authorized");
                boolean valid;
                try {
                    var keys = new HybridVerifier.Keys(sender,r.getString("key_id"),
                        KeyFactory.getInstance("ML-DSA-65").generatePublic(new X509EncodedKeySpec(r.getBytes("ml_dsa"))),
                        KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(r.getBytes("ecdsa"))),
                        r.getObject("valid_from",OffsetDateTime.class).toInstant(),
                        r.getObject("valid_until",OffsetDateTime.class).toInstant(),false);
                    var message = new HybridVerifier.Message(sender,r.getString("key_id"),operation,request,signedAt,body);
                    // Verified as of the signing time: a later key revocation does not void an accepted instruction.
                    valid = new HybridVerifier(Clock.fixed(signedAt,ZoneOffset.UTC))
                        .verify(sender,keys,message,r.getBytes("pq_signature"),r.getBytes("ec_signature"));
                } catch (GeneralSecurityException | IllegalArgumentException e) {
                    valid = false;
                }
                if (!valid) throw new ClearingException("debit_not_authorized");
                // The canonical instruction is read here too, not taken from the gateway's mandate.
                if (DebitMandates.TRANSFER_OPERATION.equals(operation)) {
                    var terms = DebitMandates.parseTransfer(body);
                    if (terms == null || !terms.sender().equals(sender) || !terms.receiver().equals(receiver)
                            || !terms.id().equals(transfer) || terms.amount().compareTo(amount) != 0)
                        throw new ClearingException("debit_not_authorized");
                }
            }
        }
    }
}
