package com.elepay.ipn.kernel;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.UUID;

public final class JournalDigest {
    private JournalDigest() {}

    public static byte[] hash(byte[] previous, long sequence, UUID transfer, String debit, String credit, BigDecimal amount) {
        try {
            var encoded = new ByteArrayOutputStream();
            try (var data = new DataOutputStream(encoded)) {
                data.write("ELEPAY-IPN-JOURNAL-JAVA-V1\0".getBytes(StandardCharsets.US_ASCII));
                data.write(previous);
                data.writeLong(sequence);
                data.writeLong(transfer.getMostSignificantBits());
                data.writeLong(transfer.getLeastSignificantBits());
                put(data, debit);
                put(data, credit);
                put(data, amount.setScale(4).toPlainString());
                put(data, "GHS");
            }
            return MessageDigest.getInstance("SHA-256").digest(encoded.toByteArray());
        } catch (IOException | NoSuchAlgorithmException e) {
            throw new IllegalStateException("Journal encoding unavailable", e);
        }
    }

    private static void put(DataOutputStream data, String value) throws IOException {
        byte[] encoded = value.getBytes(StandardCharsets.UTF_8);
        data.writeInt(encoded.length);
        data.write(encoded);
    }
}
