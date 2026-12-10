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
        return hash(0, previous, sequence, transfer, debit, credit, amount);
    }

    /**
     * Entry hash within one journal shard (V048). Shard 0 is the original V1 chain, unchanged; other shards use a
     * V2 domain that binds the shard number, so an entry cannot be replayed into another shard's chain.
     */
    public static byte[] hash(int shard, byte[] previous, long sequence, UUID transfer, String debit, String credit, BigDecimal amount) {
        return hash(shard, previous, sequence, transfer, debit, credit, amount, Settings.settlementCurrency());
    }

    public static byte[] hash(int shard, byte[] previous, long sequence, UUID transfer, String debit, String credit, BigDecimal amount, String currency) {
        if (shard < 0 || shard > ProtocolLimits.MAX_JOURNAL_SHARD) throw new IllegalArgumentException("journal shard");
        if (currency == null || !Settings.TextKey.SETTLEMENT_CURRENCY.isValid(currency)) throw new IllegalArgumentException("currency");
        try {
            var encoded = new ByteArrayOutputStream();
            try (var data = new DataOutputStream(encoded)) {
                if (shard == 0) data.write("ELEPAY-IPN-JOURNAL-JAVA-V1\0".getBytes(StandardCharsets.US_ASCII));
                else { data.write("ELEPAY-IPN-JOURNAL-JAVA-V2\0".getBytes(StandardCharsets.US_ASCII)); data.writeShort(shard); }
                data.write(previous);
                data.writeLong(sequence);
                data.writeLong(transfer.getMostSignificantBits());
                data.writeLong(transfer.getLeastSignificantBits());
                put(data, debit);
                put(data, credit);
                put(data, amount.setScale(4).toPlainString());
                put(data, currency);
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
