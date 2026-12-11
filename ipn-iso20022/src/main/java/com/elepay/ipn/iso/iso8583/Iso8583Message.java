package com.elepay.ipn.iso.iso8583;

import com.elepay.ipn.kernel.ProtocolLimits;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.HexFormat;
import java.util.Map;
import java.util.NavigableMap;
import java.util.Objects;
import java.util.TreeMap;

/**
 * Strict ISO 8583 (1987/1993 ASCII bitmap) wire codec and immutable message model.
 * Fails closed on unknown bitmap bits, non-ASCII bytes, invalid length prefixes, truncation, or trailing bytes.
 */
public final class Iso8583Message {
    public enum Format { FIXED, LLVAR, LLLVAR, LLLLVAR }
    public record FieldSpec(int number, Format format, int maxLength, boolean numericOnly) {}

    private static final Map<Integer, FieldSpec> SPECS;
    static {
        var m = new TreeMap<Integer, FieldSpec>();
        add(m, 2, Format.LLVAR, 19, true);     // PAN / Account Number
        add(m, 3, Format.FIXED, 6, true);      // Processing Code
        add(m, 4, Format.FIXED, 12, true);     // Amount, Transaction (minor units)
        add(m, 7, Format.FIXED, 10, true);     // Transmission Date & Time (MMDDhhmmss UTC)
        add(m, 11, Format.FIXED, 6, true);     // STAN
        add(m, 12, Format.FIXED, 6, true);     // Local Transaction Time (hhmmss)
        add(m, 13, Format.FIXED, 4, true);     // Local Transaction Date (MMDD)
        add(m, 15, Format.FIXED, 4, true);     // Settlement Date (MMDD)
        add(m, 22, Format.FIXED, 3, true);     // POS Entry Mode
        add(m, 25, Format.FIXED, 2, true);     // POS Condition Code
        add(m, 32, Format.LLVAR, 32, false);   // Acquiring / Sending Institution ID
        add(m, 33, Format.LLVAR, 32, false);   // Forwarding / Receiving Institution ID
        add(m, 37, Format.FIXED, 12, false);   // Retrieval Reference Number (RRN)
        add(m, 38, Format.FIXED, 6, false);    // Authorization Identification Response
        add(m, 39, Format.FIXED, 2, false);    // Response Code
        add(m, 41, Format.FIXED, 8, false);    // Card Acceptor Terminal ID
        add(m, 42, Format.FIXED, 15, false);   // Card Acceptor ID Code
        add(m, 43, Format.FIXED, 40, false);   // Card Acceptor Name / Location
        add(m, 48, Format.LLLVAR, 999, false); // Additional Private Data (structured key=value;)
        add(m, 49, Format.FIXED, 3, false);    // Currency Code (ISO 4217 numeric or alpha)
        add(m, 90, Format.FIXED, 42, false);   // Original Data Elements
        add(m, 102, Format.LLVAR, 34, false);  // Account Identification 1 (Debtor)
        add(m, 103, Format.LLVAR, 34, false);  // Account Identification 2 (Creditor)
        add(m, 123, Format.LLLLVAR, 9999, false);// Additional Channel / Post-Quantum Security Attestation
        SPECS = Collections.unmodifiableMap(m);
    }

    private static void add(Map<Integer, FieldSpec> m, int number, Format format, int maxLength, boolean numericOnly) {
        m.put(number, new FieldSpec(number, format, maxLength, numericOnly));
    }

    private final String mti;
    private final NavigableMap<Integer, String> fields;

    public Iso8583Message(String mti, Map<Integer, String> fields) {
        if (mti == null || !mti.matches("[0-9]{4}")) {
            throw new IllegalArgumentException("ISO 8583 MTI must be 4 ASCII digits");
        }
        Objects.requireNonNull(fields, "fields");
        var copy = new TreeMap<Integer, String>();
        for (var entry : fields.entrySet()) {
            Integer bit = entry.getKey();
            String value = entry.getValue();
            if (bit == null || bit < 2 || bit > 128) {
                throw new IllegalArgumentException("ISO 8583 field number out of range: " + bit);
            }
            FieldSpec spec = SPECS.get(bit);
            if (spec == null) {
                throw new IllegalArgumentException("Unsupported ISO 8583 field: DE " + bit);
            }
            validateValue(spec, value);
            copy.put(bit, value);
        }
        this.mti = mti;
        this.fields = Collections.unmodifiableNavigableMap(copy);
    }

    public String mti() { return mti; }
    public NavigableMap<Integer, String> fields() { return fields; }
    public String field(int number) { return fields.get(number); }
    public boolean hasField(int number) { return fields.containsKey(number); }

    public String requiredField(int number) {
        String v = fields.get(number);
        if (v == null) throw new IllegalArgumentException("Missing required ISO 8583 field DE " + number);
        return v;
    }

    public static FieldSpec spec(int number) { return SPECS.get(number); }

    public byte[] encode() {
        boolean secondary = !fields.isEmpty() && fields.lastKey() > 64;
        byte[] primaryBits = new byte[8];
        byte[] secondaryBits = secondary ? new byte[8] : null;
        if (secondary) setBit(primaryBits, 1);
        for (int bit : fields.keySet()) {
            if (bit <= 64) setBit(primaryBits, bit);
            else setBit(secondaryBits, bit - 64);
        }
        var out = new StringBuilder(128);
        out.append(mti);
        out.append(HexFormat.of().withUpperCase().formatHex(primaryBits));
        if (secondary) {
            out.append(HexFormat.of().withUpperCase().formatHex(secondaryBits));
        }
        for (var entry : fields.entrySet()) {
            FieldSpec spec = SPECS.get(entry.getKey());
            String val = entry.getValue();
            switch (spec.format()) {
                case FIXED -> out.append(val);
                case LLVAR -> out.append(String.format("%02d", val.length())).append(val);
                case LLLVAR -> out.append(String.format("%03d", val.length())).append(val);
                case LLLLVAR -> out.append(String.format("%04d", val.length())).append(val);
            }
        }
        byte[] bytes = out.toString().getBytes(StandardCharsets.US_ASCII);
        if (bytes.length > ProtocolLimits.MAX_MESSAGE_BYTES) {
            throw new IllegalArgumentException("ISO 8583 message exceeds maximum wire size");
        }
        return bytes;
    }

    public static Iso8583Message decode(byte[] wire) {
        if (wire == null || wire.length < 20 || wire.length > ProtocolLimits.MAX_MESSAGE_BYTES) {
            throw new IllegalArgumentException("Invalid ISO 8583 message length");
        }
        for (byte b : wire) {
            if (b < 0x20 || b > 0x7E) {
                throw new IllegalArgumentException("Non-printable ASCII byte in ISO 8583 message");
            }
        }
        String text = new String(wire, StandardCharsets.US_ASCII);
        String mti = text.substring(0, 4);
        if (!mti.matches("[0-9]{4}")) {
            throw new IllegalArgumentException("Invalid ISO 8583 MTI");
        }
        byte[] primaryBits = parseBitmap(text.substring(4, 20));
        int pos = 20;
        boolean secondary = hasBit(primaryBits, 1);
        byte[] secondaryBits = null;
        if (secondary) {
            if (text.length() < 36) throw new IllegalArgumentException("Truncated ISO 8583 secondary bitmap");
            secondaryBits = parseBitmap(text.substring(20, 36));
            boolean anySecondary = false;
            for (byte b : secondaryBits) {
                if (b != 0) { anySecondary = true; break; }
            }
            if (!anySecondary) {
                throw new IllegalArgumentException("Non-canonical empty ISO 8583 secondary bitmap");
            }
            pos = 36;
        }
        var parsed = new TreeMap<Integer, String>();
        int maxBit = secondary ? 128 : 64;
        for (int bit = 2; bit <= maxBit; bit++) {
            boolean present = bit <= 64 ? hasBit(primaryBits, bit) : hasBit(secondaryBits, bit - 64);
            if (!present) continue;
            FieldSpec spec = SPECS.get(bit);
            if (spec == null) {
                throw new IllegalArgumentException("Unsupported ISO 8583 bitmap field DE " + bit);
            }
            int len;
            switch (spec.format()) {
                case FIXED -> len = spec.maxLength();
                case LLVAR -> {
                    len = parseLengthPrefix(text, pos, 2, bit);
                    pos += 2;
                }
                case LLLVAR -> {
                    len = parseLengthPrefix(text, pos, 3, bit);
                    pos += 3;
                }
                case LLLLVAR -> {
                    len = parseLengthPrefix(text, pos, 4, bit);
                    pos += 4;
                }
                default -> throw new IllegalStateException("Unexpected format");
            }
            if (len > spec.maxLength() || pos + len > text.length()) {
                throw new IllegalArgumentException("Truncated or oversized ISO 8583 field DE " + bit);
            }
            String value = text.substring(pos, pos + len);
            validateValue(spec, value);
            parsed.put(bit, value);
            pos += len;
        }
        if (pos != text.length()) {
            throw new IllegalArgumentException("Unexpected trailing bytes in ISO 8583 message");
        }
        return new Iso8583Message(mti, parsed);
    }

    private static int parseLengthPrefix(String text, int pos, int digits, int bit) {
        if (pos + digits > text.length()) {
            throw new IllegalArgumentException("Truncated length prefix for DE " + bit);
        }
        String raw = text.substring(pos, pos + digits);
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c < '0' || c > '9') {
                throw new IllegalArgumentException("Non-numeric length prefix for DE " + bit);
            }
        }
        return Integer.parseInt(raw);
    }

    private static byte[] parseBitmap(String hex) {
        if (!hex.matches("[0-9A-F]{16}")) {
            throw new IllegalArgumentException("Invalid ISO 8583 hex bitmap");
        }
        return HexFormat.of().parseHex(hex);
    }

    private static void setBit(byte[] bitmap, int bit1Based) {
        int idx = (bit1Based - 1) / 8;
        int offset = 7 - ((bit1Based - 1) % 8);
        bitmap[idx] |= (byte) (1 << offset);
    }

    private static boolean hasBit(byte[] bitmap, int bit1Based) {
        int idx = (bit1Based - 1) / 8;
        int offset = 7 - ((bit1Based - 1) % 8);
        return (bitmap[idx] & (1 << offset)) != 0;
    }

    private static void validateValue(FieldSpec spec, String value) {
        if (value == null) {
            throw new IllegalArgumentException("Null value for ISO 8583 DE " + spec.number());
        }
        if (spec.format() == Format.FIXED && value.length() != spec.maxLength()) {
            throw new IllegalArgumentException("DE " + spec.number() + " must be exactly " + spec.maxLength() + " characters");
        }
        if (spec.format() != Format.FIXED && (value.isEmpty() || value.length() > spec.maxLength())) {
            throw new IllegalArgumentException("DE " + spec.number() + " length out of range (1.." + spec.maxLength() + ")");
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x20 || c > 0x7E) {
                throw new IllegalArgumentException("Non-printable ASCII in DE " + spec.number());
            }
            if (spec.numericOnly() && (c < '0' || c > '9')) {
                throw new IllegalArgumentException("DE " + spec.number() + " must be numeric");
            }
        }
    }

    public static Builder builder(String mti) { return new Builder(mti); }

    public static final class Builder {
        private final String mti;
        private final NavigableMap<Integer, String> fields = new TreeMap<>();
        private Builder(String mti) { this.mti = mti; }
        public Builder field(int number, String value) {
            if (value != null) fields.put(number, value);
            return this;
        }
        public Iso8583Message build() { return new Iso8583Message(mti, fields); }
    }

    @Override public boolean equals(Object o) {
        return o instanceof Iso8583Message other && mti.equals(other.mti) && fields.equals(other.fields);
    }
    @Override public int hashCode() { return Objects.hash(mti, fields); }
    @Override public String toString() { return "Iso8583Message[mti=" + mti + ", fields=" + fields.keySet() + "]"; }
}
