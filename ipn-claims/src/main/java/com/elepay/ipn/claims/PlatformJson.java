package com.elepay.ipn.claims;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.*;

/**
 * Strict, zero-dependency, fail-closed JSON request parser for {@link PlatformClaimService}.
 *
 * <p>Rejects duplicate keys, unknown fields, non-string monetary amounts (preventing floating-point
 * precision loss), control characters, Unicode escape smuggling, and trailing tokens.
 */
final class PlatformJson {
    private static final Set<String> PAYOUT_KEYS = Set.of(
        "claimId", "reference", "recipientIdentity", "amount", "purpose", "expiresAt", "fxQuoteId");
    private static final Set<String> BATCH_KEYS = Set.of("batchId", "items");
    private static final Set<String> FX_KEYS = Set.of(
        "quoteId", "claimId", "reference", "sourceCurrency", "sourceAmount");

    record FxRequest(UUID quoteId, UUID claimId, UUID reference, String sourceCurrency, BigDecimal sourceAmount) {}

    private final String src;
    private int pos;

    private PlatformJson(String src) {
        if (src == null || src.isEmpty()) throw new IllegalArgumentException("empty json");
        this.src = src;
    }

    static PlatformClaims.Instruction parsePayout(String json) {
        var parser = new PlatformJson(json);
        var obj = parser.readFlatObject(PAYOUT_KEYS);
        parser.expectEnd();
        return toInstruction(obj);
    }

    static PlatformClaimService.BatchRequest parseBatch(String json) {
        var parser = new PlatformJson(json);
        parser.skipWs();
        parser.expect('{');
        UUID batchId = null;
        List<PlatformClaims.Instruction> items = null;
        var seen = new HashSet<String>();
        parser.skipWs();
        if (parser.peek() == '}') throw new IllegalArgumentException("empty batch");
        while (true) {
            String key = parser.readString();
            if (!BATCH_KEYS.contains(key) || !seen.add(key)) throw new IllegalArgumentException("invalid batch field");
            parser.skipWs();
            parser.expect(':');
            parser.skipWs();
            if (key.equals("batchId")) {
                batchId = uuid(parser.readString());
            } else {
                items = parser.readPayoutArray();
            }
            parser.skipWs();
            char next = parser.peek();
            if (next == ',') { parser.pos++; parser.skipWs(); continue; }
            if (next == '}') { parser.pos++; break; }
            throw new IllegalArgumentException("invalid json separator");
        }
        parser.expectEnd();
        if (batchId == null || items == null || items.isEmpty()) throw new IllegalArgumentException("incomplete batch");
        return new PlatformClaimService.BatchRequest(batchId, items);
    }

    static FxRequest parseFx(String json) {
        var parser = new PlatformJson(json);
        var obj = parser.readFlatObject(FX_KEYS);
        parser.expectEnd();
        String currency = requireString(obj, "sourceCurrency");
        if (!currency.matches("[A-Z]{3}")) throw new IllegalArgumentException("FX currency format");
        String amount = requireString(obj, "sourceAmount");
        if (!amount.matches("[0-9]{1,16}(?:\\.[0-9]{1,4})?")) throw new IllegalArgumentException("FX amount format");
        return new FxRequest(
            uuid(requireString(obj, "quoteId")),
            uuid(requireString(obj, "claimId")),
            uuid(requireString(obj, "reference")),
            currency,
            new BigDecimal(amount));
    }

    static UUID parseStatusId(String json, String primaryKey) {
        var parser = new PlatformJson(json);
        var obj = parser.readFlatObject(Set.of(primaryKey, "id"));
        parser.expectEnd();
        if (obj.size() != 1) throw new IllegalArgumentException("exactly one status identifier required");
        String val = obj.containsKey(primaryKey) ? obj.get(primaryKey) : obj.get("id");
        if (val == null) throw new IllegalArgumentException("status identifier required");
        return uuid(val);
    }

    private List<PlatformClaims.Instruction> readPayoutArray() {
        expect('[');
        skipWs();
        if (peek() == ']') throw new IllegalArgumentException("empty batch items");
        var items = new ArrayList<PlatformClaims.Instruction>();
        while (true) {
            if (items.size() >= PlatformClaims.MAX_BATCH_ITEMS) throw new IllegalArgumentException("batch size");
            items.add(toInstruction(readFlatObject(PAYOUT_KEYS)));
            skipWs();
            char next = peek();
            if (next == ',') { pos++; skipWs(); continue; }
            if (next == ']') { pos++; break; }
            throw new IllegalArgumentException("invalid array separator");
        }
        return items;
    }

    private Map<String, String> readFlatObject(Set<String> allowedKeys) {
        skipWs();
        expect('{');
        var map = new LinkedHashMap<String, String>();
        skipWs();
        if (peek() == '}') { pos++; return map; }
        while (true) {
            String key = readString();
            if (!allowedKeys.contains(key) || map.containsKey(key)) {
                throw new IllegalArgumentException("invalid or duplicate field");
            }
            skipWs();
            expect(':');
            skipWs();
            String value;
            if (peek() == 'n') {
                expectLiteral("null");
                value = null;
            } else {
                value = readString();
            }
            map.put(key, value);
            skipWs();
            char next = peek();
            if (next == ',') { pos++; skipWs(); continue; }
            if (next == '}') { pos++; break; }
            throw new IllegalArgumentException("invalid object separator");
        }
        return map;
    }

    private static PlatformClaims.Instruction toInstruction(Map<String, String> obj) {
        UUID claim = uuid(requireString(obj, "claimId"));
        UUID reference = uuid(requireString(obj, "reference"));
        String identity = requireString(obj, "recipientIdentity");
        String amount = requireString(obj, "amount");
        if (!amount.matches("[0-9]{1,16}(?:\\.[0-9]{1,4})?")) throw new IllegalArgumentException("payout format");
        String purpose = requireString(obj, "purpose");
        String expiryText = requireString(obj, "expiresAt");
        Instant expiry = Instant.parse(expiryText);
        if (!expiry.toString().equals(expiryText) || expiry.getNano() % 1000 != 0) {
            throw new IllegalArgumentException("expiry format");
        }
        String fx = obj.get("fxQuoteId");
        UUID fxQuote = (fx == null || fx.equals("-")) ? null : uuid(fx);
        return new PlatformClaims.Instruction(
            claim, reference, identity, new BigDecimal(amount), ClaimIntent.Purpose.valueOf(purpose), expiry, fxQuote);
    }

    private static String requireString(Map<String, String> obj, String key) {
        String v = obj.get(key);
        if (v == null || v.isEmpty()) throw new IllegalArgumentException("missing " + key);
        return v;
    }

    private String readString() {
        expect('"');
        var out = new StringBuilder();
        while (pos < src.length()) {
            char c = src.charAt(pos++);
            if (c == '"') return out.toString();
            if (c == '\\') {
                if (pos >= src.length()) throw new IllegalArgumentException("unterminated escape");
                char esc = src.charAt(pos++);
                if (esc == '"' || esc == '\\' || esc == '/') out.append(esc);
                else throw new IllegalArgumentException("unsupported escape");
            } else if (c < 32 || c > 126) {
                throw new IllegalArgumentException("invalid character");
            } else {
                out.append(c);
            }
        }
        throw new IllegalArgumentException("unterminated string");
    }

    private void expectLiteral(String literal) {
        if (!src.startsWith(literal, pos)) throw new IllegalArgumentException("invalid literal");
        pos += literal.length();
    }

    private void expect(char c) {
        if (pos >= src.length() || src.charAt(pos) != c) throw new IllegalArgumentException("unexpected token");
        pos++;
    }

    private char peek() {
        if (pos >= src.length()) throw new IllegalArgumentException("unexpected end of json");
        return src.charAt(pos);
    }

    private void skipWs() {
        while (pos < src.length()) {
            char c = src.charAt(pos);
            if (c == ' ' || c == '\n' || c == '\r' || c == '\t') pos++;
            else break;
        }
    }

    private void expectEnd() {
        skipWs();
        if (pos != src.length()) throw new IllegalArgumentException("trailing content");
    }

    private static UUID uuid(String value) {
        UUID id = UUID.fromString(value);
        if (!id.toString().equals(value)) throw new IllegalArgumentException("UUID format");
        return id;
    }
}
