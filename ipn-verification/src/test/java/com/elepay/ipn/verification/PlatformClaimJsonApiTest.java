package com.elepay.ipn.verification;

import static org.junit.jupiter.api.Assertions.*;

import com.elepay.ipn.claims.ClaimIntent;
import com.elepay.ipn.claims.PlatformClaimService;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

@DisplayName("platform PSP/MTO JSON API and REST GET routing")
class PlatformClaimJsonApiTest {

    @Test @DisplayName("JSON single payout parses strict fields and rejects numbers, duplicates, unknown keys, and escapes")
    void jsonSinglePayout() {
        UUID claim = UUID.randomUUID(), ref = UUID.randomUUID(), fx = UUID.randomUUID();
        String expiry = "2026-12-31T23:59:59Z";
        String valid = """
            {
              "claimId": "%s",
              "reference": "%s",
              "recipientIdentity": "GHA-123456789-0",
              "amount": "150.25",
              "purpose": "REMITTANCE",
              "expiresAt": "%s",
              "fxQuoteId": "%s"
            }
            """.formatted(claim, ref, expiry, fx);
        var parsed = PlatformClaimService.parseJson(valid);
        assertEquals(claim, parsed.claim());
        assertEquals(ref, parsed.reference());
        assertEquals("GHA-123456789-0", parsed.ghanaCard());
        assertEquals(0, new BigDecimal("150.25").compareTo(parsed.netGhs()));
        assertEquals(ClaimIntent.Purpose.REMITTANCE, parsed.purpose());
        assertEquals(Instant.parse(expiry), parsed.expires());
        assertEquals(fx, parsed.quote());

        // Null or omitted fxQuoteId is allowed.
        String noFx = """
            {"claimId":"%s","reference":"%s","recipientIdentity":"GHA-123456789-0","amount":"50.00","purpose":"SALARY","expiresAt":"%s","fxQuoteId":null}
            """.formatted(claim, ref, expiry);
        assertNull(PlatformClaimService.parseJson(noFx).quote());
        String omittedFx = """
            {"claimId":"%s","reference":"%s","recipientIdentity":"GHA-123456789-0","amount":"50.00","purpose":"SALARY","expiresAt":"%s"}
            """.formatted(claim, ref, expiry);
        assertNull(PlatformClaimService.parseJson(omittedFx).quote());

        // Reject JSON number for amount (no floating-point precision loss).
        assertThrows(IllegalArgumentException.class, () -> PlatformClaimService.parseJson(valid.replace("\"150.25\"", "150.25")));
        // Reject scientific notation string.
        assertThrows(IllegalArgumentException.class, () -> PlatformClaimService.parseJson(valid.replace("150.25", "1e2")));
        // Reject duplicate keys.
        assertThrows(IllegalArgumentException.class, () -> PlatformClaimService.parseJson(
            "{\"claimId\":\"" + claim + "\",\"claimId\":\"" + claim + "\",\"reference\":\"" + ref + "\",\"recipientIdentity\":\"GHA-123456789-0\",\"amount\":\"10.00\",\"purpose\":\"REMITTANCE\",\"expiresAt\":\"" + expiry + "\"}"));
        // Reject unknown keys.
        assertThrows(IllegalArgumentException.class, () -> PlatformClaimService.parseJson(
            "{\"claimId\":\"" + claim + "\",\"reference\":\"" + ref + "\",\"recipientIdentity\":\"GHA-123456789-0\",\"amount\":\"10.00\",\"purpose\":\"REMITTANCE\",\"expiresAt\":\"" + expiry + "\",\"extra\":\"nope\"}"));
        // Reject unicode escape smuggling.
        assertThrows(IllegalArgumentException.class, () -> PlatformClaimService.parseJson(valid.replace("REMITTANCE", "\\u0052EMITTANCE")));
        // Reject trailing garbage.
        assertThrows(IllegalArgumentException.class, () -> PlatformClaimService.parseJson(valid + "{}"));
    }

    @Test @DisplayName("JSON batch payout parses multiple items and enforces bounds")
    void jsonBatchPayout() {
        UUID batchId = UUID.randomUUID(), c1 = UUID.randomUUID(), r1 = UUID.randomUUID(), c2 = UUID.randomUUID(), r2 = UUID.randomUUID();
        String expiry = "2026-12-31T23:59:59Z";
        String batchJson = """
            {
              "batchId": "%s",
              "items": [
                {"claimId":"%s","reference":"%s","recipientIdentity":"GHA-123456789-0","amount":"10.00","purpose":"REMITTANCE","expiresAt":"%s"},
                {"claimId":"%s","reference":"%s","recipientIdentity":"GHA-987654321-0","amount":"20.50","purpose":"SALARY","expiresAt":"%s","fxQuoteId":null}
              ]
            }
            """.formatted(batchId, c1, r1, expiry, c2, r2, expiry);
        var batch = PlatformClaimService.parseBatchJson(batchJson);
        assertEquals(batchId, batch.id());
        assertEquals(2, batch.items().size());
        assertEquals(c1, batch.items().get(0).claim());
        assertEquals(0, new BigDecimal("20.50").compareTo(batch.items().get(1).netGhs()));

        // Reject empty batch.
        assertThrows(IllegalArgumentException.class, () -> PlatformClaimService.parseBatchJson("{\"batchId\":\"" + batchId + "\",\"items\":[]}"));
        // Reject duplicate batchId.
        assertThrows(IllegalArgumentException.class, () -> PlatformClaimService.parseBatchJson(
            "{\"batchId\":\"" + batchId + "\",\"batchId\":\"" + batchId + "\",\"items\":[]}"));
    }

    @Test @DisplayName("GET status routes resolve canonical UUIDs and reject invalid or nested paths")
    void getStatusRoutes() {
        UUID id = UUID.randomUUID();
        var payout = PlatformClaimService.resolveGet("/v1/payouts/" + id);
        assertNotNull(payout);
        assertEquals("payout", payout.kind());
        assertEquals(id, payout.id());

        var batch = PlatformClaimService.resolveGet("/v1/payouts/batches/" + id);
        assertNotNull(batch);
        assertEquals("batch", batch.kind());
        assertEquals(id, batch.id());

        var fx = PlatformClaimService.resolveGet("/v1/fx/quotes/" + id);
        assertNotNull(fx);
        assertEquals("fx", fx.kind());
        assertEquals(id, fx.id());

        var webhook = PlatformClaimService.resolveGet("/v1/webhooks/" + id);
        assertNotNull(webhook);
        assertEquals("webhook", webhook.kind());
        assertEquals(id, webhook.id());

        // Unknown paths return null (404).
        assertNull(PlatformClaimService.resolveGet("/v1/payouts"));
        assertNull(PlatformClaimService.resolveGet("/v1/payouts/" + id + "/extra"));
        assertNull(PlatformClaimService.resolveGet("/v1/unknown/" + id));
        // Non-UUID or uppercase UUID rejected with IllegalArgumentException (400).
        assertThrows(IllegalArgumentException.class, () -> PlatformClaimService.resolveGet("/v1/payouts/not-a-uuid"));
        assertThrows(IllegalArgumentException.class, () -> PlatformClaimService.resolveGet("/v1/payouts/" + id.toString().toUpperCase()));
    }

    @Test @DisplayName("JSON FX quote validates ISO-4217 currency and string decimal amount")
    void jsonFxQuote() {
        UUID quote = UUID.randomUUID(), claim = UUID.randomUUID(), ref = UUID.randomUUID();
        String valid = """
            {"quoteId":"%s","claimId":"%s","reference":"%s","sourceCurrency":"USD","sourceAmount":"250.50"}
            """.formatted(quote, claim, ref);
        var parsed = PlatformClaimService.parseFxJson(valid);
        assertEquals(quote, parsed.quoteId());
        assertEquals(claim, parsed.claimId());
        assertEquals(ref, parsed.reference());
        assertEquals("USD", parsed.sourceCurrency());
        assertEquals(0, new BigDecimal("250.50").compareTo(parsed.sourceAmount()));

        assertThrows(IllegalArgumentException.class, () -> PlatformClaimService.parseFxJson(valid.replace("USD", "usd")));
        assertThrows(IllegalArgumentException.class, () -> PlatformClaimService.parseFxJson(valid.replace("USD", "USDD")));
        assertThrows(IllegalArgumentException.class, () -> PlatformClaimService.parseFxJson(valid.replace("\"250.50\"", "250.50")));
    }

    @Test @DisplayName("OpenAPI purpose enum matches ClaimIntent.Purpose exactly")
    void openApiPurposeEnumMatchesCode() throws Exception {
        String yaml = java.nio.file.Files.readString(java.nio.file.Path.of("docs/openapi/platform-claims-v1.yaml"));
        String expected = "enum: [" + java.util.Arrays.stream(ClaimIntent.Purpose.values())
            .map(Enum::name).collect(java.util.stream.Collectors.joining(", ")) + "]";
        assertTrue(yaml.contains(expected), "OpenAPI spec must match ClaimIntent.Purpose: " + expected);
    }
}
