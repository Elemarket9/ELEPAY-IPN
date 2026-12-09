package com.elepay.ipn.verification;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.elepay.ipn.iso.IsoProfile;
import com.elepay.ipn.kernel.ClearingException;
import com.elepay.ipn.kernel.HybridVerifier;
import com.elepay.ipn.kernel.JournalDigest;
import com.elepay.ipn.kernel.SigningDomain;
import com.elepay.ipn.kernel.TransferInstruction;
import com.elepay.ipn.ledger.JdbcClearingStore.Decision;
import com.elepay.ipn.ledger.JdbcClearingStore.State;
import com.elepay.ipn.proof.FundingInstruction;
import com.elepay.ipn.proof.KeyAttestation;
import com.elepay.ipn.proof.KeyRevocationList;
import com.elepay.ipn.proof.SettlementProof;
import com.elepay.ipn.proof.SettlementVerifier;
import com.elepay.ipn.proof.TrustAnchor;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** Regression tests for the code-review hardening fixes across bank-side proofs, SQL money path, and clearing. */
@DisplayName("code-review hardening: proofs, revocation, roles, SQL guards and clearing error mapping")
class CodeReviewHardeningAdversarialTest extends AdversarialFixture {

    @Test @DisplayName("settlement verifier enforces max proof age, revocation list, role separation, timestamp order and domain")
    void verifierHardening() throws Exception {
        var authPq = mlDsa(); var authEc = ec();
        var anchor = new TrustAnchor("auth-1", authPq.getPublic(), authEc.getPublic());
        var senderPq = mlDsa(); var senderEc = ec();
        var recvPq = mlDsa(); var recvEc = ec();
        Instant now = Instant.parse("2026-12-09T12:00:00Z");
        Instant from = now.minus(Duration.ofDays(1)), until = now.plus(Duration.ofDays(30));
        var domain = SigningDomain.development();

        var senderAtt = KeyAttestation.issue(KeyAttestation.Role.PARTICIPANT, "CRH-A", "k1",
            senderPq.getPublic(), senderEc.getPublic(), from, until, "auth-1", authPq.getPrivate(), authEc.getPrivate(), domain);
        var recvAtt = KeyAttestation.issue(KeyAttestation.Role.PARTICIPANT, "CRH-B", "k1",
            recvPq.getPublic(), recvEc.getPublic(), from, until, "auth-1", authPq.getPrivate(), authEc.getPrivate(), domain);

        UUID tid = UUID.randomUUID();
        BigDecimal amt = new BigDecimal("25.0000");
        byte[] proof = buildTransferProof(tid, "CRH-A", "CRH-B", amt, now, now.plusSeconds(1),
            senderPq, senderEc, senderAtt.encode(domain), recvPq, recvEc, recvAtt.encode(domain), domain);

        // 1. Fresh proof verifies and yields a signed dedupKey.
        var freshVerifier = new SettlementVerifier(anchor, new IsoProfile(), domain,
            Clock.fixed(now.plusSeconds(5), ZoneOffset.UTC), Duration.ofHours(1), KeyRevocationList.empty());
        var ok = freshVerifier.verify(proof, "CRH-B", SettlementVerifier.Role.RECEIVER);
        assertTrue(ok.valid(), ok.reason());
        assertEquals("ipn.transfer:CRH-A:" + tid, ok.dedupKey());

        // 2. Stale proof older than maxProofAge is rejected against the verifier's real clock.
        var staleVerifier = new SettlementVerifier(anchor, new IsoProfile(), domain,
            Clock.fixed(now.plus(Duration.ofHours(2)), ZoneOffset.UTC), Duration.ofHours(1), KeyRevocationList.empty());
        var stale = staleVerifier.verify(proof, "CRH-B", SettlementVerifier.Role.RECEIVER);
        assertFalse(stale.valid());
        assertTrue(stale.reason().contains("older than maximum proof age"), stale.reason());

        // 3. Key on scheme-authority-signed revocation list is rejected.
        var crl = KeyRevocationList.issue(List.of(new KeyRevocationList.Entry("CRH-A", "k1", now.minusSeconds(10))),
            now, "auth-1", authPq.getPrivate(), authEc.getPrivate(), domain);
        var decodedCrl = KeyRevocationList.decode(crl.encode(domain), domain);
        var revVerifier = new SettlementVerifier(anchor, new IsoProfile(), domain,
            Clock.fixed(now.plusSeconds(5), ZoneOffset.UTC), Duration.ofHours(1), decodedCrl);
        var rev = revVerifier.verify(proof, "CRH-B", SettlementVerifier.Role.RECEIVER);
        assertFalse(rev.valid());
        assertTrue(rev.reason().contains("revoked"), rev.reason());

        // 4. Forged revocation list is refused at verifier construction.
        var roguePq = mlDsa(); var rogueEc = ec();
        var forgedCrl = KeyRevocationList.issue(List.of(new KeyRevocationList.Entry("CRH-A", "k1", now)),
            now, "auth-1", roguePq.getPrivate(), rogueEc.getPrivate(), domain);
        assertThrows(IllegalArgumentException.class, () -> new SettlementVerifier(anchor, new IsoProfile(), domain,
            Clock.fixed(now.plusSeconds(5), ZoneOffset.UTC), Duration.ofHours(1), forgedCrl));

        // 5. Acceptance timestamp earlier than instruction timestamp is rejected.
        byte[] inverted = buildTransferProof(tid, "CRH-A", "CRH-B", amt, now, now.minusSeconds(5),
            senderPq, senderEc, senderAtt.encode(domain), recvPq, recvEc, recvAtt.encode(domain), domain);
        var inv = freshVerifier.verify(inverted, "CRH-B", SettlementVerifier.Role.RECEIVER);
        assertFalse(inv.valid());
        assertTrue(inv.reason().contains("precedes sender instruction"), inv.reason());

        // 6. Role separation: a SETTLEMENT_AGENT attestation cannot verify as a PARTICIPANT sender.
        var agentAtt = KeyAttestation.issue(KeyAttestation.Role.SETTLEMENT_AGENT, "CRH-A", "k1",
            senderPq.getPublic(), senderEc.getPublic(), from, until, "auth-1", authPq.getPrivate(), authEc.getPrivate(), domain);
        byte[] wrongRoleProof = buildTransferProof(tid, "CRH-A", "CRH-B", amt, now, now.plusSeconds(1),
            senderPq, senderEc, agentAtt.encode(domain), recvPq, recvEc, recvAtt.encode(domain), domain);
        var wr = freshVerifier.verify(wrongRoleProof, "CRH-B", SettlementVerifier.Role.RECEIVER);
        assertFalse(wr.valid());
        assertTrue(wr.reason().contains("does not cover this key"), wr.reason());

        // Role separation in the reverse direction: a PARTICIPANT key attested for SETTLEMENT-AGENT cannot verify funding.
        var fakeAgentAtt = KeyAttestation.issue(KeyAttestation.Role.PARTICIPANT, FundingInstruction.AGENT, "agent-1",
            senderPq.getPublic(), senderEc.getPublic(), from, until, "auth-1", authPq.getPrivate(), authEc.getPrivate(), domain);
        var fi = FundingInstruction.issue(UUID.randomUUID(), "CRH-A", "FUND", amt, "agent-1",
            senderPq.getPublic(), senderEc.getPublic(), fakeAgentAtt.encode(domain), senderPq.getPrivate(), senderEc.getPrivate());
        assertNotNull(fi.verify(anchor, domain), "participant-role attestation must not verify funding");

        // 7. Cross-domain isolation: development proof rejected by a production-domain verifier.
        var prodVerifier = new SettlementVerifier(anchor, new IsoProfile(), SigningDomain.production("gh-prod-1"),
            Clock.fixed(now.plusSeconds(5), ZoneOffset.UTC), Duration.ofHours(1), KeyRevocationList.empty());
        assertFalse(prodVerifier.verify(proof, "CRH-B", SettlementVerifier.Role.RECEIVER).valid());

        // 8. Witness-signed ledger head anchoring (exact head + chained suffix + forged/uncommitted rejection).
        var witPq = mlDsa(); var witEc = ec();
        var witAtt = KeyAttestation.issue(KeyAttestation.Role.WITNESS, com.elepay.ipn.proof.WitnessHeadAttestation.WITNESS, "wit-1",
            witPq.getPublic(), witEc.getPublic(), from, until, "auth-1", authPq.getPrivate(), authEc.getPrivate(), domain);
        SettlementProof decoded = SettlementProof.decode(proof);
        byte[] entry1Hash = HexFormat.of().parseHex(decoded.journalHash());
        var headAt1 = com.elepay.ipn.proof.WitnessHeadAttestation.issue(0, 1L, entry1Hash, now.plusSeconds(2), "wit-1",
            witPq.getPublic(), witEc.getPublic(), witAtt.encode(domain), witPq.getPrivate(), witEc.getPrivate(), domain);
        var roundTripHead = com.elepay.ipn.proof.WitnessHeadAttestation.decode(headAt1.encode(domain), domain);
        assertTrue(freshVerifier.verifyAnchored(proof, "CRH-B", SettlementVerifier.Role.RECEIVER, roundTripHead, List.of()).valid());

        // Chained suffix: proof at seq 1 anchored to witness head at seq 2 via ChainLink.
        UUID tid2 = UUID.randomUUID();
        var link2 = new com.elepay.ipn.proof.WitnessHeadAttestation.ChainLink(2L, tid2, "CRH-B", "CRH-A", new BigDecimal("5.0000"));
        byte[] entry2Hash = JournalDigest.hash(0, entry1Hash, 2L, tid2, "CRH-B", "CRH-A", new BigDecimal("5.0000"));
        var headAt2 = com.elepay.ipn.proof.WitnessHeadAttestation.issue(0, 2L, entry2Hash, now.plusSeconds(3), "wit-1",
            witPq.getPublic(), witEc.getPublic(), witAtt.encode(domain), witPq.getPrivate(), witEc.getPrivate(), domain);
        assertTrue(freshVerifier.verifyAnchored(proof, "CRH-B", SettlementVerifier.Role.RECEIVER, headAt2, List.of(link2)).valid());

        // An uncommitted/forged proof (different transfer UUID) fails to chain to the witness-signed head.
        byte[] forgedProof = buildTransferProof(UUID.randomUUID(), "CRH-A", "CRH-B", amt, now, now.plusSeconds(1),
            senderPq, senderEc, senderAtt.encode(domain), recvPq, recvEc, recvAtt.encode(domain), domain);
        var unanchored = freshVerifier.verifyAnchored(forgedProof, "CRH-B", SettlementVerifier.Role.RECEIVER, headAt2, List.of(link2));
        assertFalse(unanchored.valid());
        assertTrue(unanchored.reason().contains("does not chain"), unanchored.reason());

        // A participant-role key cannot sign a witness head attestation.
        var badWitAtt = KeyAttestation.issue(KeyAttestation.Role.PARTICIPANT, com.elepay.ipn.proof.WitnessHeadAttestation.WITNESS, "wit-1",
            witPq.getPublic(), witEc.getPublic(), from, until, "auth-1", authPq.getPrivate(), authEc.getPrivate(), domain);
        var badHead = com.elepay.ipn.proof.WitnessHeadAttestation.issue(0, 1L, entry1Hash, now.plusSeconds(2), "wit-1",
            witPq.getPublic(), witEc.getPublic(), badWitAtt.encode(domain), witPq.getPrivate(), witEc.getPrivate(), domain);
        assertFalse(freshVerifier.verifyAnchored(proof, "CRH-B", SettlementVerifier.Role.RECEIVER, badHead, List.of()).valid());

        // A revoked witness key is rejected.
        var witCrl = KeyRevocationList.issue(List.of(new KeyRevocationList.Entry(com.elepay.ipn.proof.WitnessHeadAttestation.WITNESS, "wit-1", now)),
            now, "auth-1", authPq.getPrivate(), authEc.getPrivate(), domain);
        var witRevVerifier = new SettlementVerifier(anchor, new IsoProfile(), domain,
            Clock.fixed(now.plusSeconds(5), ZoneOffset.UTC), Duration.ofHours(1), witCrl);
        assertFalse(witRevVerifier.verifyAnchored(proof, "CRH-B", SettlementVerifier.Role.RECEIVER, headAt1, List.of()).valid());
    }

    @Test @DisplayName("positions_opening_guard cannot be bypassed with SET LOCAL ipn.signed_funding alone")
    void openingGuardRequiresFundingRowInSameTx() throws Exception {
        participant("CRH-F1", "500");
        BigDecimal before = total("CRH-F1");
        try (var c = owner.getConnection(); var s = c.createStatement()) {
            c.setAutoCommit(false);
            s.execute("SET LOCAL ipn.signed_funding='on'");
            var err = assertThrows(SQLException.class,
                () -> s.execute("UPDATE position_accounts SET opening=opening+1000 WHERE participant='CRH-F1'"));
            assertEquals("55000", err.getSQLState());
            c.rollback();
        }
        assertEquals(before, total("CRH-F1"));
    }

    @Test @DisplayName("V094 indexes and SKIP LOCKED dispatch functions are present")
    void sqlIndexesAndSkipLockedPresent() throws Exception {
        try (var c = owner.getConnection()) {
            try (var p = c.prepareStatement("SELECT count(*) FROM pg_indexes WHERE schemaname='public' AND indexname=?")) {
                for (String idx : List.of("fa_pacs008_message_idx", "fa_pacs008_tx_idx",
                        "fa_pacs004_return_idx", "fa_pacs004_global_msg_ret_idx", "fa_pacs004_original_uuid_idx")) {
                    p.setString(1, idx);
                    try (var r = p.executeQuery()) {
                        assertTrue(r.next());
                        assertEquals(1L, r.getLong(1), "missing index " + idx);
                    }
                }
            }
            try (var p = c.prepareStatement("SELECT pg_get_functiondef(?::regprocedure)")) {
                for (String fn : List.of("claim_customer_review(text)", "claim_verified_cop(text)")) {
                    p.setString(1, fn);
                    try (var r = p.executeQuery()) {
                        assertTrue(r.next());
                        assertTrue(r.getString(1).contains("SKIP LOCKED"), fn + " must use SKIP LOCKED");
                    }
                }
            }
        }
    }

    @Test @DisplayName("P3502 maps to ClearingException(decision_not_authorized) with SQL cause and sweep validates batch")
    void clearingErrorMappingAndBatchValidation() throws Exception {
        participant("CRH-C1", "500");
        participant("CRH-C2", "500");
        UUID id = UUID.randomUUID();
        assertEquals(State.AWAITING, mandates.reserve(store, "CRH-C1", "CRH-C2", id, "10.00").state());
        // Attempting decide without an independent receiver authorization raises P3502 -> decision_not_authorized.
        var ex = assertThrows(ClearingException.class, () -> store.decide("CRH-C2", id, Decision.ACCEPT));
        assertEquals("decision_not_authorized", ex.code());
        assertNotNull(ex.getCause(), "SQLException cause must be preserved");
        assertTrue(ex.getCause() instanceof SQLException);
        assertEquals("P3502", ((SQLException) ex.getCause()).getSQLState());
        // sweepOverdueBySender validates batch before doing any work.
        assertThrows(IllegalArgumentException.class, () -> store.sweepOverdueBySender(0, 1));
        assertThrows(IllegalArgumentException.class, () -> store.sweepOverdueBySender(1001, 1));
        // Clean up by properly settling.
        assertEquals(State.SETTLED_FINAL, mandates.decide(store, "CRH-C2", id, Decision.ACCEPT).state());
        assertNotEquals(BigDecimal.ZERO, total("CRH-C2"));
    }

    private static byte[] buildTransferProof(UUID tid, String sender, String receiver, BigDecimal amt,
            Instant iAt, Instant aAt, KeyPair sPq, KeyPair sEc, String sAtt, KeyPair rPq, KeyPair rEc, String rAtt,
            SigningDomain domain) throws Exception {
        byte[] iBody = TransferInstruction.body(sender, receiver, tid, amt);
        UUID iReq = UUID.randomUUID();
        var iMsg = new HybridVerifier.Message(sender, "k1", TransferInstruction.OPERATION, iReq, iAt, iBody);
        byte[] iIn = HybridVerifier.signingInput(iMsg, domain);
        var iSigned = new SettlementProof.Signed(sender, "k1", TransferInstruction.OPERATION, iReq, iAt.toString(),
            iBody, sign("ML-DSA-65", sPq.getPrivate(), iIn), sign("SHA256withECDSA", sEc.getPrivate(), iIn),
            sPq.getPublic().getEncoded(), sEc.getPublic().getEncoded(), sAtt);

        byte[] aBody = (tid + "|ACCEPT").getBytes(StandardCharsets.US_ASCII);
        UUID aReq = UUID.randomUUID();
        var aMsg = new HybridVerifier.Message(receiver, "k1", "ipn.decision", aReq, aAt, aBody);
        byte[] aIn = HybridVerifier.signingInput(aMsg, domain);
        var aSigned = new SettlementProof.Signed(receiver, "k1", "ipn.decision", aReq, aAt.toString(),
            aBody, sign("ML-DSA-65", rPq.getPrivate(), aIn), sign("SHA256withECDSA", rEc.getPrivate(), aIn),
            rPq.getPublic().getEncoded(), rEc.getPublic().getEncoded(), rAtt);

        byte[] prev = new byte[32];
        byte[] hash = JournalDigest.hash(0, prev, 1L, tid, sender, receiver, amt);
        var hex = HexFormat.of();
        return new SettlementProof(tid, sender, receiver, amt, 0, 1L, hex.formatHex(prev), hex.formatHex(hash),
            iSigned, aSigned).encode();
    }

    private static KeyPair mlDsa() throws Exception { return KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair(); }
    private static KeyPair ec() throws Exception {
        var g = KeyPairGenerator.getInstance("EC"); g.initialize(new ECGenParameterSpec("secp256r1")); return g.generateKeyPair();
    }
    private static byte[] sign(String alg, PrivateKey key, byte[] data) throws Exception {
        var s = Signature.getInstance(alg); s.initSign(key); s.update(data); return s.sign();
    }
}
