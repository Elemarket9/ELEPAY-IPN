package com.elepay.ipn.verification;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.elepay.ipn.clearing.IsoClearingProcessor;
import com.elepay.ipn.gateway.DebitMandates;
import com.elepay.ipn.iso.IsoEnvelope;
import com.elepay.ipn.iso.IsoProfile;
import com.elepay.ipn.kernel.ClearingException;
import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.ledger.JdbcClearingStore.Decision;
import com.elepay.ipn.proof.KeyAttestation;
import com.elepay.ipn.proof.SettlementProof;
import com.elepay.ipn.proof.SettlementProofs;
import com.elepay.ipn.proof.SettlementVerifier;
import com.elepay.ipn.proof.TrustAnchor;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** V107: Sponsored institutional participation (PFMI Principle 19 — serial payment model). */
@DisplayName("sponsored institutional participation")
class SponsoredParticipationAdversarialTest extends AdversarialFixture {
    private static final String SPON_A = "SPON-A", SPON_B = "SPON-B";
    private static final String IND_A1 = "IND-A1", IND_A2 = "IND-A2", IND_B1 = "IND-B1", IND_ENDED = "IND-END";

    @Test @DisplayName("DB-enforced serial pacs.008, 4-agent authority binding, governed ceilings, scoped suspension, and cross-sponsor idempotency")
    void serialSponsoredLifecycle() throws Exception {
        var iso = new IsoProfile();
        var processor = new IsoClearingProcessor(runtime, iso);

        // 1. ISO 20022 serial mapping: InstgAgt/InstdAgt are direct sponsors, DbtrAgt/CdtrAgt are indirects.
        UUID isoUetr = UUID.randomUUID();
        Instant now = Instant.now();
        var parsed = (IsoProfile.Credit) iso.parse("pacs.008", SPON_A, now,
            pacs008Doc(isoUetr, "MSG-PARSE-1", SPON_A, SPON_B, IND_A1, IND_B1, "150.00", now));
        assertEquals(SPON_A, parsed.sender());
        assertEquals(SPON_B, parsed.receiver());
        assertEquals(IND_A1, parsed.debtorAgent());
        assertEquals(IND_B1, parsed.creditorAgent());

        // Same-sponsor interbank transfer is rejected at ISO profile validation.
        assertThrows(ClearingException.class, () -> iso.parse("pacs.008", SPON_A, now,
            pacs008Doc(UUID.randomUUID(), "MSG-SAME-1", SPON_A, SPON_A, IND_A1, IND_A2, "10.00", now)));

        // 2. Onboard direct sponsors and indirect institutions with owner-governed ceilings and aggregate sponsor cap.
        participant(SPON_A, "10000");
        participant(SPON_B, "10000");
        exec(owner, """
            INSERT INTO indirect_participants(indirect_id,sponsor,since,status,display_name,institution_type,
              per_transfer_limit,daily_limit,max_per_transfer_limit,max_daily_limit)
            VALUES ('IND-A1','SPON-A',current_date,'ACTIVE','Fintech A1','FINTECH',200,350,200,350),
                   ('IND-A2','SPON-A',current_date,'ACTIVE','Rural Bank A2','RURAL_BANK',200,350,200,350),
                   ('IND-B1','SPON-B',current_date,'ACTIVE','EMI B1','EMI',500,1000,500,1000),
                   ('IND-END','SPON-A',current_date-10,'ENDED','Closed EMI','EMI',100,200,100,200)
            ON CONFLICT (indirect_id) DO NOTHING""");
        exec(owner, """
            INSERT INTO sponsor_exposure_policies(sponsor,max_aggregate_daily_exposure)
            VALUES ('SPON-A',400)
            ON CONFLICT (sponsor) DO UPDATE SET max_aggregate_daily_exposure=EXCLUDED.max_aggregate_daily_exposure""");

        // 3. Compromised ipn_app CANNOT call sponsored_validate_and_record() directly (internal to ipn_reserve only).
        refused(runtime, "42501", "SELECT sponsored_validate_and_record('" + UUID.randomUUID() + "','SPON-A','SPON-B','IND-A1','IND-B1',10)");

        long prevCop = scalar(owner, "SELECT value FROM ipn_settings WHERE key='name_confirmation_required'").longValue();
        exec(owner, "UPDATE ipn_settings SET value=0 WHERE key='name_confirmation_required'");
        try {
            // 4. End-to-end signed pacs.008 -> IndependentAuthority (4-agent binding) -> IsoClearingProcessor -> ipn_reserve().
            // Unsponsored / wrong-sponsor indirect refused atomically with zero funds reserved.
            assertEquals("indirect_not_sponsored", submitSponsored(iso, processor, SPON_A, SPON_B, IND_B1, SPON_B, "10.00").result().error());
            assertEquals("indirect_not_sponsored", submitSponsored(iso, processor, SPON_A, SPON_B, IND_A1, IND_A2, "10.00").result().error());
            // Per-transfer limit breach (250 > 200) refused atomically.
            assertEquals("indirect_transfer_limit", submitSponsored(iso, processor, SPON_A, SPON_B, IND_A1, IND_B1, "250.00").result().error());
            assertEquals(0, BigDecimal.ZERO.compareTo(reserved(SPON_A)), "failed sponsored checks must leave zero reserved funds");

            // Valid sponsored transfer 1: 150 GHS (IND-A1 -> IND-B1 via SPON-A -> SPON-B).
            var s1 = submitSponsored(iso, processor, SPON_A, SPON_B, IND_A1, IND_B1, "150.00");
            assertNull(s1.result().error());
            UUID t1 = s1.result().uetr();
            assertNull(acceptSponsored(iso, processor, SPON_B, t1, s1.msgId()).error());
            assertEquals(1L, scalar(owner, "SELECT debtor_sponsorship_version FROM transfer_sponsored_routing WHERE transfer='" + t1 + "'").longValue());
            assertEquals(1L, scalar(owner, "SELECT creditor_sponsorship_version FROM transfer_sponsored_routing WHERE transfer='" + t1 + "'").longValue());
            refused(owner, "P0001", "UPDATE transfer_sponsored_routing SET debtor_agent='IND-A2' WHERE transfer='" + t1 + "'");
            refused(owner, "P0001", "DELETE FROM transfer_sponsored_routing WHERE transfer='" + t1 + "'");

            // Verify IndependentAuthority bound all four ISO 20022 agents into financial_authorizations.terms.
            try (var c = owner.getConnection();
                 var p = c.prepareStatement("SELECT f.terms->>'debtorAgent', f.terms->>'creditorAgent', f.participant, f.terms->>'receiver' "
                     + "FROM financial_authorizations f JOIN transfers t ON t.sender=f.participant AND t.source_request=f.request_id WHERE t.id=?")) {
                p.setObject(1, t1);
                try (var rs = p.executeQuery()) {
                    assertTrue(rs.next());
                    assertEquals(IND_A1, rs.getString(1));
                    assertEquals(IND_B1, rs.getString(2));
                    assertEquals(SPON_A, rs.getString(3));
                    assertEquals(SPON_B, rs.getString(4));
                }
            }

            // Valid sponsored transfer 2: 150 GHS (IND-A1 daily = 300/350, SPON-A aggregate = 300/400).
            var s2 = submitSponsored(iso, processor, SPON_A, SPON_B, IND_A1, IND_B1, "150.00");
            assertNull(s2.result().error());
            assertNull(acceptSponsored(iso, processor, SPON_B, s2.result().uetr(), s2.msgId()).error());

            // Daily limit breach for IND-A1 (300 + 100 = 400 > 350 -> indirect_daily_limit).
            assertEquals("indirect_daily_limit", submitSponsored(iso, processor, SPON_A, SPON_B, IND_A1, IND_B1, "100.00").result().error());
            // Aggregate sponsor exposure breach for sibling IND-A2 (300 + 150 = 450 > 400 -> sponsor_exposure_limit).
            assertEquals("sponsor_exposure_limit", submitSponsored(iso, processor, SPON_A, SPON_B, IND_A2, IND_B1, "150.00").result().error());
            // Sibling IND-A2 within aggregate cap (300 + 50 = 350 <= 400 -> allowed).
            var s3 = submitSponsored(iso, processor, SPON_A, SPON_B, IND_A2, IND_B1, "50.00");
            assertNull(s3.result().error());
            assertNull(acceptSponsored(iso, processor, SPON_B, s3.result().uetr(), s3.msgId()).error());

            // 5. Sponsor gateway APIs: scoped suspension, cross-sponsor isolation, and governed ceiling enforcement.
            var gateA = mandates.gatewayLogin(SPON_A);
            var gateB = mandates.gatewayLogin(SPON_B);
            refused(gateB, "P0002", "SELECT gateway_sponsor_set_indirect_status('SPON-B','IND-A1','SUSPENDED')");
            refused(gateB, "P0002", "SELECT gateway_sponsor_set_indirect_limits('SPON-B','IND-A1',50,100)");

            // Compromised sponsor credential CANNOT weaken governed exposure ceilings or mutate ENDED indirects.
            refused(gateA, "23514", "SELECT gateway_sponsor_set_indirect_limits('SPON-A','IND-A1',500,1000)");
            refused(gateA, "23514", "SELECT gateway_sponsor_set_indirect_limits('SPON-A','IND-A1',200,450)");
            refused(gateA, "23514", "SELECT gateway_sponsor_set_indirect_limits('SPON-A','IND-END',50,100)");

            long vSuspended = scalar(gateA, "SELECT gateway_sponsor_set_indirect_status('SPON-A','IND-A1','SUSPENDED')").longValue();
            assertEquals(2L, vSuspended);

            // Suspended IND-A1 is blocked (indirect_unavailable), while sibling IND-A2 and direct SPON-A remain operational!
            assertEquals("indirect_unavailable", submitSponsored(iso, processor, SPON_A, SPON_B, IND_A1, IND_B1, "25.00").result().error());
            var s4 = submitSponsored(iso, processor, SPON_A, SPON_B, IND_A2, IND_B1, "25.00");
            assertNull(s4.result().error());
            assertNull(acceptSponsored(iso, processor, SPON_B, s4.result().uetr(), s4.msgId()).error());

            // Resume IND-A1 and tune limits downward within governed ceiling; verify history immutability.
            assertEquals(3L, scalar(gateA, "SELECT gateway_sponsor_set_indirect_status('SPON-A','IND-A1','ACTIVE')").longValue());
            assertEquals(4L, scalar(gateA, "SELECT gateway_sponsor_set_indirect_limits('SPON-A','IND-A1',150,300)").longValue());
            refused(owner, "P0001", "DELETE FROM indirect_sponsorship_history WHERE indirect_id='IND-A1'");
            assertEquals(4L, scalar(owner, "SELECT count(*) FROM indirect_sponsorship_history WHERE indirect_id='IND-A1'").longValue());

            // 6. Cross-sponsor idempotency: replaying t1's UETR with a new MsgId/TxId (even after sponsor change) is refused.
            var replay = submitSponsoredWithUetr(iso, processor, t1, SPON_A, SPON_B, IND_A1, IND_B1, "150.00");
            assertEquals("iso_uetr_conflict", replay.result().error());

            // 7. Direct-sponsor settlement invariant: only SPON-A and SPON-B hold settlement balances and ledger reconciles.
            assertEquals(0, scalar(owner, "SELECT count(*) FROM position_accounts WHERE participant IN ('IND-A1','IND-A2','IND-B1','IND-END')").longValue());
            assertEquals(0, new BigDecimal("9625").compareTo(total(SPON_A)));
            assertEquals(0, new BigDecimal("10375").compareTo(total(SPON_B)));
            assertTrue(store.reconcile());

            // 8. Independent ipn-proof 4-agent verification & tamper rejection + witness_sponsored_routing privilege boundary.
            var authPq = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
            var ecGen = KeyPairGenerator.getInstance("EC");
            ecGen.initialize(new ECGenParameterSpec("secp256r1"));
            var authEc = ecGen.generateKeyPair();
            var anchor = new TrustAnchor("spon-audit-2026", authPq.getPublic(), authEc.getPublic());
            for (String sponsor : new String[]{SPON_A, SPON_B}) {
                var s = mandates.signer(sponsor);
                var att = KeyAttestation.issue(sponsor, s.keyId(), s.pq().getPublic(), s.ec().getPublic(),
                    Instant.now().minus(Duration.ofHours(1)), Instant.now().plus(Duration.ofDays(1)),
                    "spon-audit-2026", authPq.getPrivate(), authEc.getPrivate());
                exec(owner, "INSERT INTO participant_key_attestations(participant,key_id,attestation) VALUES ('"
                    + sponsor + "','" + s.keyId() + "','" + att.encode() + "') ON CONFLICT (participant,key_id) DO NOTHING");
            }
            SettlementProof proofA, proofB;
            try (var c = gateA.getConnection()) { proofA = SettlementProofs.load(c, SPON_A, t1); }
            try (var c = gateB.getConnection()) { proofB = SettlementProofs.load(c, SPON_B, t1); }
            var verifier = new SettlementVerifier(anchor, iso);
            var vSender = verifier.verify(proofA.encode(), SPON_A, SettlementVerifier.Role.SENDER);
            assertTrue(vSender.valid(), "sender proof must verify: " + vSender.reason());
            assertEquals(SPON_A, vSender.sender());
            assertEquals(SPON_B, vSender.receiver());
            assertEquals(IND_A1, vSender.debtorAgent());
            assertEquals(IND_B1, vSender.creditorAgent());
            var vReceiver = verifier.verify(proofB.encode(), SPON_B, SettlementVerifier.Role.RECEIVER);
            assertTrue(vReceiver.valid(), "receiver proof must verify: " + vReceiver.reason());
            assertEquals(IND_A1, vReceiver.debtorAgent());
            assertEquals(IND_B1, vReceiver.creditorAgent());
            assertEquals(vSender.dedupKey(), vReceiver.dedupKey());

            // Tampering DbtrAgt inside the signed pacs.008 payload MUST invalidate the cryptographic proof.
            byte[] tamperedBody = new String(proofA.instruction().body(), StandardCharsets.UTF_8)
                .replace("<MmbId>" + IND_A1 + "</MmbId>", "<MmbId>" + IND_A2 + "</MmbId>")
                .getBytes(StandardCharsets.UTF_8);
            var origIns = proofA.instruction();
            var tamperedIns = new SettlementProof.Signed(origIns.participant(), origIns.keyId(), origIns.operation(),
                origIns.requestId(), origIns.signedAt(), tamperedBody, origIns.pqSignature(), origIns.ecSignature(),
                origIns.mlDsaSpki(), origIns.ecdsaSpki(), origIns.attestation());
            var tamperedProof = new SettlementProof(proofA.transfer(), proofA.sender(), proofA.receiver(), proofA.amount(),
                proofA.journalShard(), proofA.journalSequence(), proofA.journalPrevious(), proofA.journalHash(),
                tamperedIns, proofA.acceptance());
            assertTrue(!verifier.verify(tamperedProof.encode(), SPON_A, SettlementVerifier.Role.SENDER).valid(),
                "tampered DbtrAgt must fail sponsor signature verification");

            // Runtime role ipn_app cannot call witness_sponsored_routing() (restricted to ipn_witness).
            refused(runtime, "42501", "SELECT * FROM witness_sponsored_routing('" + t1 + "')");
        } finally {
            exec(owner, "UPDATE ipn_settings SET value=" + prevCop + " WHERE key='name_confirmation_required'");
        }
    }

    private record Submitted(String msgId, IsoClearingProcessor.Result result) {}

    private Submitted submitSponsored(
            IsoProfile iso, IsoClearingProcessor processor,
            String instg, String instd, String dbtrAgt, String cdtrAgt, String amount) throws Exception {
        return submitSponsoredWithUetr(iso, processor, UUID.randomUUID(), instg, instd, dbtrAgt, cdtrAgt, amount);
    }

    private Submitted submitSponsoredWithUetr(
            IsoProfile iso, IsoClearingProcessor processor, UUID uetr,
            String instg, String instd, String dbtrAgt, String cdtrAgt, String amount) throws Exception {
        Instant now = Instant.now();
        String msgId = "MSG" + UUID.randomUUID().toString().replace("-", "").substring(0, 16);
        byte[] doc = pacs008Doc(uetr, msgId, instg, instd, dbtrAgt, cdtrAgt, amount, now);
        byte[] env = IsoEnvelope.pack(IsoEnvelope.header(instg, instd, IsoProfile.CREDIT, msgId, now), doc);
        var signer = mandates.signer(instg);
        UUID reqId = UUID.randomUUID();
        var signed = TestMandates.sign(signer, "pacs.008", reqId, now, env);
        var gw = mandates.gateway(instg, DebitMandates.iso20022(iso));
        boolean admitted = gw.authenticateTrustedFingerprint(instg, signer.cert(), signed.message(), signed.pq(), signed.ec());
        assertTrue(admitted, "gateway must admit signed sponsored pacs.008");
        mandates.verify(instg, reqId);
        return new Submitted(msgId, processor.process(instg, reqId));
    }

    private IsoClearingProcessor.Result acceptSponsored(
            IsoProfile iso, IsoClearingProcessor processor, String receiverSponsor, UUID uetr, String origMsgId) throws Exception {
        Instant now = Instant.now();
        String statusMsgId = "STS" + UUID.randomUUID().toString().replace("-", "").substring(0, 16);
        String xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
            + "<Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:pacs.002.001.10\"><FIToFIPmtStsRpt>"
            + "<GrpHdr><MsgId>" + statusMsgId + "</MsgId><CreDtTm>" + now + "</CreDtTm>"
            + agent("InstgAgt", receiverSponsor) + agent("InstdAgt", IsoProfile.SWITCH) + "</GrpHdr>"
            + "<TxInfAndSts><OrgnlGrpInf><OrgnlMsgId>" + origMsgId + "</OrgnlMsgId><OrgnlMsgNmId>" + IsoProfile.CREDIT + "</OrgnlMsgNmId></OrgnlGrpInf>"
            + "<OrgnlEndToEndId>E2E-" + origMsgId + "</OrgnlEndToEndId><OrgnlTxId>TX-" + origMsgId + "</OrgnlTxId><OrgnlUETR>" + uetr + "</OrgnlUETR>"
            + "<TxSts>ACSP</TxSts></TxInfAndSts></FIToFIPmtStsRpt></Document>";
        byte[] env = IsoEnvelope.pack(IsoEnvelope.header(receiverSponsor, IsoProfile.SWITCH, IsoProfile.STATUS, statusMsgId, now),
            xml.getBytes(StandardCharsets.UTF_8));
        var signer = mandates.signer(receiverSponsor);
        UUID reqId = UUID.randomUUID();
        var signed = TestMandates.sign(signer, "pacs.002", reqId, now, env);
        var gw = mandates.gateway(receiverSponsor, DebitMandates.iso20022(iso));
        assertTrue(gw.authenticateTrustedFingerprint(receiverSponsor, signer.cert(), signed.message(), signed.pq(), signed.ec()));
        mandates.verify(receiverSponsor, reqId);
        return processor.process(receiverSponsor, reqId);
    }

    private static byte[] pacs008Doc(UUID uetr, String msgId, String instg, String instd, String dbtrAgt, String cdtrAgt, String amount, Instant now) {
        String day = now.atZone(Settings.settlementZone()).toLocalDate().toString();
        String xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
            + "<Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08\"><FIToFICstmrCdtTrf>"
            + "<GrpHdr><MsgId>" + msgId + "</MsgId><CreDtTm>" + now + "</CreDtTm><NbOfTxs>1</NbOfTxs>"
            + "<SttlmInf><SttlmMtd>CLRG</SttlmMtd></SttlmInf>"
            + agent("InstgAgt", instg) + agent("InstdAgt", instd) + "</GrpHdr>"
            + "<CdtTrfTxInf><PmtId><EndToEndId>E2E-" + msgId + "</EndToEndId><TxId>TX-" + msgId + "</TxId><UETR>" + uetr + "</UETR></PmtId>"
            + "<IntrBkSttlmAmt Ccy=\"GHS\">" + amount + "</IntrBkSttlmAmt><IntrBkSttlmDt>" + day + "</IntrBkSttlmDt>"
            + "<ChrgBr>SLEV</ChrgBr><Dbtr><Nm>Ama Mensah</Nm></Dbtr><DbtrAcct><Id><Othr><Id>ACCT1</Id></Othr></Id></DbtrAcct>"
            + agent("DbtrAgt", dbtrAgt) + agent("CdtrAgt", cdtrAgt)
            + "<Cdtr><Nm>Kofi Boateng</Nm></Cdtr><CdtrAcct><Id><Othr><Id>ACCT2</Id></Othr></Id></CdtrAcct></CdtTrfTxInf>"
            + "<SplmtryData><Envlp><CustomerSecurity xmlns=\"urn:elepay:ipn:customer-security:v1\">"
            + "<Channel>DIGITAL</Channel><PayeeAddedAt>" + now.minusSeconds(86400) + "</PayeeAddedAt>"
            + "</CustomerSecurity></Envlp></SplmtryData>"
            + "</FIToFICstmrCdtTrf></Document>";
        return xml.getBytes(StandardCharsets.UTF_8);
    }

    private static String agent(String tag, String id) {
        return "<" + tag + "><FinInstnId><ClrSysMmbId><MmbId>" + id + "</MmbId></ClrSysMmbId></FinInstnId></" + tag + ">";
    }
}
