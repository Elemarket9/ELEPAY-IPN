package com.elepay.ipn.verification;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.elepay.ipn.authority.IndependentAuthority;
import com.elepay.ipn.clearing.IsoClearingProcessor;
import com.elepay.ipn.gateway.DebitMandates;
import com.elepay.ipn.iso.IsoEnvelope;
import com.elepay.ipn.iso.IsoProfile;
import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.ledger.JdbcClearingStore.Decision;
import com.elepay.ipn.proof.IdentityVerification;
import com.elepay.ipn.proof.KeyAttestation;
import com.elepay.ipn.proof.TrustAnchor;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Adversarial regression tests verifying the V110 source-audit remediation (V111):
 * 1. Sponsored institution account-token scoping (customer controls & fraud marks).
 * 2. Ghana Card identity attestation 4-agent cryptographic binding (v2 required for sponsored, v1 backward-compatible for direct).
 * 3. Independently verified beneficiary evidence for transaction-linked fraud marks.
 * 5. Fraud velocity undercounting under out-of-order event projection.
 * 6. Eliminating cross-participant maintenance lock contention in event projection.
 * (Finding 4 — independent witness verification of historical sponsorship versions, eligibility, and durable routing integrity — is verified in WitnessChecks.)
 */
@DisplayName("V111 security remediation adversarial suite")
class V111SecurityAuditAdversarialTest extends AdversarialFixture {

    @Test @DisplayName("1. sponsored account-token scoping prevents collisions across sibling indirects in customer_observe and fraud_marks")
    void sponsoredAccountTokenScoping() throws Exception {
        String sA = "SC1-SA", sB = "SC1-SB", sC = "SC1-SC", iA1 = "SC1-IA1", iB1 = "SC1-IB1", iB2 = "SC1-IB2";
        participant(sA, "50000"); participant(sB, "50000"); participant(sC, "50000");
        exec(owner, """
            INSERT INTO indirect_participants(indirect_id,sponsor,since,status,display_name,institution_type,
              per_transfer_limit,daily_limit,max_per_transfer_limit,max_daily_limit)
            VALUES ('SC1-IA1','SC1-SA',current_date,'ACTIVE','Indirect A1','FINTECH',10000,50000,10000,50000),
                   ('SC1-IB1','SC1-SB',current_date,'ACTIVE','Indirect B1','EMI',10000,50000,10000,50000),
                   ('SC1-IB2','SC1-SB',current_date,'ACTIVE','Indirect B2','EMI',10000,50000,10000,50000)
            ON CONFLICT (indirect_id) DO NOTHING""");

        var iso = new IsoProfile();
        var proc = new IsoClearingProcessor(runtime, iso);
        long prevCop = scalar(owner, "SELECT value FROM ipn_settings WHERE key='name_confirmation_required'").longValue();
        exec(owner, "UPDATE ipn_settings SET value=0 WHERE key='name_confirmation_required'");
        try {
            // Two sponsored transfers to identical account number "001234" at sibling indirects IND-B1 and IND-B2 under SPON-B.
            var t1 = submitPacs008(iso, null, proc, UUID.randomUUID(), sA, sB, iA1, iB1, "ACCT-P1", "001234", "25.00", "DIGITAL", null, null, null);
            assertNull(t1.error(), "t1 must reserve: " + t1.error());
            var t2 = submitPacs008(iso, null, proc, UUID.randomUUID(), sA, sB, iA1, iB2, "ACCT-P1", "001234", "25.00", "DIGITAL", null, null, null);
            assertNull(t2.error(), "t2 must reserve: " + t2.error());

            byte[] tok1 = queryBytes("SELECT payee_token FROM customer_payment_observations WHERE transfer=?", t1.uetr());
            byte[] tok2 = queryBytes("SELECT payee_token FROM customer_payment_observations WHERE transfer=?", t2.uetr());
            assertFalse(java.util.Arrays.equals(tok1, tok2),
                "identical account numbers at sibling indirects IND-B1 and IND-B2 MUST NOT produce colliding payee_token");

            // Fraud marks scoped to (SPON-B, IND-B1, "001234") MUST NOT collide with (SPON-B, IND-B2, "001234") or (SPON-B, SPON-B, "001234").
            var gateA = mandates.gatewayLogin(sA);
            var gateC = mandates.gatewayLogin(sC);
            try (var c = gateA.getConnection();
                 var p = c.prepareStatement("SELECT mark_id FROM gateway_fraud_mark_submit(?,?,?,?,?,NULL,?)")) {
                p.setString(1, sA); p.setString(2, sB); p.setString(3, "001234");
                p.setString(4, "MULE"); p.setString(5, "a".repeat(64)); p.setString(6, iB1);
                try (var r = p.executeQuery()) { assertTrue(r.next()); assertNotNull(r.getObject(1)); }
            }
            assertEquals("ADVISORY", fraudTier(gateC, sC, sB, "001234", iB1));
            assertEquals("NONE", fraudTier(gateC, sC, sB, "001234", iB2), "sibling indirect IND-B2 must not see IND-B1 fraud mark");
            assertEquals("NONE", fraudTier(gateC, sC, sB, "001234", null), "direct sponsor SPON-B must not see IND-B1 fraud mark");
        } finally {
            exec(owner, "UPDATE ipn_settings SET value=" + prevCop + " WHERE key='name_confirmation_required'");
        }
    }

    @Test @DisplayName("2. Ghana Card identity attestation requires v2 4-agent challenge for sponsored branch payments and rejects agent swap")
    void ghanaCardFourAgentBinding() throws Exception {
        String sA = "SC2-SA", sB = "SC2-SB", iA1 = "SC2-IA1", iB1 = "SC2-IB1", iB2 = "SC2-IB2";
        participant(sA, "50000"); participant(sB, "50000");
        exec(owner, """
            INSERT INTO indirect_participants(indirect_id,sponsor,since,status,display_name,institution_type,
              per_transfer_limit,daily_limit,max_per_transfer_limit,max_daily_limit)
            VALUES ('SC2-IA1','SC2-SA',current_date,'ACTIVE','Branch A1','FINTECH',10000,50000,10000,50000),
                   ('SC2-IB1','SC2-SB',current_date,'ACTIVE','Branch B1','EMI',10000,50000,10000,50000),
                   ('SC2-IB2','SC2-SB',current_date,'ACTIVE','Branch B2','EMI',10000,50000,10000,50000)
            ON CONFLICT (indirect_id) DO NOTHING""");

        KeyPair schemePq = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
        KeyPairGenerator ecGen = KeyPairGenerator.getInstance("EC");
        ecGen.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair schemeEc = ecGen.generateKeyPair();
        var anchor = new TrustAnchor("aud2-scheme", schemePq.getPublic(), schemeEc.getPublic());
        KeyPair ivspPq = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
        KeyPair ivspEc = ecGen.generateKeyPair();
        String provider = "IVSP-AUD2", kid = "ivsp-k1";
        String ivspAtt = KeyAttestation.issue(KeyAttestation.Role.IDENTITY_PROVIDER, provider, kid,
            ivspPq.getPublic(), ivspEc.getPublic(), Instant.now().minus(Duration.ofHours(1)),
            Instant.now().plus(Duration.ofDays(1)), "aud2-scheme", schemePq.getPrivate(), schemeEc.getPrivate()).encode();

        exec(owner, "DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='test_sc2_authority') THEN "
            + "CREATE ROLE test_sc2_authority LOGIN IN ROLE ipn_authority CONNECTION LIMIT 4 PASSWORD 'disposable-sc2-auth'; END IF; END $$");
        var authDs = new org.postgresql.ds.PGSimpleDataSource();
        authDs.setURL(System.getenv("IPN_OWNER_URL"));
        authDs.setUser("test_sc2_authority");
        authDs.setPassword("disposable-sc2-auth");

        var iso = new IsoProfile();
        var authority = new IndependentAuthority(authDs, iso, false, anchor);
        var proc = new IsoClearingProcessor(runtime, iso);
        long prevCop = scalar(owner, "SELECT value FROM ipn_settings WHERE key='name_confirmation_required'").longValue();
        exec(owner, "UPDATE ipn_settings SET value=0 WHERE key='name_confirmation_required'");
        try {
            // 1. Legacy v1 2-agent challenge MUST be rejected for a sponsored branch payment.
            UUID uV1 = UUID.randomUUID(), ref1 = UUID.randomUUID();
            Instant vAt1 = Instant.now();
            String chV1 = IdentityVerification.challenge(sA, uV1, new BigDecimal("50.00"), sB, "LOCAL:P1", "LOCAL:C1");
            String attV1 = IdentityVerification.issue(ref1, provider, sA, "GHANA_CARD", vAt1, chV1,
                "a".repeat(64), kid, ivspPq.getPublic(), ivspEc.getPublic(), ivspAtt, ivspPq.getPrivate(), ivspEc.getPrivate()).encode();
            var rLegacy = submitPacs008(iso, authority, proc, uV1, sA, sB, iA1, iB1, "P1", "C1", "50.00", "BRANCH", ref1, vAt1, attV1);
            assertNotNull(rLegacy.error(), "sponsored branch payment MUST reject legacy 2-agent v1 Ghana Card challenge");

            // 2. Valid v2 4-agent challenge for (sA, sB, iA1, iB1) reused with swapped CdtrAgt = iB2 MUST be rejected.
            UUID uSwap = UUID.randomUUID(), refSwap = UUID.randomUUID();
            Instant vAtSwap = Instant.now();
            String chV2Orig = IdentityVerification.challengeV2(sA, sB, iA1, iB1, uSwap, new BigDecimal("50.00"), "LOCAL:P1", "LOCAL:C1");
            String attSwap = IdentityVerification.issue(refSwap, provider, sA, "GHANA_CARD", vAtSwap, chV2Orig,
                "c".repeat(64), kid, ivspPq.getPublic(), ivspEc.getPublic(), ivspAtt, ivspPq.getPrivate(), ivspEc.getPrivate()).encode();
            var rSwapped = submitPacs008(iso, authority, proc, uSwap, sA, sB, iA1, iB2, "P1", "C1", "50.00", "BRANCH", refSwap, vAtSwap, attSwap);
            assertNotNull(rSwapped.error(), "v2 Ghana Card attestation bound to IND-B1 MUST be rejected if CdtrAgt is swapped to IND-B2");

            // 3. Matching v2 4-agent challenge for (sA, sB, iA1, iB1) MUST succeed.
            UUID uV2 = UUID.randomUUID(), ref2 = UUID.randomUUID();
            Instant vAt2 = Instant.now();
            String chV2 = IdentityVerification.challengeV2(sA, sB, iA1, iB1, uV2, new BigDecimal("50.00"), "LOCAL:P1", "LOCAL:C1");
            String attV2 = IdentityVerification.issue(ref2, provider, sA, "GHANA_CARD", vAt2, chV2,
                "d".repeat(64), kid, ivspPq.getPublic(), ivspEc.getPublic(), ivspAtt, ivspPq.getPrivate(), ivspEc.getPrivate()).encode();
            var rV2 = submitPacs008(iso, authority, proc, uV2, sA, sB, iA1, iB1, "P1", "C1", "50.00", "BRANCH", ref2, vAt2, attV2);
            assertNull(rV2.error(), "sponsored branch payment with matching v2 4-agent challenge must succeed: " + rV2.error());

            // 4. Direct-only branch payment with legacy v1 challenge MUST remain backward-compatible.
            UUID uDirect = UUID.randomUUID(), refDirect = UUID.randomUUID();
            Instant vAtDirect = Instant.now();
            String chDirect = IdentityVerification.challenge(sA, uDirect, new BigDecimal("50.00"), sB, "LOCAL:P1", "LOCAL:C1");
            String attDirect = IdentityVerification.issue(refDirect, provider, sA, "GHANA_CARD", vAtDirect, chDirect,
                "b".repeat(64), kid, ivspPq.getPublic(), ivspEc.getPublic(), ivspAtt, ivspPq.getPrivate(), ivspEc.getPrivate()).encode();
            var rDirect = submitPacs008(iso, authority, proc, uDirect, sA, sB, sA, sB, "P1", "C1", "50.00", "BRANCH", refDirect, vAtDirect, attDirect);
            assertNull(rDirect.error(), "direct-only branch payment with v1 challenge must remain backward-compatible: " + rDirect.error());
        } finally {
            exec(owner, "UPDATE ipn_settings SET value=" + prevCop + " WHERE key='name_confirmation_required'");
        }
    }

    @Test @DisplayName("3. transaction-linked fraud marks fail closed without independently verified settled pacs.008 beneficiary evidence")
    void fraudMarkRequiresVerifiedBeneficiaryEvidence() throws Exception {
        String a = "SC3-A", tgt = "SC3-T";
        participant(a, "5000"); participant(tgt, "5000");
        var gateA = mandates.gatewayLogin(a);

        // Non-pacs.008 transfer (no customer_payment_observations row and no pacs.008 payee): linking an innocent account MUST be refused!
        UUID tNative = UUID.randomUUID();
        mandates.reserve(store, a, tgt, tNative, "10.00");
        mandates.decide(store, tgt, tNative, Decision.ACCEPT);
        refused(gateA, "42501", "SELECT * FROM gateway_fraud_mark_submit('" + a + "','" + tgt + "','009999999','MULE','"
            + "a".repeat(64) + "','" + tNative + "')");
    }

    @Test @DisplayName("5. out-of-order event projection never undercounts fraud velocity in risk_evaluate")
    void outOfOrderProjectionDoesNotUndercountRiskVelocity() throws Exception {
        String a = "SC5-A", b = "SC5-B";
        participant(a, "50000"); participant(b, "50000");
        exec(owner, "SELECT ipn_set_position_stripes('" + a + "', 16)");
        exec(owner, "INSERT INTO risk_policy_v1 VALUES('" + a + "',5000,3,3,3,0,90) ON CONFLICT (participant) DO UPDATE "
            + "SET burst_count=3, repeat_count=3, fanout_count=3");
        exec(owner, "DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='test_sc5_risk_worker') THEN "
            + "CREATE ROLE test_sc5_risk_worker LOGIN IN ROLE ipn_risk_worker CONNECTION LIMIT 4 PASSWORD 'disposable-sc5-risk'; END IF; END $$");
        var riskWorker = new org.postgresql.ds.PGSimpleDataSource();
        riskWorker.setURL(System.getenv("IPN_OWNER_URL"));
        riskWorker.setUser("test_sc5_risk_worker");
        riskWorker.setPassword("disposable-sc5-risk");

        // Warm-up reservation initializes participant_daily_usage rows for today (steady-state behavior).
        UUID u0 = UUID.randomUUID();
        mandates.reserve(store, a, b, u0, "10.00");
        assertTrue(scalar(riskWorker, "SELECT risk_evaluate('" + a + "')").intValue() >= 0);

        UUID u1 = UUID.randomUUID(), u2 = UUID.randomUUID();
        mandates.authorize(a, b, u1, "10.00");
        mandates.authorize(a, b, u2, "10.00");

        // Start tx1 (earlier emitted_at T1), then commit tx2 (later emitted_at T2 > T1) BEFORE tx1 commits.
        try (Connection tx1 = runtime.getConnection()) {
            tx1.setAutoCommit(false);
            store.boundTo(tx1).reserve(a, b, u1, "10.00");
            Thread.sleep(15);
            // Commit tx2 on a separate stripe (16 stripes makes collision negligible; short lock_timeout retries fast).
            UUID u2Use = u2;
            boolean tx2Committed = false;
            SQLException lastLock = null;
            for (int attempt = 0; attempt < 8; attempt++) {
                try (Connection tx2 = runtime.getConnection()) {
                    tx2.setAutoCommit(false);
                    try (var st = tx2.createStatement()) { st.execute("SET LOCAL lock_timeout = '100ms'"); }
                    store.boundTo(tx2).reserve(a, b, u2Use, "10.00");
                    tx2.commit();
                    tx2Committed = true;
                    break;
                } catch (SQLException lock) {
                    lastLock = lock;
                    u2Use = UUID.randomUUID();
                    mandates.authorize(a, b, u2Use, "10.00");
                }
            }
            assertTrue(tx2Committed, "tx2 must commit while tx1 is open; last error=" + lastLock);
            // Evaluate tx2 first (projects u2 at S2 with T2).
            int score2 = scalar(riskWorker, "SELECT risk_evaluate('" + a + "')").intValue();
            assertTrue(score2 >= 0, "risk_evaluate must process committed tx2 (got " + score2 + ")");

            // Now commit tx1 (projects u1 at S1 > S2, originally stamped T1 < T2).
            tx1.commit();
            int score1 = scalar(riskWorker, "SELECT risk_evaluate('" + a + "')").intValue();
            assertTrue(score1 >= 35, "third reservation MUST trigger VELOCITY_BURST + REPEATED_CORRIDOR (got score=" + score1 + ")");
            long recent = scalar(owner, "SELECT (features->>'recentCount')::bigint FROM risk_assessments_v1 WHERE transfer='" + u1 + "'").longValue();
            assertEquals(3L, recent, "out-of-order projection MUST NOT undercount recentCount");
        }
    }

    @Test @DisplayName("6. maintenance event projection isolates locks per participant (no cross-participant lock accumulation)")
    void maintenanceProjectionIsolatesLocksPerParticipant() throws Exception {
        String a = "SC6-A", b = "SC6-B", c = "SC6-C", d = "SC6-D";
        participant(a, "10000"); participant(b, "10000"); participant(c, "10000"); participant(d, "10000");
        UUID init1 = UUID.randomUUID(), init2 = UUID.randomUUID();
        mandates.reserve(store, a, b, init1, "1.00");
        mandates.reserve(store, c, d, init2, "1.00");
        assertTrue(store.reconcile());

        UUID u1 = UUID.randomUUID(), u2 = UUID.randomUUID();
        mandates.reserve(store, a, b, u1, "2.00");
        mandates.reserve(store, c, d, u2, "2.00");

        try (Connection holder = owner.getConnection()) {
            holder.setAutoCommit(false);
            try (var st = holder.createStatement()) {
                st.execute("SELECT 1 FROM participant_event_cursor WHERE recipient='" + d + "' FOR UPDATE");
            }
            var started = new CountDownLatch(1);
            var pool = Executors.newSingleThreadExecutor();
            var fut = pool.submit(() -> {
                started.countDown();
                try { return store.reconcile(); } catch (Exception e) { return false; }
            });
            try {
                started.await(5, TimeUnit.SECONDS);
                Thread.sleep(150);
                // SC6-A's cursor MUST NOT be locked while SC6-D is contended!
                try (Connection probe = owner.getConnection(); var st = probe.createStatement()) {
                    st.execute("SELECT 1 FROM participant_event_cursor WHERE recipient='" + a + "' FOR UPDATE NOWAIT");
                }
            } finally {
                holder.rollback();
                pool.shutdownNow();
                fut.get(15, TimeUnit.SECONDS);
            }
        }
    }

    private static String fraudTier(javax.sql.DataSource gate, String actor, String target, String acct, String targetInst) throws SQLException {
        try (var c = gate.getConnection();
             var p = c.prepareStatement("SELECT risk_tier FROM gateway_fraud_mark_query(?,?,?,?)")) {
            p.setString(1, actor); p.setString(2, target); p.setString(3, acct); p.setString(4, targetInst);
            try (var r = p.executeQuery()) { assertTrue(r.next()); return r.getString(1); }
        }
    }

    private IsoClearingProcessor.Result submitPacs008(
            IsoProfile iso, IndependentAuthority customAuth, IsoClearingProcessor proc,
            UUID uetr, String instg, String instd, String dbtrAgt, String cdtrAgt,
            String dbtrAcct, String cdtrAcct, String amount, String channel,
            UUID verRef, Instant verAt, String attestation) throws Exception {
        Instant now = Instant.now();
        String msgId = "AUD" + UUID.randomUUID().toString().replace("-", "").substring(0, 16);
        String day = now.atZone(Settings.settlementZone()).toLocalDate().toString();
        String branchTags = "BRANCH".equals(channel)
            ? "<VerificationMethod>NIA_IVSP_BIOMETRIC</VerificationMethod><DocumentType>GHANA_CARD</DocumentType>"
              + "<VerificationRef>" + verRef + "</VerificationRef><VerifiedAt>" + verAt + "</VerifiedAt>"
              + "<IdentityAttestation>" + attestation + "</IdentityAttestation>"
            : "";
        String xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
            + "<Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08\"><FIToFICstmrCdtTrf>"
            + "<GrpHdr><MsgId>" + msgId + "</MsgId><CreDtTm>" + now + "</CreDtTm><NbOfTxs>1</NbOfTxs>"
            + "<SttlmInf><SttlmMtd>CLRG</SttlmMtd></SttlmInf>"
            + agent("InstgAgt", instg) + agent("InstdAgt", instd) + "</GrpHdr>"
            + "<CdtTrfTxInf><PmtId><EndToEndId>E2E-" + msgId + "</EndToEndId><TxId>TX-" + msgId + "</TxId><UETR>" + uetr + "</UETR></PmtId>"
            + "<IntrBkSttlmAmt Ccy=\"GHS\">" + amount + "</IntrBkSttlmAmt><IntrBkSttlmDt>" + day + "</IntrBkSttlmDt>"
            + "<ChrgBr>SLEV</ChrgBr><Dbtr><Nm>Ama Mensah</Nm></Dbtr><DbtrAcct><Id><Othr><Id>" + dbtrAcct + "</Id></Othr></Id></DbtrAcct>"
            + agent("DbtrAgt", dbtrAgt) + agent("CdtrAgt", cdtrAgt)
            + "<Cdtr><Nm>Kofi Boateng</Nm></Cdtr><CdtrAcct><Id><Othr><Id>" + cdtrAcct + "</Id></Othr></Id></CdtrAcct></CdtTrfTxInf>"
            + "<SplmtryData><Envlp><CustomerSecurity xmlns=\"urn:elepay:ipn:customer-security:v1\">"
            + "<Channel>" + channel + "</Channel><PayeeAddedAt>" + now.minusSeconds(86400) + "</PayeeAddedAt>" + branchTags
            + "</CustomerSecurity></Envlp></SplmtryData></FIToFICstmrCdtTrf></Document>";
        byte[] env = IsoEnvelope.pack(IsoEnvelope.header(instg, instd, IsoProfile.CREDIT, msgId, now), xml.getBytes(StandardCharsets.UTF_8));
        var signer = mandates.signer(instg);
        UUID reqId = UUID.randomUUID();
        var signed = TestMandates.sign(signer, "pacs.008", reqId, now, env);
        assertTrue(mandates.gateway(instg, DebitMandates.iso20022(iso)).authenticateTrustedFingerprint(instg, signer.cert(), signed.message(), signed.pq(), signed.ec()));
        if (customAuth != null) customAuth.verify(instg, reqId);
        else mandates.verify(instg, reqId);
        return proc.process(instg, reqId);
    }

    private static String agent(String tag, String id) {
        return "<" + tag + "><FinInstnId><ClrSysMmbId><MmbId>" + id + "</MmbId></ClrSysMmbId></FinInstnId></" + tag + ">";
    }

    private byte[] queryBytes(String sql, UUID id) throws SQLException {
        try (var c = owner.getConnection(); var p = c.prepareStatement(sql)) {
            p.setObject(1, id);
            try (var r = p.executeQuery()) { assertTrue(r.next()); return r.getBytes(1); }
        }
    }
}
