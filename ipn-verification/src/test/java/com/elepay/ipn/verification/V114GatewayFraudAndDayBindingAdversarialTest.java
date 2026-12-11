package com.elepay.ipn.verification;

import com.elepay.ipn.clearing.IsoClearingProcessor;
import com.elepay.ipn.gateway.DebitMandates;
import com.elepay.ipn.gateway.NativeParticipantApi;
import com.elepay.ipn.gateway.ParticipantAuthenticator;
import com.elepay.ipn.iso.IsoEnvelope;
import com.elepay.ipn.iso.IsoProfile;
import com.elepay.ipn.kernel.Database;
import com.elepay.ipn.kernel.Settings;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.postgresql.ds.PGSimpleDataSource;

import javax.sql.DataSource;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.time.Instant;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

@DisplayName("V114 gateway allowlist, fraud account normalization, dispute scheme review, and exact charged_business_day release")
final class V114GatewayFraudAndDayBindingAdversarialTest {
    private static PGSimpleDataSource owner;
    private static DataSource runtime;
    private static TestMandates mandates;
    private static IsoProfile profile;

    @BeforeAll
    static void setup() throws Exception {
        owner = Database.dataSource("IPN_OWNER");
        runtime = Database.dataSource("IPN_DB");
        mandates = new TestMandates(owner);
        profile = new IsoProfile();
    }

    @Test
    @DisplayName("1. HIGH: ParticipantAuthenticator + NativeParticipantApi accept liquidity.forecast, disputes, fraud marks, and sponsor controls")
    void gatewayAuthenticatorAllowsAllV104ToV107Operations() throws Exception {
        String a = "V114-A", b = "V114-B", ind = "V114-IND";
        exec(owner, "INSERT INTO participants(id,daily_limit,per_transfer) VALUES('" + a + "',100000,10000),('" + b + "',100000,10000) ON CONFLICT DO NOTHING");
        exec(owner, "INSERT INTO positions(participant,opening,available) VALUES('" + a + "',50000,50000),('" + b + "',50000,50000) ON CONFLICT DO NOTHING");
        exec(owner, "INSERT INTO indirect_participants(indirect_id,sponsor,since,display_name,per_transfer_limit,daily_limit,max_per_transfer_limit,max_daily_limit) "
                + "VALUES('" + ind + "','" + a + "',current_date,'V114 Fintech',500,2000,1000,5000) ON CONFLICT DO NOTHING");

        var signerA = mandates.signer(a);
        var authA = mandates.gateway(a, DebitMandates.iso20022(profile));
        var apiA = new NativeParticipantApi(mandates.gatewayLogin(a));

        // Liquidity forecast
        var fc = invokeNative(authA, apiA, signerA, a, "ipn.liquidity.forecast", a.getBytes(StandardCharsets.US_ASCII));
        assertEquals(200, fc.status(), "ipn.liquidity.forecast must authenticate and succeed");

        // Disputes list
        var dl = invokeNative(authA, apiA, signerA, a, "ipn.disputes.list", "0".getBytes(StandardCharsets.US_ASCII));
        assertEquals(200, dl.status(), "ipn.disputes.list must authenticate and succeed");

        // Fraud mark submit + query over authenticated gateway API
        byte[] submitBody = (b + "|024 555 0199|MULE|" + "a".repeat(64) + "|-").getBytes(StandardCharsets.UTF_8);
        var fs = invokeNative(authA, apiA, signerA, a, "ipn.fraud.mark.submit", submitBody);
        assertEquals(201, fs.status(), "ipn.fraud.mark.submit must authenticate and succeed: " + fs.json());
        assertTrue(fs.json().contains("markId"));

        byte[] queryBody = (b + "|0245550199").getBytes(StandardCharsets.UTF_8);
        var fq = invokeNative(authA, apiA, signerA, a, "ipn.fraud.mark.query", queryBody);
        assertEquals(200, fq.status(), "ipn.fraud.mark.query must authenticate and succeed: " + fq.json());
        assertTrue(fq.json().contains("\"riskTier\":\"ADVISORY\""), "normalized query must find spaced mark: " + fq.json());

        // Sponsor controls: list, suspend, resume, limits
        var sl = invokeNative(authA, apiA, signerA, a, "ipn.sponsor.indirect.list", a.getBytes(StandardCharsets.US_ASCII));
        assertEquals(200, sl.status(), "ipn.sponsor.indirect.list must succeed");
        assertTrue(sl.json().contains(ind));

        var ss = invokeNative(authA, apiA, signerA, a, "ipn.sponsor.indirect.suspend", ind.getBytes(StandardCharsets.UTF_8));
        assertEquals(200, ss.status(), "ipn.sponsor.indirect.suspend must succeed");

        var sr = invokeNative(authA, apiA, signerA, a, "ipn.sponsor.indirect.resume", ind.getBytes(StandardCharsets.UTF_8));
        assertEquals(200, sr.status(), "ipn.sponsor.indirect.resume must succeed");

        var slim = invokeNative(authA, apiA, signerA, a, "ipn.sponsor.indirect.limits", (ind + "|400|1500").getBytes(StandardCharsets.UTF_8));
        assertEquals(200, slim.status(), "ipn.sponsor.indirect.limits must succeed");
    }

    @Test
    @DisplayName("2. MEDIUM: fraud_account_token normalizes spaces, hyphens, and IBAN case across submit and query")
    void fraudMarksMatchAcrossFormattingVariations() throws Exception {
        String r1 = "V114-R1", r2 = "V114-R2", tgt = "V114-TGT";
        exec(owner, "INSERT INTO participants(id) VALUES('" + r1 + "'),('" + r2 + "'),('" + tgt + "') ON CONFLICT DO NOTHING");
        var gateR1 = mandates.gatewayLogin(r1);
        var gateR2 = mandates.gatewayLogin(r2);

        // Local number with spaces vs hyphens vs compact digits
        exec(gateR1, "SELECT * FROM gateway_fraud_mark_submit('" + r1 + "','" + tgt + "','024 123 4567','MULE','" + "b".repeat(64) + "',NULL)");
        assertEquals("ADVISORY", fraudTier(gateR2, r2, tgt, "0241234567"));
        assertEquals("ADVISORY", fraudTier(gateR2, r2, tgt, "024-123-4567"));

        // Lowercase spaced IBAN vs uppercase compact IBAN
        exec(gateR1, "SELECT * FROM gateway_fraud_mark_submit('" + r1 + "','" + tgt + "','gh29 abcd 1234 5678 9012 34','APP_SCAM','" + "c".repeat(64) + "',NULL)");
        assertEquals("ADVISORY", fraudTier(gateR2, r2, tgt, "GH29ABCD12345678901234"));
    }

    @Test
    @DisplayName("3. LOW-MEDIUM: unreviewed target disputes cannot poison reporter track record; scheme review can overrule or uphold")
    void fraudDisputeRequiresSchemeReviewToAffectReporterHealth() throws Exception {
        String r1 = "V114-D1", r2 = "V114-D2", tgt = "V114-DT";
        exec(owner, "INSERT INTO participants(id) VALUES('" + r1 + "'),('" + r2 + "'),('" + tgt + "') ON CONFLICT DO NOTHING");
        var gateR1 = mandates.gatewayLogin(r1);
        var gateR2 = mandates.gatewayLogin(r2);
        var gateT = mandates.gatewayLogin(tgt);

        // Create a dedicated scheme operator role for review
        exec(owner, "DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='test_v114_maker') THEN "
                + "CREATE ROLE test_v114_maker LOGIN IN ROLE ipn_maker CONNECTION LIMIT 4 PASSWORD 'disposable-v114'; END IF; END $$");
        var maker = new PGSimpleDataSource();
        maker.setURL(System.getenv("IPN_OWNER_URL"));
        maker.setUser("test_v114_maker");
        maker.setPassword("disposable-v114");

        // r1 submits 5 marks; target disputes all 5 (trying to poison r1's retraction-guard health).
        UUID targetMark = null;
        for (int i = 0; i < 5; i++) {
            UUID mid = scalarUuid(gateR1, "SELECT mark_id FROM gateway_fraud_mark_submit('" + r1 + "','" + tgt + "','ACCT-P" + i + "','MULE','" + "e".repeat(64) + "',NULL)");
            exec(gateT, "SELECT gateway_fraud_mark_dispute('" + tgt + "','" + mid + "')");
            if (i == 0) targetMark = mid;
        }
        // r2 also reports ACCT-P0. Pending dispute on targetMark keeps ACCT-P0 at ADVISORY.
        exec(gateR2, "SELECT * FROM gateway_fraud_mark_submit('" + r2 + "','" + tgt + "','ACCT-P0','MULE','" + "f".repeat(64) + "',NULL)");
        assertEquals("ADVISORY", fraudTier(gateR2, r2, tgt, "ACCT-P0"));

        // Scheme operator OVERRULES the target's dispute on targetMark -> r1 was NOT poisoned by the other 4 unreviewed disputes, so ACCT-P0 becomes CORROBORATED!
        exec(maker, "SELECT scheme_fraud_mark_review_dispute('" + targetMark + "','OVERRULED')");
        assertEquals("CORROBORATED", fraudTier(gateR2, r2, tgt, "ACCT-P0"),
                "overruled dispute must restore corroboration and unreviewed disputes must not poison reporter health");
    }

    @Test
    @DisplayName("4. LOW: V114 releases rejected sponsored daily usage against persisted charged_business_day even if settlement_timezone changes")
    void rejectedSponsoredTransferReleasesExactChargedBusinessDayAcrossTimezoneChange() throws Exception {
        String sA = "V114-SA", sB = "V114-SB", ind = "V114-SI";
        exec(owner, "INSERT INTO participants(id,daily_limit,per_transfer) VALUES('" + sA + "',100000,10000),('" + sB + "',100000,10000) ON CONFLICT DO NOTHING");
        exec(owner, "INSERT INTO positions(participant,opening,available) VALUES('" + sA + "',50000,50000),('" + sB + "',50000,50000) ON CONFLICT DO NOTHING");
        exec(owner, "INSERT INTO indirect_participants(indirect_id,sponsor,since,display_name,per_transfer_limit,daily_limit,max_per_transfer_limit,max_daily_limit) "
                + "VALUES('" + ind + "','" + sA + "',current_date,'V114 TZ Bank',100,100,1000,1000) ON CONFLICT DO NOTHING");

        var proc = new IsoClearingProcessor(runtime, profile);
        int prevCop = scalar(owner, "SELECT value FROM ipn_settings WHERE key='name_confirmation_required'").intValue();
        String prevTz = scalarString(owner, "SELECT value FROM ipn_text_settings WHERE key='settlement_timezone'");
        exec(owner, "UPDATE ipn_settings SET value=0 WHERE key='name_confirmation_required'");
        try {
            // Reserve under Pacific/Kiritimati (UTC+14), then switch settlement_timezone to Pacific/Midway (UTC-11) — 25 hours apart, guaranteed different calendar date!
            exec(owner, "UPDATE ipn_text_settings SET value='Pacific/Kiritimati' WHERE key='settlement_timezone'");
            UUID u1 = UUID.randomUUID();
            String msg1 = "V114Z" + UUID.randomUUID().toString().replace("-", "").substring(0, 13);
            var r1 = submitSponsoredPacs008(proc, u1, msg1, sA, sB, ind, sB, "100.00");
            assertNull(r1.error(), "reservation must succeed: " + r1.error());
            String chargedDay = scalarString(owner, "SELECT charged_business_day::text FROM transfer_sponsored_routing WHERE transfer='" + u1 + "'");
            assertNotNull(chargedDay, "charged_business_day must be persisted");

            exec(owner, "UPDATE ipn_text_settings SET value='Pacific/Midway' WHERE key='settlement_timezone'");
            var d1 = submitPacs002(proc, sB, u1, msg1, "RJCT", "MS03");
            assertNull(d1.error(), "RJCT pacs.002 must succeed: " + d1.error());

            assertEquals(0, BigDecimal.ZERO.compareTo(scalar(owner,
                    "SELECT admitted FROM indirect_daily_usage WHERE indirect_id='" + ind + "' AND business_day='" + chargedDay + "'::date")),
                    "indirect_daily_usage must be released on the exact charged_business_day despite timezone change");
            assertEquals(0, BigDecimal.ZERO.compareTo(scalar(owner,
                    "SELECT admitted FROM sponsor_indirect_daily_usage WHERE sponsor='" + sA + "' AND business_day='" + chargedDay + "'::date")),
                    "sponsor_indirect_daily_usage must be released on the exact charged_business_day despite timezone change");
        } finally {
            exec(owner, "UPDATE ipn_text_settings SET value='" + prevTz + "' WHERE key='settlement_timezone'");
            exec(owner, "UPDATE ipn_settings SET value=" + prevCop + " WHERE key='name_confirmation_required'");
        }
    }

    private static NativeParticipantApi.Reply invokeNative(
            ParticipantAuthenticator auth, NativeParticipantApi api, TestMandates.Signer signer, String actor, String op, byte[] body) throws Exception {
        UUID reqId = UUID.randomUUID();
        Instant now = Instant.now();
        var signed = TestMandates.sign(signer, op, reqId, now, body);
        assertTrue(auth.authenticateTrustedFingerprint(actor, signer.cert(), signed.message(), signed.pq(), signed.ec()),
                "ParticipantAuthenticator must accept operation " + op);
        return api.respond(signed.message());
    }

    private IsoClearingProcessor.Result submitSponsoredPacs008(
            IsoClearingProcessor proc, UUID uetr, String msgId, String instg, String instd, String dbtrAgt, String cdtrAgt, String amount) throws Exception {
        Instant now = Instant.now();
        String day = now.atZone(Settings.settlementZone()).toLocalDate().toString();
        String xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                + "<Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08\"><FIToFICstmrCdtTrf>"
                + "<GrpHdr><MsgId>" + msgId + "</MsgId><CreDtTm>" + now + "</CreDtTm><NbOfTxs>1</NbOfTxs>"
                + "<SttlmInf><SttlmMtd>CLRG</SttlmMtd></SttlmInf>"
                + agent("InstgAgt", instg) + agent("InstdAgt", instd) + "</GrpHdr>"
                + "<CdtTrfTxInf><PmtId><EndToEndId>E2E-" + msgId + "</EndToEndId><TxId>TX-" + msgId + "</TxId><UETR>" + uetr + "</UETR></PmtId>"
                + "<IntrBkSttlmAmt Ccy=\"GHS\">" + amount + "</IntrBkSttlmAmt><IntrBkSttlmDt>" + day + "</IntrBkSttlmDt>"
                + "<ChrgBr>SLEV</ChrgBr><Dbtr><Nm>Ama</Nm></Dbtr><DbtrAcct><Id><Othr><Id>ACCT1</Id></Othr></Id></DbtrAcct>"
                + agent("DbtrAgt", dbtrAgt) + agent("CdtrAgt", cdtrAgt)
                + "<Cdtr><Nm>Kofi</Nm></Cdtr><CdtrAcct><Id><Othr><Id>ACCT2</Id></Othr></Id></CdtrAcct></CdtTrfTxInf>"
                + "<SplmtryData><Envlp><CustomerSecurity xmlns=\"urn:elepay:ipn:customer-security:v1\">"
                + "<Channel>DIGITAL</Channel><PayeeAddedAt>" + now.minusSeconds(86400) + "</PayeeAddedAt>"
                + "</CustomerSecurity></Envlp></SplmtryData></FIToFICstmrCdtTrf></Document>";
        byte[] env = IsoEnvelope.pack(IsoEnvelope.header(instg, instd, IsoProfile.CREDIT, msgId, now), xml.getBytes(StandardCharsets.UTF_8));
        var signer = mandates.signer(instg);
        UUID reqId = UUID.randomUUID();
        var signed = TestMandates.sign(signer, "pacs.008", reqId, now, env);
        assertTrue(mandates.gateway(instg, DebitMandates.iso20022(profile))
                .authenticateTrustedFingerprint(instg, signer.cert(), signed.message(), signed.pq(), signed.ec()));
        mandates.verify(instg, reqId);
        return proc.process(instg, reqId);
    }

    private IsoClearingProcessor.Result submitPacs002(
            IsoClearingProcessor proc, String receiverSponsor, UUID uetr, String origMsgId, String txSts, String reason) throws Exception {
        Instant now = Instant.now();
        String statusMsgId = "STS" + UUID.randomUUID().toString().replace("-", "").substring(0, 15);
        String rsnXml = reason == null ? "" : "<StsRsnInf><Rsn><Cd>" + reason + "</Cd></Rsn></StsRsnInf>";
        String xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                + "<Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:pacs.002.001.10\"><FIToFIPmtStsRpt>"
                + "<GrpHdr><MsgId>" + statusMsgId + "</MsgId><CreDtTm>" + now + "</CreDtTm>"
                + agent("InstgAgt", receiverSponsor) + agent("InstdAgt", IsoProfile.SWITCH) + "</GrpHdr>"
                + "<TxInfAndSts><OrgnlGrpInf><OrgnlMsgId>" + origMsgId + "</OrgnlMsgId><OrgnlMsgNmId>" + IsoProfile.CREDIT + "</OrgnlMsgNmId></OrgnlGrpInf>"
                + "<OrgnlEndToEndId>E2E-" + origMsgId + "</OrgnlEndToEndId><OrgnlTxId>TX-" + origMsgId + "</OrgnlTxId><OrgnlUETR>" + uetr + "</OrgnlUETR>"
                + "<TxSts>" + txSts + "</TxSts>" + rsnXml + "</TxInfAndSts></FIToFIPmtStsRpt></Document>";
        byte[] env = IsoEnvelope.pack(IsoEnvelope.header(receiverSponsor, IsoProfile.SWITCH, IsoProfile.STATUS, statusMsgId, now),
                xml.getBytes(StandardCharsets.UTF_8));
        var signer = mandates.signer(receiverSponsor);
        UUID reqId = UUID.randomUUID();
        var signed = TestMandates.sign(signer, "pacs.002", reqId, now, env);
        assertTrue(mandates.gateway(receiverSponsor, DebitMandates.iso20022(profile))
                .authenticateTrustedFingerprint(receiverSponsor, signer.cert(), signed.message(), signed.pq(), signed.ec()));
        mandates.verify(receiverSponsor, reqId);
        return proc.process(receiverSponsor, reqId);
    }

    private static String fraudTier(DataSource gate, String actor, String target, String acct) throws SQLException {
        try (var c = gate.getConnection();
             var p = c.prepareStatement("SELECT risk_tier FROM gateway_fraud_mark_query(?,?,?)")) {
            p.setString(1, actor); p.setString(2, target); p.setString(3, acct);
            try (var r = p.executeQuery()) { assertTrue(r.next()); return r.getString(1); }
        }
    }

    private static String agent(String tag, String id) {
        return "<" + tag + "><FinInstnId><ClrSysMmbId><MmbId>" + id + "</MmbId></ClrSysMmbId></FinInstnId></" + tag + ">";
    }

    private static void exec(DataSource ds, String sql) throws SQLException {
        try (var c = ds.getConnection(); var s = c.createStatement()) { s.execute(sql); }
    }

    private static BigDecimal scalar(DataSource ds, String sql) throws SQLException {
        try (var c = ds.getConnection(); var s = c.createStatement(); var r = s.executeQuery(sql)) {
            assertTrue(r.next());
            return r.getBigDecimal(1);
        }
    }

    private static String scalarString(DataSource ds, String sql) throws SQLException {
        try (var c = ds.getConnection(); var s = c.createStatement(); var r = s.executeQuery(sql)) {
            assertTrue(r.next());
            return r.getString(1);
        }
    }

    private static UUID scalarUuid(DataSource ds, String sql) throws SQLException {
        try (var c = ds.getConnection(); var s = c.createStatement(); var r = s.executeQuery(sql)) {
            assertTrue(r.next());
            return r.getObject(1, UUID.class);
        }
    }
}
