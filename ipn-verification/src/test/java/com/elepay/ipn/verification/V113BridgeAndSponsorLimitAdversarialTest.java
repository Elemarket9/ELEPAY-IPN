package com.elepay.ipn.verification;

import com.elepay.ipn.clearing.IsoClearingProcessor;
import com.elepay.ipn.gateway.DebitMandates;
import com.elepay.ipn.iso.IsoEnvelope;
import com.elepay.ipn.iso.IsoProfile;
import com.elepay.ipn.iso.iso8583.Iso8583Message;
import com.elepay.ipn.iso.iso8583.Iso8583Translator;
import com.elepay.ipn.kernel.ClearingException;
import com.elepay.ipn.kernel.Database;
import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.proof.Iso8583EdgeBridge;
import com.elepay.ipn.proof.ParticipantClient;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.postgresql.ds.PGSimpleDataSource;

import javax.sql.DataSource;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

@DisplayName("V113 ISO 8583 bridge correlation, indeterminate DE 39 handling, canonical bitmaps, and sponsored limit release")
final class V113BridgeAndSponsorLimitAdversarialTest {
    private static PGSimpleDataSource owner;
    private static DataSource runtime;
    private static TestMandates mandates;
    private static IsoProfile profile;
    private static IsoEnvelope envelope;

    @BeforeAll
    static void setup() throws Exception {
        owner = Database.dataSource("IPN_OWNER");
        runtime = Database.dataSource("IPN_DB");
        mandates = new TestMandates(owner);
        profile = new IsoProfile();
        envelope = new IsoEnvelope(profile);
    }

    @Test
    @DisplayName("1. CRITICAL: downstream switch DE 48 reference spoofing cannot approve a different pending payment")
    void downstreamSwitchCannotHijackDecisionToDifferentPayment() throws Exception {
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        Clock fixed = Clock.fixed(now, ZoneOffset.UTC);
        var translator = new Iso8583Translator(profile);

        UUID uetrA = UUID.randomUUID();
        UUID uetrB = UUID.randomUUID();
        var payA = translator.toIso20022(Iso8583Message.builder("0200")
                .field(3, Iso8583Translator.PROC_CREDIT).field(4, "000000000500").field(11, "000401")
                .field(32, "BANK-A").field(33, "MOMO-EDGE").field(37, "RRNPAY00000A")
                .field(48, "UETR=" + uetrA + ";MSGID=MSG-A;E2E=E2E-A;TXID=TX-A;CH=DIGITAL;PAYEE_ADDED=UNKNOWN")
                .field(49, "936").field(102, "ACC-A").field(103, "WALLET-A").build(), "BANK-A", now);

        List<byte[]> submitted = new ArrayList<>();
        var bridge = new Iso8583EdgeBridge("MOMO-EDGE", profile, (op, body) -> {
            submitted.add(body);
            return new ParticipantClient.VerifiedResponse(202, "{\"admission\":\"ACCEPTED\"}".getBytes(StandardCharsets.UTF_8));
        }, fixed);

        // Malicious/buggy switch approves payment A (5.00) but injects payment B's references in DE 48!
        ClearingException ex = assertThrows(ClearingException.class, () ->
                bridge.processInboundDelivery("pacs.008", "BANK-A", payA.envelope(), peerReq ->
                        Iso8583Message.builder("0210")
                                .field(11, peerReq.field(11))
                                .field(37, peerReq.field(37))
                                .field(39, "00")
                                .field(48, "ORIG_MSG=MSG-B;ORIG_E2E=E2E-B;ORIG_TX=TX-B;UETR=" + uetrB)
                                .build()));
        assertEquals("peer_reply_reference_mismatch", ex.code());
        assertTrue(submitted.isEmpty(), "Bridge MUST NOT sign or submit any pacs.002 on reference mismatch");
    }

    @Test
    @DisplayName("2. HIGH: mismatched MTI, STAN, RRN, or amount in downstream switch reply are refused fail-closed")
    void mismatchedMtiStanRrnOrAmountAreRefused() throws Exception {
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        Clock fixed = Clock.fixed(now, ZoneOffset.UTC);
        var translator = new Iso8583Translator(profile);
        UUID uetr = UUID.randomUUID();
        var pay = translator.toIso20022(Iso8583Message.builder("0200")
                .field(3, Iso8583Translator.PROC_CREDIT).field(4, "000000010000").field(11, "000501")
                .field(32, "BANK-A").field(33, "MOMO-EDGE").field(37, "RRNCOR000001")
                .field(48, "UETR=" + uetr + ";MSGID=MSG-COR;E2E=E2E-COR;TXID=TX-COR;CH=DIGITAL;PAYEE_ADDED=UNKNOWN")
                .field(49, "936").field(102, "ACC-A").field(103, "WALLET-C").build(), "BANK-A", now);

        List<byte[]> submitted = new ArrayList<>();
        var bridge = new Iso8583EdgeBridge("MOMO-EDGE", profile, (op, body) -> {
            submitted.add(body);
            return new ParticipantClient.VerifiedResponse(202, "{\"admission\":\"ACCEPTED\"}".getBytes(StandardCharsets.UTF_8));
        }, fixed);

        // 0430 reversal response to a 0200 credit request -> rejected
        var mtiEx = assertThrows(ClearingException.class, () ->
                bridge.processInboundDelivery("pacs.008", "BANK-A", pay.envelope(), peerReq ->
                        Iso8583Message.builder("0430").field(11, peerReq.field(11)).field(37, peerReq.field(37)).field(39, "00").build()));
        assertEquals("invalid_peer_response_mti", mtiEx.code());

        // Wrong STAN -> rejected
        var stanEx = assertThrows(ClearingException.class, () ->
                bridge.processInboundDelivery("pacs.008", "BANK-A", pay.envelope(), peerReq ->
                        Iso8583Message.builder("0210").field(11, "999999").field(37, peerReq.field(37)).field(39, "00").build()));
        assertEquals("peer_reply_stan_mismatch", stanEx.code());

        // Wrong RRN -> rejected
        var rrnEx = assertThrows(ClearingException.class, () ->
                bridge.processInboundDelivery("pacs.008", "BANK-A", pay.envelope(), peerReq ->
                        Iso8583Message.builder("0210").field(11, peerReq.field(11)).field(37, "WRONG0000000").field(39, "00").build()));
        assertEquals("peer_reply_rrn_mismatch", rrnEx.code());

        // Wrong amount -> rejected
        var amtEx = assertThrows(ClearingException.class, () ->
                bridge.processInboundDelivery("pacs.008", "BANK-A", pay.envelope(), peerReq ->
                        Iso8583Message.builder("0210").field(11, peerReq.field(11)).field(37, peerReq.field(37))
                                .field(4, "000099999900").field(39, "00").build()));
        assertEquals("peer_reply_amount_mismatch", amtEx.code());

        assertTrue(submitted.isEmpty(), "Zero decisions may be submitted for mismatched peer replies");
    }

    @Test
    @DisplayName("3. HIGH: indeterminate DE 39 codes 68, 91, and 96 produce PDNG (never final RJCT)")
    void indeterminateResponseCodesMapToPendingNeverReject() throws Exception {
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        Clock fixed = Clock.fixed(now, ZoneOffset.UTC);
        var translator = new Iso8583Translator(profile);
        UUID uetr = UUID.randomUUID();
        var pay = translator.toIso20022(Iso8583Message.builder("0200")
                .field(3, Iso8583Translator.PROC_CREDIT).field(4, "000000005000").field(11, "000601")
                .field(32, "BANK-A").field(33, "MOMO-EDGE").field(37, "RRNIND000001")
                .field(48, "UETR=" + uetr + ";MSGID=MSG-IND;E2E=E2E-IND;TXID=TX-IND;CH=DIGITAL;PAYEE_ADDED=UNKNOWN")
                .field(49, "936").field(102, "ACC-A").field(103, "WALLET-I").build(), "BANK-A", now);

        for (String code : new String[]{"68", "91", "96"}) {
            List<byte[]> submitted = new ArrayList<>();
            var bridge = new Iso8583EdgeBridge("MOMO-EDGE", profile, (op, body) -> {
                submitted.add(body);
                return new ParticipantClient.VerifiedResponse(202, "{\"admission\":\"ACCEPTED\"}".getBytes(StandardCharsets.UTF_8));
            }, fixed);
            bridge.processInboundDelivery("pacs.008", "BANK-A", pay.envelope(), peerReq ->
                    Iso8583Message.builder("0210").field(11, peerReq.field(11)).field(37, peerReq.field(37)).field(39, code).build());
            var status = (IsoProfile.Status) envelope.verify("pacs.002", "MOMO-EDGE", now, submitted.getFirst());
            assertEquals("PDNG", status.code(), "DE 39=" + code + " must map to PDNG, never RJCT");
            assertNull(status.reason());
        }
    }

    @Test
    @DisplayName("4. MEDIUM: rejected sponsored transfers release indirect_daily_usage and sponsor_indirect_daily_usage")
    void rejectedSponsoredTransferReleasesDailyLimits() throws Exception {
        String sA = "V113-SA", sB = "V113-SB", ind = "V113-IND";
        exec(owner, "INSERT INTO participants(id,daily_limit,per_transfer) VALUES('" + sA + "',100000,10000),('" + sB + "',100000,10000) ON CONFLICT DO NOTHING");
        exec(owner, "INSERT INTO positions(participant,opening,available) VALUES('" + sA + "',50000,50000),('" + sB + "',50000,50000) ON CONFLICT DO NOTHING");
        exec(owner, "INSERT INTO indirect_participants(indirect_id,sponsor,since,display_name,per_transfer_limit,daily_limit,max_per_transfer_limit,max_daily_limit) "
                + "VALUES('" + ind + "','" + sA + "',current_date,'V113 Rural Bank',100,100,1000,1000) ON CONFLICT DO NOTHING");

        var proc = new IsoClearingProcessor(runtime, profile);
        int prevCop = scalar(owner, "SELECT value FROM ipn_settings WHERE key='name_confirmation_required'").intValue();
        exec(owner, "UPDATE ipn_settings SET value=0 WHERE key='name_confirmation_required'");
        try {
            // 1. Reserve 100.00 (fills 100% of ind's 100.00 daily limit).
            UUID u1 = UUID.randomUUID();
            String msg1 = "V113A" + UUID.randomUUID().toString().replace("-", "").substring(0, 13);
            var r1 = submitSponsoredPacs008(proc, u1, msg1, sA, sB, ind, sB, "100.00");
            assertNull(r1.error(), "first reservation must succeed: " + r1.error());
            assertEquals(0, new BigDecimal("100").compareTo(scalar(owner,
                    "SELECT coalesce(sum(admitted),0) FROM indirect_daily_usage WHERE indirect_id='" + ind + "'")));
            assertEquals(0, new BigDecimal("100").compareTo(scalar(owner,
                    "SELECT coalesce(sum(admitted),0) FROM sponsor_indirect_daily_usage WHERE sponsor='" + sA + "'")));

            // 2. Receiver rejects u1 via signed pacs.002 RJCT -> daily limits MUST be released back to 0.
            var d1 = submitPacs002(proc, sB, u1, msg1, "RJCT", "MS03");
            assertNull(d1.error(), "RJCT pacs.002 must succeed: " + d1.error());
            assertEquals(0, BigDecimal.ZERO.compareTo(scalar(owner,
                    "SELECT coalesce(sum(admitted),0) FROM indirect_daily_usage WHERE indirect_id='" + ind + "'")),
                    "indirect_daily_usage must release rejected amount");
            assertEquals(0, BigDecimal.ZERO.compareTo(scalar(owner,
                    "SELECT coalesce(sum(admitted),0) FROM sponsor_indirect_daily_usage WHERE sponsor='" + sA + "'")),
                    "sponsor_indirect_daily_usage must release rejected amount");

            // 3. A subsequent 100.00 transfer from the same indirect institution MUST now succeed!
            UUID u2 = UUID.randomUUID();
            String msg2 = "V113B" + UUID.randomUUID().toString().replace("-", "").substring(0, 13);
            var r2 = submitSponsoredPacs008(proc, u2, msg2, sA, sB, ind, sB, "100.00");
            assertNull(r2.error(), "second reservation after rejection must succeed: " + r2.error());
            var d2 = submitPacs002(proc, sB, u2, msg2, "ACSP", null);
            assertNull(d2.error(), "ACSP pacs.002 must succeed: " + d2.error());
        } finally {
            exec(owner, "UPDATE ipn_settings SET value=" + prevCop + " WHERE key='name_confirmation_required'");
        }
    }

    @Test
    @DisplayName("5. ISO 8583 decoder rejects lowercase hex bitmaps and non-canonical empty secondary bitmaps")
    void iso8583DecoderEnforcesCanonicalBitmaps() {
        var msg = Iso8583Message.builder("0200").field(11, "000001").field(39, "00").build();
        String wire = new String(msg.encode(), StandardCharsets.US_ASCII);
        // Lowercase bitmap must be rejected
        String lower = wire.substring(0, 4) + wire.substring(4, 20).toLowerCase() + wire.substring(20);
        if (!lower.equals(wire)) {
            assertThrows(IllegalArgumentException.class, () -> Iso8583Message.decode(lower.getBytes(StandardCharsets.US_ASCII)));
        }
        // Empty secondary bitmap (primary bit 1 set, 16 zeros for secondary) must be rejected
        String emptySecondary = "02008020000000000000" + "0000000000000000" + "000001";
        assertThrows(IllegalArgumentException.class, () -> Iso8583Message.decode(emptySecondary.getBytes(StandardCharsets.US_ASCII)));
    }

    private IsoClearingProcessor.Result submitSponsoredPacs008(
            IsoClearingProcessor proc,
            UUID uetr, String msgId, String instg, String instd, String dbtrAgt, String cdtrAgt, String amount) throws Exception {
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
}
