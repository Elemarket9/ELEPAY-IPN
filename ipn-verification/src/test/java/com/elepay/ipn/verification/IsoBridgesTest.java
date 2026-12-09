package com.elepay.ipn.verification;

import com.elepay.ipn.claims.PlatformClaimService;
import com.elepay.ipn.iso.CrossBorderIso20022Bridge;
import com.elepay.ipn.iso.IsoEnvelope;
import com.elepay.ipn.iso.IsoProfile;
import com.elepay.ipn.iso.iso8583.Iso8583Message;
import com.elepay.ipn.iso.iso8583.Iso8583Translator;
import com.elepay.ipn.kernel.ClearingException;
import com.elepay.ipn.kernel.ParticipantProtocol;
import com.elepay.ipn.proof.Iso8583EdgeBridge;
import com.elepay.ipn.proof.ParticipantClient;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigDecimal;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Executors;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

final class IsoBridgesTest {
    private static IsoProfile profile;
    private static IsoEnvelope envelope;

    @BeforeAll static void setup() throws Exception {
        profile = new IsoProfile();
        envelope = new IsoEnvelope(profile);
    }

    @Test void frameCodecAndGhanaMsisdnNormalizationWork() throws Exception {
        var msg = Iso8583Message.builder("0210").field(11, "000001").field(39, "00").build();
        var baos = new ByteArrayOutputStream();
        Iso8583EdgeBridge.writeFrame(baos, msg.encode());
        byte[] decoded = Iso8583EdgeBridge.readFrame(new ByteArrayInputStream(baos.toByteArray()));
        assertEquals(msg, Iso8583Message.decode(decoded));

        // Zero-length frame rejected
        assertThrows(IOException.class, () -> Iso8583EdgeBridge.readFrame(new ByteArrayInputStream(new byte[]{0, 0})));

        // Ghana MSISDN normalization
        assertEquals("233241234567", Iso8583EdgeBridge.normalizeGhanaAccount("0241234567"));
        assertEquals("233551234567", Iso8583EdgeBridge.normalizeGhanaAccount("+233551234567"));
        assertEquals("233241234567", Iso8583EdgeBridge.normalizeGhanaAccount("233241234567"));
        assertEquals("GB29NWBK60161331926819", Iso8583EdgeBridge.normalizeGhanaAccount("GB29NWBK60161331926819"));
    }

    @Test void momoOutbound0200AndCopEnquiryBridgeToIpn() throws Exception {
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        Clock fixed = Clock.fixed(now, ZoneOffset.UTC);
        List<ParticipantClient.Operation> ops = new ArrayList<>();
        List<byte[]> payloads = new ArrayList<>();
        UUID reqId = UUID.randomUUID();

        var bridge = new Iso8583EdgeBridge("MOMO-MTN", profile, (op, body) -> {
            ops.add(op);
            payloads.add(body);
            if (op == ParticipantClient.Operation.COP_REQUEST) {
                return new ParticipantClient.VerifiedResponse(200,
                        "{\"outcome\":\"FOUND\",\"name\":\"Kwame Mensah\"}".getBytes(StandardCharsets.UTF_8));
            }
            return new ParticipantClient.VerifiedResponse(202,
                    ("{\"admission\":\"ACCEPTED\",\"requestId\":\"" + reqId + "\"}").getBytes(StandardCharsets.UTF_8));
        }, fixed);

        // 1) MoMo Name Enquiry (0100 / DE 3=300000)
        var copReq = Iso8583Message.builder("0100")
                .field(3, Iso8583EdgeBridge.PROC_COP_ENQUIRY)
                .field(11, "000101")
                .field(32, "MOMO-MTN")
                .field(33, "BANK-A")
                .field(37, "RRNCOP000001")
                .field(103, "0241234567")
                .build();
        var copReply = bridge.handleOutbound(copReq);
        assertEquals("0110", copReply.mti());
        assertEquals("00", copReply.field(39));
        assertTrue(copReply.field(48).contains("NAME=Kwame Mensah"));
        assertEquals("BANK-A|233241234567", new String(payloads.getFirst(), StandardCharsets.US_ASCII));

        // 2) MoMo Credit Transfer (0200) -> XSD-verified pacs.008 BAH envelope
        UUID uetr = UUID.randomUUID();
        var transfer = Iso8583Message.builder("0200")
                .field(3, Iso8583Translator.PROC_CREDIT)
                .field(4, "000000015000")
                .field(11, "000102")
                .field(32, "MOMO-MTN")
                .field(33, "BANK-A")
                .field(37, "RRNMOMO00001")
                .field(48, "UETR=" + uetr + ";CH=DIGITAL;PAYEE_ADDED=UNKNOWN")
                .field(49, "936")
                .field(102, "0241234567")
                .field(103, "ACC-BANKA-01")
                .build();
        var reply = bridge.handleOutbound(transfer);
        assertEquals("0210", reply.mti());
        assertEquals("00", reply.field(39));
        assertTrue(reply.field(48).contains("REQ_ID=" + reqId));
        var verified = (IsoProfile.Credit) envelope.verify("pacs.008", "MOMO-MTN", now, payloads.get(1));
        assertEquals(uetr, verified.uetr());
        assertEquals("LOCAL:233241234567", verified.debtorAccount());
        assertEquals(0, verified.amount().compareTo(new BigDecimal("150.00")));
    }

    @Test void inboundPacs008ToMomoAndBackToPacs002Decision() throws Exception {
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        Clock fixed = Clock.fixed(now, ZoneOffset.UTC);
        var translator = new Iso8583Translator(profile);
        UUID uetr = UUID.randomUUID();

        // Bank-A sends pacs.008 to MOMO-MTN
        var bankCredit = translator.toIso20022(Iso8583Message.builder("0200")
                .field(3, Iso8583Translator.PROC_CREDIT)
                .field(4, "000000007550")
                .field(11, "000201")
                .field(32, "BANK-A")
                .field(33, "MOMO-MTN")
                .field(37, "RRNBANK00001")
                .field(48, "UETR=" + uetr + ";MSGID=MSG-BANK-1;E2E=E2E-BANK-1;TXID=TX-BANK-1;CH=DIGITAL;PAYEE_ADDED=UNKNOWN")
                .field(49, "936")
                .field(102, "ACC-BANK-A")
                .field(103, "233241234567")
                .build(), "BANK-A", now);

        List<byte[]> submittedDecisions = new ArrayList<>();
        var bridge = new Iso8583EdgeBridge("MOMO-MTN", profile, (op, body) -> {
            assertEquals(ParticipantClient.Operation.DECISION, op);
            submittedDecisions.add(body);
            return new ParticipantClient.VerifiedResponse(202, "{\"admission\":\"ACCEPTED\"}".getBytes(StandardCharsets.UTF_8));
        }, fixed);

        // Case 1: MoMo approves (0210 DE 39=00) -> pacs.002 ACSP
        bridge.processInboundDelivery("pacs.008", "BANK-A", bankCredit.envelope(), momoReq -> {
            assertEquals("0200", momoReq.mti());
            assertEquals("000000007550", momoReq.field(4));
            assertEquals("233241234567", momoReq.field(103));
            return Iso8583Message.builder("0210").field(11, momoReq.field(11)).field(39, "00").build();
        });
        var acsp = (IsoProfile.Status) envelope.verify("pacs.002", "MOMO-MTN", now, submittedDecisions.get(0));
        assertEquals("ACSP", acsp.code());
        assertEquals(uetr, acsp.uetr());

        // Case 2: MoMo declines (0210 DE 39=51) -> pacs.002 RJCT/AM04
        bridge.processInboundDelivery("pacs.008", "BANK-A", bankCredit.envelope(), momoReq ->
                Iso8583Message.builder("0210").field(11, momoReq.field(11)).field(39, "51").build());
        var rjct = (IsoProfile.Status) envelope.verify("pacs.002", "MOMO-MTN", now, submittedDecisions.get(1));
        assertEquals("RJCT", rjct.code());
        assertEquals("AM04", rjct.reason());
    }

    @Test void socketFramingEndToEndOverLoopback() throws Exception {
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        var bridge = new Iso8583EdgeBridge("MOMO-MTN", profile, (op, body) ->
                new ParticipantClient.VerifiedResponse(202, "{\"admission\":\"ACCEPTED\"}".getBytes(StandardCharsets.UTF_8)),
                Clock.fixed(now, ZoneOffset.UTC));
        try (var server = new ServerSocket(0, 4, InetAddress.getLoopbackAddress());
             var exec = Executors.newSingleThreadExecutor()) {
            var fut = exec.submit(() -> {
                try (var accepted = server.accept()) {
                    bridge.serveConnection(accepted);
                }
                return null;
            });
            try (var client = new Socket(InetAddress.getLoopbackAddress(), server.getLocalPort())) {
                var req = Iso8583Message.builder("0200")
                        .field(3, Iso8583Translator.PROC_CREDIT).field(4, "000000001000").field(11, "000301")
                        .field(32, "MOMO-MTN").field(33, "BANK-A").field(37, "RRNSOCK00001")
                        .field(49, "936").field(102, "0241234567").field(103, "ACC-01").build();
                Iso8583EdgeBridge.writeFrame(client.getOutputStream(), req.encode());
                var reply = Iso8583Message.decode(Iso8583EdgeBridge.readFrame(client.getInputStream()));
                assertEquals("0210", reply.mti());
                assertEquals("00", reply.field(39));
            }
            fut.get();
        }
    }

    @Test void crossBorderUsAndEuPacs008TranslatesToPlatformClaimRequests() throws Exception {
        var bridge = new CrossBorderIso20022Bridge(profile);
        UUID uetr = UUID.randomUUID();
        UUID quoteId = UUID.randomUUID();
        UUID claimId = UUID.randomUUID();
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        String usdXml = """
                <Document xmlns="urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08">
                  <FIToFICstmrCdtTrf>
                    <GrpHdr>
                      <MsgId>US-CBPR-2026-001</MsgId>
                      <CreDtTm>%s</CreDtTm>
                      <NbOfTxs>1</NbOfTxs>
                      <SttlmInf><SttlmMtd>CLRG</SttlmMtd></SttlmInf>
                    </GrpHdr>
                    <CdtTrfTxInf>
                      <PmtId><EndToEndId>US-E2E-1</EndToEndId><TxId>US-TX-1</TxId><UETR>%s</UETR></PmtId>
                      <IntrBkSttlmAmt Ccy="USD">250.00</IntrBkSttlmAmt>
                      <IntrBkSttlmDt>2026-12-09</IntrBkSttlmDt>
                      <ChrgBr>SLEV</ChrgBr>
                      <Dbtr><Nm>Acme New York LLC</Nm></Dbtr>
                      <DbtrAgt><FinInstnId><BICFI>CHASUS33XXX</BICFI></FinInstnId></DbtrAgt>
                      <CdtrAgt><FinInstnId><BICFI>GCBLGHACXXX</BICFI></FinInstnId></CdtrAgt>
                      <Cdtr><Nm>Ama Mensah</Nm></Cdtr>
                      <CdtrAcct><Id><Othr><Id>233241234567</Id></Othr></Id></CdtrAcct>
                    </CdtTrfTxInf>
                  </FIToFICstmrCdtTrf>
                </Document>
                """.formatted(now, uetr);

        var inbound = bridge.parseForeignCredit(usdXml.getBytes(StandardCharsets.UTF_8));
        assertEquals("USD", inbound.sourceCurrency());
        assertEquals(0, inbound.sourceAmount().compareTo(new BigDecimal("250.00")));
        assertEquals("CHASUS33XXX", inbound.debtorAgentBic());
        assertEquals("233241234567", inbound.creditorAccount());
        assertEquals(uetr, inbound.uetr());

        String fxBody = new String(inbound.toFxQuoteBody(quoteId, claimId), StandardCharsets.US_ASCII);
        assertEquals(quoteId + "\n" + claimId + "\n" + uetr + "\nUSD\n250.0000", fxBody);

        Instant exp = now.plusSeconds(3600).truncatedTo(ChronoUnit.MICROS);
        String payoutBody = new String(inbound.toPayoutBody(claimId, "GHA-123456789-0", new BigDecimal("3850.00"),
                "REMITTANCE", exp, quoteId), StandardCharsets.US_ASCII);
        var parsedInstruction = PlatformClaimService.parse(payoutBody);
        assertEquals(claimId, parsedInstruction.claim());
        assertEquals(uetr, parsedInstruction.reference());
        assertEquals(quoteId, parsedInstruction.quote());

        // Domestic GHS must be rejected by the cross-border bridge
        String ghsXml = usdXml.replace("Ccy=\"USD\"", "Ccy=\"GHS\"");
        assertThrows(ClearingException.class, () -> bridge.parseForeignCredit(ghsXml.getBytes(StandardCharsets.UTF_8)));
    }

    @Test void gatewayProtocolExposesRecallAndRequestToPayOperations() {
        for (String op : List.of("camt.056", "camt.029", "pain.013", "pain.014")) {
            assertTrue(ParticipantProtocol.NATIVE.contains(op), "missing native op: " + op);
        }
        assertEquals("/v1/messages", ParticipantClient.Operation.RECALL.path());
        assertEquals("camt.056", ParticipantClient.Operation.RECALL.code());
        assertEquals("camt.029", ParticipantClient.Operation.RECALL_RESOLUTION.code());
        assertEquals("pain.013", ParticipantClient.Operation.RTP.code());
        assertEquals("pain.014", ParticipantClient.Operation.RTP_DECISION.code());
    }

    @Test void securityHardeningRejectsPlaintextPinnedPeerXxeAndAmountSmuggling() throws Exception {
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        var pinnedBridge = new Iso8583EdgeBridge("MOMO-MTN", profile, (op, body) ->
                new ParticipantClient.VerifiedResponse(200,
                        "{\"outcome\":\"FOUND\",\"name\":\"Ama;INJECT=1\\u0007\"}".getBytes(StandardCharsets.UTF_8)),
                Clock.fixed(now, ZoneOffset.UTC), "a".repeat(64));

        // Plaintext socket refused when peer pin is configured
        try (var server = new ServerSocket(0, 2, InetAddress.getLoopbackAddress());
             var exec = Executors.newSingleThreadExecutor()) {
            var fut = exec.submit(() -> {
                try (var accepted = server.accept()) {
                    assertThrows(IOException.class, () -> pinnedBridge.serveConnection(accepted));
                }
                return null;
            });
            try (var _ = new Socket(InetAddress.getLoopbackAddress(), server.getLocalPort())) {
                fut.get();
            }
        }

        // CoP name sanitization strips delimiters and control characters from DE 48
        var copReq = Iso8583Message.builder("0100")
                .field(3, Iso8583EdgeBridge.PROC_COP_ENQUIRY).field(11, "000999")
                .field(32, "MOMO-MTN").field(33, "BANK-A").field(37, "RRNSEC000001").field(103, "0241234567").build();
        var copReply = pinnedBridge.handleOutbound(copReq);
        assertEquals("00", copReply.field(39));
        var meta = Iso8583Translator.parsePrivateData(copReply.field(48));
        assertFalse(meta.containsKey("INJECT"));
        assertTrue(meta.get("NAME").startsWith("Ama"));

        // Cross-border XXE / DOCTYPE rejected and CtrlSum amount mismatch rejected
        var cb = new CrossBorderIso20022Bridge(profile);
        String xxe = "<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08\"/>";
        assertThrows(ClearingException.class, () -> cb.parseForeignCredit(xxe.getBytes(StandardCharsets.UTF_8)));

        UUID uetr = UUID.randomUUID();
        String smuggled = """
                <Document xmlns="urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08">
                  <FIToFICstmrCdtTrf>
                    <GrpHdr>
                      <MsgId>US-SMUG-1</MsgId>
                      <CreDtTm>%s</CreDtTm>
                      <NbOfTxs>1</NbOfTxs>
                      <CtrlSum>999.00</CtrlSum>
                      <SttlmInf><SttlmMtd>CLRG</SttlmMtd></SttlmInf>
                    </GrpHdr>
                    <CdtTrfTxInf>
                      <PmtId><EndToEndId>E1</EndToEndId><TxId>T1</TxId><UETR>%s</UETR></PmtId>
                      <IntrBkSttlmAmt Ccy="USD">10.00</IntrBkSttlmAmt>
                      <IntrBkSttlmDt>2026-12-09</IntrBkSttlmDt>
                      <ChrgBr>SLEV</ChrgBr>
                      <Dbtr><Nm>Sender</Nm></Dbtr>
                      <DbtrAgt><FinInstnId><BICFI>CHASUS33XXX</BICFI></FinInstnId></DbtrAgt>
                      <CdtrAgt><FinInstnId><BICFI>GCBLGHACXXX</BICFI></FinInstnId></CdtrAgt>
                      <Cdtr><Nm>Receiver</Nm></Cdtr>
                      <CdtrAcct><Id><Othr><Id>233241234567</Id></Othr></Id></CdtrAcct>
                    </CdtTrfTxInf>
                  </FIToFICstmrCdtTrf>
                </Document>
                """.formatted(now, uetr);
        assertThrows(ClearingException.class, () -> cb.parseForeignCredit(smuggled.getBytes(StandardCharsets.UTF_8)));
    }
}
