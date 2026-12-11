package com.elepay.ipn.verification;

import com.elepay.ipn.iso.IsoEnvelope;
import com.elepay.ipn.iso.IsoProfile;
import com.elepay.ipn.iso.iso8583.Iso8583Message;
import com.elepay.ipn.iso.iso8583.Iso8583Translator;
import com.elepay.ipn.kernel.ClearingException;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.UUID;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

final class Iso8583TranslatorTest {
    private static IsoProfile profile;
    private static IsoEnvelope envelope;
    private static Iso8583Translator translator;

    @BeforeAll static void setup() throws Exception {
        profile = new IsoProfile();
        envelope = new IsoEnvelope(profile);
        translator = new Iso8583Translator(profile);
    }

    @Test void wireCodecRoundTripsPrimaryAndSecondaryBitmaps() {
        var msg = Iso8583Message.builder("0200")
                .field(3, Iso8583Translator.PROC_CREDIT)
                .field(4, "000000012550")
                .field(7, "1209123045")
                .field(11, "123456")
                .field(32, "BANK-A")
                .field(33, "BANK-B")
                .field(37, "RRN000000001")
                .field(48, "UETR=" + UUID.randomUUID() + ";CH=DIGITAL")
                .field(49, "936")
                .field(102, "ACC-DEBTOR-1")
                .field(103, "ACC-CREDITOR-2")
                .build();
        byte[] wire = msg.encode();
        Iso8583Message decoded = Iso8583Message.decode(wire);
        assertEquals(msg, decoded);
        assertEquals("0200", decoded.mti());
        assertEquals("ACC-DEBTOR-1", decoded.field(102));
        assertEquals("ACC-CREDITOR-2", decoded.field(103));
    }

    @Test void wireCodecRejectsMalformedTruncatedAndTrailingBytes() {
        var msg = Iso8583Message.builder("0210").field(11, "000001").field(39, "00").build();
        byte[] valid = msg.encode();
        // Truncated
        assertThrows(IllegalArgumentException.class, () -> Iso8583Message.decode(java.util.Arrays.copyOf(valid, valid.length - 1)));
        // Trailing garbage
        byte[] trailing = (new String(valid, StandardCharsets.US_ASCII) + "X").getBytes(StandardCharsets.US_ASCII);
        assertThrows(IllegalArgumentException.class, () -> Iso8583Message.decode(trailing));
        // Unsupported bitmap bit (DE 64 set)
        assertThrows(IllegalArgumentException.class, () -> Iso8583Message.decode("02000000000000000001".getBytes(StandardCharsets.US_ASCII)));
        // Non-numeric MTI
        assertThrows(IllegalArgumentException.class, () -> Iso8583Message.decode("ABCD0000000000000000".getBytes(StandardCharsets.US_ASCII)));
    }

    @Test void creditTransfer0200RoundTripsWithPacs008AndValidatesXsd() throws Exception {
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        UUID uetr = UUID.randomUUID();
        var iso8583 = Iso8583Message.builder("0200")
                .field(3, Iso8583Translator.PROC_CREDIT)
                .field(4, "000000025075")
                .field(7, "1209123045")
                .field(11, "654321")
                .field(32, "BANK-A")
                .field(33, "BANK-B")
                .field(37, "RRN123456789")
                .field(48, "UETR=" + uetr + ";MSGID=MSG-001;E2E=E2E-001;TXID=TX-001;DBTR=Kwame & Co;CDTR=Ama Mensah;CH=DIGITAL;PAYEE_ADDED=UNKNOWN")
                .field(49, "936")
                .field(102, "GH1234567890")
                .field(103, "GH0987654321")
                .build();

        var translated = translator.toIso20022(iso8583.encode(), "BANK-A", now);
        assertEquals("pacs.008", translated.operation());
        assertEquals(IsoProfile.CREDIT, translated.version());
        assertEquals("MSG-001", translated.messageId());

        // Verify exact XSD + BAH envelope acceptance
        var parsed = (IsoProfile.Credit) envelope.verify("pacs.008", "BANK-A", now, translated.envelope());
        assertEquals(uetr, parsed.uetr());
        assertEquals("BANK-A", parsed.sender());
        assertEquals("BANK-B", parsed.receiver());
        assertEquals(0, parsed.amount().compareTo(new BigDecimal("250.75")));
        assertEquals("LOCAL:GH1234567890", parsed.debtorAccount());
        assertEquals("LOCAL:GH0987654321", parsed.creditorAccount());
        assertEquals("DIGITAL", parsed.customerContext().channel());

        // Translate back ISO 20022 -> ISO 8583 and re-translate to ISO 20022
        var back = translator.envelopeToIso8583("pacs.008", "BANK-A", now, translated.envelope());
        assertEquals("0200", back.mti());
        assertEquals("000000025075", back.field(4));
        assertEquals("BANK-A", back.field(32));
        assertEquals("BANK-B", back.field(33));
        assertEquals("936", back.field(49));
        assertEquals("GH1234567890", back.field(102));
        assertEquals("GH0987654321", back.field(103));

        var roundTrip = translator.toIso20022(back, "BANK-A", now);
        var parsed2 = (IsoProfile.Credit) envelope.verify("pacs.008", "BANK-A", now, roundTrip.envelope());
        assertEquals(parsed.uetr(), parsed2.uetr());
        assertEquals(0, parsed.amount().compareTo(parsed2.amount()));
    }

    @Test void branchChannelAndIbanAccountsRoundTripCleanly() throws Exception {
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        UUID uetr = UUID.randomUUID();
        UUID verRef = UUID.randomUUID();
        String iban = "GB29NWBK60161331926819";
        String largeAttestation = "A".repeat(4800) + "==";
        var iso8583 = Iso8583Message.builder("0200")
                .field(3, Iso8583Translator.PROC_CREDIT)
                .field(4, "000000005000")
                .field(11, "000042")
                .field(32, "BANK-A")
                .field(33, "BANK-B")
                .field(37, "RRNBRANCH001")
                .field(48, "UETR=" + uetr + ";CH=BRANCH;PAYEE_ADDED=UNKNOWN;DOC_TYPE=GHANA_CARD;VER_REF=" + verRef + ";VER_AT=" + now.minusSeconds(10))
                .field(49, "GHS")
                .field(102, iban)
                .field(103, "LOCAL-ACCT-99")
                .field(123, largeAttestation)
                .build();

        var translated = translator.toIso20022(iso8583.encode(), "BANK-A", now);
        var parsed = (IsoProfile.Credit) profile.parse("pacs.008", "BANK-A", now, translated.document());
        assertEquals("BRANCH", parsed.customerContext().channel());
        assertEquals("GHANA_CARD", parsed.customerContext().document());
        assertEquals(verRef, parsed.customerContext().verificationRef());
        assertEquals(largeAttestation, parsed.customerContext().identityAttestation());
        assertEquals("IBAN:" + iban, parsed.debtorAccount());
        assertEquals("LOCAL:LOCAL-ACCT-99", parsed.creditorAccount());

        var back = translator.toIso8583("pacs.008", "BANK-A", now, translated.document());
        assertEquals(iban, back.field(102));
        assertEquals(largeAttestation, back.field(123));
        assertTrue(back.field(48).contains("CH=BRANCH"));
        assertTrue(back.field(48).contains("DOC_TYPE=GHANA_CARD"));
    }

    @Test void status0210RoundTripsAllResponseCodesWithPacs002() throws Exception {
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        UUID uetr = UUID.randomUUID();
        String[][] cases = {
                {"00", "ACSP", null, "00"},
                {"09", "PDNG", null, "09"},
                {"14", "RJCT", "AC01", "14"},
                {"52", "RJCT", "AC04", "52"},
                {"62", "RJCT", "AC06", "62"},
                {"57", "RJCT", "AG01", "57"},
                {"51", "RJCT", "AM04", "51"},
                {"68", "PDNG", null, "09"},
                {"91", "PDNG", null, "09"},
                {"96", "PDNG", null, "09"},
                {"05", "RJCT", "MS03", "05"}
        };
        for (String[] tc : cases) {
            var iso8583 = Iso8583Message.builder("0210")
                    .field(3, Iso8583Translator.PROC_CREDIT)
                    .field(11, "111222")
                    .field(32, "BANK-B")
                    .field(37, "RRNSTATUS001")
                    .field(39, tc[0])
                    .field(48, "ORIG_MSG=MSG-001;ORIG_E2E=E2E-001;ORIG_TX=TX-001;UETR=" + uetr)
                    .build();
            var translated = translator.toIso20022(iso8583, "BANK-B", now);
            var parsed = (IsoProfile.Status) envelope.verify("pacs.002", "BANK-B", now, translated.envelope());
            assertEquals(tc[1], parsed.code());
            assertEquals(tc[2], parsed.reason());

            var back = translator.toIso8583("pacs.002", "BANK-B", now, translated.document());
            assertEquals("0210", back.mti());
            assertEquals(tc[3], back.field(39));
        }
    }

    @Test void return0420AndInquiry0100RoundTripWithPacs004AndPacs028() throws Exception {
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        UUID uetr = UUID.randomUUID();

        // 0420 <-> pacs.004
        var retMsg = Iso8583Message.builder("0420")
                .field(3, Iso8583Translator.PROC_RETURN)
                .field(4, "000000010000")
                .field(11, "777888")
                .field(32, "BANK-B")
                .field(33, "BANK-A")
                .field(37, "RRNRETURN001")
                .field(48, "RTR_ID=RTR-001;ORIG_MSG=MSG-001;ORIG_E2E=E2E-001;ORIG_TX=TX-001;UETR=" + uetr + ";ORIG_AMT=250.75;RSN=FOCR")
                .field(49, "936")
                .build();
        var retIso = translator.toIso20022(retMsg, "BANK-B", now);
        var parsedRet = (IsoProfile.PaymentReturn) envelope.verify("pacs.004", "BANK-B", now, retIso.envelope());
        assertEquals("RTR-001", parsedRet.returnId());
        assertEquals("FOCR", parsedRet.reason());
        assertEquals(0, parsedRet.amount().compareTo(new BigDecimal("100.00")));
        assertEquals(0, parsedRet.originalAmount().compareTo(new BigDecimal("250.75")));

        var retBack = translator.toIso8583("pacs.004", "BANK-B", now, retIso.document());
        assertEquals("0420", retBack.mti());
        assertEquals("000000010000", retBack.field(4));
        assertEquals("BANK-B", retBack.field(32));
        assertEquals("BANK-A", retBack.field(33));

        // 0100 (DE 3=310000) <-> pacs.028
        var inqMsg = Iso8583Message.builder("0100")
                .field(3, Iso8583Translator.PROC_INQUIRY)
                .field(11, "333444")
                .field(32, "BANK-A")
                .field(37, "RRNINQ000001")
                .field(48, "ORIG_MSG=MSG-001;ORIG_E2E=E2E-001;ORIG_TX=TX-001;UETR=" + uetr)
                .build();
        var inqIso = translator.toIso20022(inqMsg, "BANK-A", now);
        var parsedInq = (IsoProfile.Inquiry) envelope.verify("pacs.028", "BANK-A", now, inqIso.envelope());
        assertEquals(uetr, parsedInq.uetr());
        assertEquals("TX-001", parsedInq.original().transactionId());

        var inqBack = translator.toIso8583("pacs.028", "BANK-A", now, inqIso.document());
        assertEquals("0100", inqBack.mti());
        assertEquals(Iso8583Translator.PROC_INQUIRY, inqBack.field(3));
    }

    @Test void translatorFailsClosedOnNonGhsZeroAmountAndActorSpoof() {
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        // Non-GHS currency (840 = USD)
        var usd = Iso8583Message.builder("0200")
                .field(3, Iso8583Translator.PROC_CREDIT).field(4, "000000001000").field(11, "000001")
                .field(32, "BANK-A").field(33, "BANK-B").field(37, "RRN000000001")
                .field(49, "840").field(102, "ACC1").field(103, "ACC2").build();
        assertThrows(ClearingException.class, () -> translator.toIso20022(usd, "BANK-A", now));

        // Zero amount
        var zero = Iso8583Message.builder("0200")
                .field(3, Iso8583Translator.PROC_CREDIT).field(4, "000000000000").field(11, "000001")
                .field(32, "BANK-A").field(33, "BANK-B").field(37, "RRN000000001")
                .field(49, "936").field(102, "ACC1").field(103, "ACC2").build();
        assertThrows(ClearingException.class, () -> translator.toIso20022(zero, "BANK-A", now));

        // Actor spoofing (authenticated BANK-B tries to send DE 32 = BANK-A)
        var spoof = Iso8583Message.builder("0200")
                .field(3, Iso8583Translator.PROC_CREDIT).field(4, "000000001000").field(11, "000001")
                .field(32, "BANK-A").field(33, "BANK-B").field(37, "RRN000000001")
                .field(49, "936").field(102, "ACC1").field(103, "ACC2").build();
        assertThrows(ClearingException.class, () -> translator.toIso20022(spoof, "BANK-B", now));
    }
}
