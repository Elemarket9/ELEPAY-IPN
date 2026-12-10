package com.elepay.ipn.iso;

import com.elepay.ipn.kernel.ClearingException;
import com.elepay.ipn.kernel.Money;
import com.elepay.ipn.kernel.Settings;
import java.io.IOException;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.time.temporal.ChronoUnit;
import java.util.Objects;
import java.util.UUID;
import javax.xml.parsers.ParserConfigurationException;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.xml.sax.SAXException;

/**
 * Inbound cross-border ISO 20022 (SWIFT CBPR+ / SEPA / Fedwire pacs.008.001.08) bridge.
 *
 * Parses and XSD-validates a foreign-currency pacs.008 (USD, EUR, GBP, etc. — never the domestic settlement currency) and produces
 * deterministic, ready-to-submit wire payloads for PlatformClaimService (/v1/fx/quotes and /v1/payouts).
 * Stateless and pure: never touches a database, signing key, or domestic settlement ledger.
 */
public final class CrossBorderIso20022Bridge {
    private static final String NS = "urn:iso:std:iso:20022:tech:xsd:" + IsoProfile.CREDIT;
    private final IsoProfile profile;

    public record InboundPayment(
            String messageId,
            Instant createdAt,
            UUID uetr,
            String endToEndId,
            String transactionId,
            String sourceCurrency,
            BigDecimal sourceAmount,
            String debtorAgentBic,
            String debtorName,
            String creditorName,
            String creditorAccount) {

        /** Produces the exact 5-line text/plain body for PlatformClaimService POST /v1/fx/quotes. */
        public byte[] toFxQuoteBody(UUID quoteId, UUID claimId) {
            Objects.requireNonNull(quoteId, "quoteId");
            Objects.requireNonNull(claimId, "claimId");
            String body = String.join("\n",
                    quoteId.toString(),
                    claimId.toString(),
                    uetr.toString(),
                    sourceCurrency,
                    sourceAmount.setScale(4, RoundingMode.UNNECESSARY).toPlainString());
            return body.getBytes(StandardCharsets.US_ASCII);
        }

        /** Produces the exact 7-line text/plain body for PlatformClaimService POST /v1/payouts. */
        public byte[] toPayoutBody(UUID claimId, String recipientIdentifier, BigDecimal netSettlementAmount,
                                   String purpose, Instant expiresAt, UUID fxQuoteId) {
            Objects.requireNonNull(claimId, "claimId");
            if (recipientIdentifier == null || recipientIdentifier.isBlank() || recipientIdentifier.length() > 128) {
                throw new IllegalArgumentException("recipient identifier required");
            }
            for (int i = 0; i < recipientIdentifier.length(); i++) {
                char c = recipientIdentifier.charAt(i);
                if (c < 0x20 || c > 0x7E) throw new IllegalArgumentException("printable ASCII recipient identifier required");
            }
            BigDecimal settlement = Money.parse(Objects.requireNonNull(netSettlementAmount, "netSettlementAmount").toPlainString());
            if (purpose == null || !purpose.matches("[A-Z_]{1,40}")) {
                throw new IllegalArgumentException("valid payout purpose required");
            }
            Instant exp = Objects.requireNonNull(expiresAt, "expiresAt").truncatedTo(ChronoUnit.MICROS);
            String body = String.join("\n",
                    claimId.toString(),
                    uetr.toString(),
                    recipientIdentifier,
                    settlement.toPlainString(),
                    purpose,
                    exp.toString(),
                    fxQuoteId == null ? "-" : fxQuoteId.toString());
            return body.getBytes(StandardCharsets.US_ASCII);
        }
    }

    public CrossBorderIso20022Bridge(IsoProfile profile) {
        this.profile = Objects.requireNonNull(profile, "profile");
    }

    /** Validates a foreign-currency pacs.008.001.08 against the pinned XSD schema and extracts its terms. */
    public InboundPayment parseForeignCredit(byte[] pacs008Xml) throws IOException, ParserConfigurationException {
        if (pacs008Xml == null || pacs008Xml.length == 0) throw new ClearingException("cross_border_xml_empty");
        try {
            Element root = profile.validate(IsoProfile.CREDIT, pacs008Xml).getDocumentElement();
            if (!NS.equals(root.getNamespaceURI()) || !"Document".equals(root.getLocalName())) {
                throw new ClearingException("cross_border_namespace_invalid");
            }
            Element fitofi = one(root, "FIToFICstmrCdtTrf");
            Element grpHdr = one(fitofi, "GrpHdr");
            if (!"1".equals(text(grpHdr, "NbOfTxs"))) {
                throw new ClearingException("cross_border_single_tx_required");
            }
            String msgId = nonblank(text(grpHdr, "MsgId"));
            Instant created = OffsetDateTime.parse(text(grpHdr, "CreDtTm")).toInstant();

            Element tx = one(fitofi, "CdtTrfTxInf");
            Element pmtId = one(tx, "PmtId");
            String endToEnd = nonblank(text(pmtId, "EndToEndId"));
            String txId = nonblank(text(pmtId, "TxId"));
            UUID uetr = parseUuidV4(text(pmtId, "UETR"));

            Element amtEl = one(tx, "IntrBkSttlmAmt");
            String currency = amtEl.getAttribute("Ccy");
            if (currency == null || !currency.matches("[A-Z]{3}") || Settings.settlementCurrency().equals(currency)) {
                throw new ClearingException("cross_border_foreign_currency_required");
            }
            BigDecimal amount = Money.parse(amtEl.getTextContent());
            Element ctrlSum = firstChild(grpHdr, "CtrlSum");
            if (ctrlSum != null && Money.parse(ctrlSum.getTextContent()).compareTo(amount) != 0) {
                throw new ClearingException("cross_border_amount_mismatch");
            }
            Element ttlAmt = firstChild(grpHdr, "TtlIntrBkSttlmAmt");
            if (ttlAmt != null && (!currency.equals(ttlAmt.getAttribute("Ccy"))
                    || Money.parse(ttlAmt.getTextContent()).compareTo(amount) != 0)) {
                throw new ClearingException("cross_border_amount_mismatch");
            }

            String debtorBic = extractAgentIdentifier(one(tx, "DbtrAgt"));
            String debtorName = nonblank(text(one(tx, "Dbtr"), "Nm"));
            String creditorName = nonblank(text(one(tx, "Cdtr"), "Nm"));
            String creditorAccount = extractAccount(one(tx, "CdtrAcct"));

            return new InboundPayment(msgId, created, uetr, endToEnd, txId, currency, amount,
                    debtorBic, debtorName, creditorName, creditorAccount);
        } catch (SAXException | DateTimeParseException | IllegalArgumentException e) {
            throw new ClearingException("cross_border_pacs008_invalid");
        }
    }

    private static String extractAgentIdentifier(Element agt) {
        Element fi = one(agt, "FinInstnId");
        Element bic = firstChild(fi, "BICFI");
        if (bic != null) return nonblank(bic.getTextContent());
        Element clr = firstChild(fi, "ClrSysMmbId");
        if (clr != null) return nonblank(text(clr, "MmbId"));
        throw new ClearingException("cross_border_debtor_agent_missing");
    }

    private static String extractAccount(Element acct) {
        Element id = one(acct, "Id");
        Element iban = firstChild(id, "IBAN");
        if (iban != null) return nonblank(iban.getTextContent());
        Element othr = firstChild(id, "Othr");
        if (othr != null) return nonblank(text(othr, "Id"));
        throw new ClearingException("cross_border_creditor_account_missing");
    }

    private static UUID parseUuidV4(String s) {
        UUID u = UUID.fromString(s);
        if (!u.toString().equals(s) || u.version() != 4 || u.variant() != 2) {
            throw new IllegalArgumentException("UUIDv4 required");
        }
        return u;
    }

    private static String nonblank(String s) {
        if (s == null || s.isBlank()) throw new IllegalArgumentException("blank value");
        return s.strip();
    }

    private static Element firstChild(Element parent, String localName) {
        for (Node n = parent.getFirstChild(); n != null; n = n.getNextSibling()) {
            if (n instanceof Element e && localName.equals(e.getLocalName()) && parent.getNamespaceURI().equals(e.getNamespaceURI())) {
                return e;
            }
        }
        return null;
    }

    private static Element one(Element parent, String localName) {
        Element found = null;
        for (Node n = parent.getFirstChild(); n != null; n = n.getNextSibling()) {
            if (n instanceof Element e && localName.equals(e.getLocalName()) && parent.getNamespaceURI().equals(e.getNamespaceURI())) {
                if (found != null) throw new IllegalArgumentException("duplicate " + localName);
                found = e;
            }
        }
        if (found == null) throw new IllegalArgumentException("missing " + localName);
        return found;
    }

    private static String text(Element parent, String localName) {
        return one(parent, localName).getTextContent();
    }
}
