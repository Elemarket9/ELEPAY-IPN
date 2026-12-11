package com.elepay.ipn.iso.iso8583;

import com.elepay.ipn.iso.IsoEnvelope;
import com.elepay.ipn.iso.IsoProfile;
import com.elepay.ipn.kernel.ClearingException;
import com.elepay.ipn.kernel.Money;
import com.elepay.ipn.kernel.ParticipantProtocol;
import com.elepay.ipn.kernel.Settings;
import java.io.IOException;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import javax.xml.parsers.ParserConfigurationException;

/**
 * Bidirectional translator between ISO 8583 (ASCII bitmap) and ELEPAY-IPN's XSD-validated ISO 20022 profile:
 *   - 0200 <-> pacs.008.001.08 (FIToFICstmrCdtTrf)
 *   - 0210 <-> pacs.002.001.10 (FIToFIPmtStsRpt)
 *   - 0420/0400 <-> pacs.004.001.09 (PmtRtr)
 *   - 0100 (DE 3=310000) <-> pacs.028.001.03 (FIToFIPmtStsReq)
 *
 * Every translated ISO 20022 document is validated through {@link IsoProfile} before being returned.
 * Stateless and pure: never touches a database, signing key, or ledger.
 */
public final class Iso8583Translator {
    public static final String PROC_CREDIT = "400000";
    public static final String PROC_RETURN = "200000";
    public static final String PROC_INQUIRY = "310000";

    private static final DateTimeFormatter MMDDHHMMSS = DateTimeFormatter.ofPattern("MMddHHmmss").withZone(ZoneOffset.UTC);
    private static final DateTimeFormatter HHMMSS = DateTimeFormatter.ofPattern("HHmmss");
    private static final DateTimeFormatter MMDD = DateTimeFormatter.ofPattern("MMdd");

    public record Iso20022Translation(String operation, String version, String sender, String receiver,
                                      String messageId, byte[] document, byte[] envelope) {
        public Iso20022Translation {
            document = document.clone();
            envelope = envelope.clone();
        }
        @Override public byte[] document() { return document.clone(); }
        @Override public byte[] envelope() { return envelope.clone(); }
        public String xml() { return new String(document, StandardCharsets.UTF_8); }
    }

    private final IsoProfile profile;
    private final IsoEnvelope envelope;

    public Iso8583Translator(IsoProfile profile) {
        this.profile = Objects.requireNonNull(profile, "profile");
        this.envelope = new IsoEnvelope(profile);
    }

    /** Translates an ISO 8583 message into an XSD-verified ISO 20022 document and BAH-packed envelope. */
    public Iso20022Translation toIso20022(Iso8583Message msg, String actor, Instant createdAt)
            throws IOException, ParserConfigurationException {
        Objects.requireNonNull(msg, "msg");
        ParticipantProtocol.validateActor(actor);
        Instant created = Objects.requireNonNull(createdAt, "createdAt").truncatedTo(ChronoUnit.SECONDS);
        return switch (msg.mti()) {
            case "0200" -> creditToIso20022(msg, actor, created);
            case "0210" -> statusToIso20022(msg, actor, created);
            case "0420", "0400" -> returnToIso20022(msg, actor, created);
            case "0100" -> {
                if (!PROC_INQUIRY.equals(msg.requiredField(3))) {
                    throw new ClearingException("unsupported_iso8583_processing_code");
                }
                yield inquiryToIso20022(msg, actor, created);
            }
            default -> throw new ClearingException("unsupported_iso8583_mti");
        };
    }

    /** Translates a raw ISO 8583 wire message into an XSD-verified ISO 20022 document and envelope. */
    public Iso20022Translation toIso20022(byte[] wire, String actor, Instant createdAt)
            throws IOException, ParserConfigurationException {
        return toIso20022(Iso8583Message.decode(wire), actor, createdAt);
    }

    /** Translates an XSD-verified ISO 20022 document into an ISO 8583 message. */
    public Iso8583Message toIso8583(String operation, String actor, Instant signedAt, byte[] iso20022Xml)
            throws IOException, ParserConfigurationException {
        IsoProfile.Message parsed = profile.parse(operation, actor, signedAt, iso20022Xml);
        return toIso8583(parsed, actor, signedAt);
    }

    /** Translates a BAH-packed ISO 20022 envelope into an ISO 8583 message. */
    public Iso8583Message envelopeToIso8583(String operation, String actor, Instant signedAt, byte[] packedEnvelope)
            throws IOException, ParserConfigurationException {
        IsoProfile.Message parsed = envelope.verify(operation, actor, signedAt, packedEnvelope);
        return toIso8583(parsed, actor, signedAt);
    }

    /** Translates an already-parsed {@link IsoProfile.Message} into an ISO 8583 message. */
    public Iso8583Message toIso8583(IsoProfile.Message message, String actor, Instant timestamp) {
        Objects.requireNonNull(message, "message");
        ParticipantProtocol.validateActor(actor);
        Instant at = Objects.requireNonNull(timestamp, "timestamp").truncatedTo(ChronoUnit.SECONDS);
        return switch (message) {
            case IsoProfile.Credit c -> creditToIso8583(c, at);
            case IsoProfile.Status s -> statusToIso8583(s, actor, at);
            case IsoProfile.PaymentReturn r -> returnToIso8583(r, actor, at);
            case IsoProfile.Inquiry i -> inquiryToIso8583(i, actor, at);
            default -> throw new ClearingException("unsupported_iso20022_for_iso8583");
        };
    }

    // ---- ISO 8583 -> ISO 20022 ----

    private Iso20022Translation creditToIso20022(Iso8583Message msg, String actor, Instant created)
            throws IOException, ParserConfigurationException {
        requireSettlementCurrency(msg.requiredField(49));
        String sender = msg.requiredField(32);
        String receiver = msg.requiredField(33);
        if (!actor.equals(sender)) throw new ClearingException("iso_actor_mismatch");
        ParticipantProtocol.validateActor(receiver);
        String amountDe4 = msg.requiredField(4);
        String amount = formatMinorAmount(amountDe4);
        Map<String, String> meta = parsePrivateData(msg.field(48));
        String stan = msg.requiredField(11);
        String rrn = msg.requiredField(37);
        String de7 = msg.field(7) == null ? "" : msg.field(7);
        String msgId = meta.getOrDefault("MSGID", "ISO8583-" + rrn + "-" + stan);
        String endToEnd = meta.getOrDefault("E2E", "E2E-" + rrn + "-" + stan);
        String txId = meta.getOrDefault("TXID", "TX-" + rrn + "-" + stan);
        String debtorAcct = msg.requiredField(102);
        String creditorAcct = msg.requiredField(103);
        String uetr = meta.getOrDefault("UETR", deriveDeterministicUetr(sender, receiver, de7, stan, rrn, amountDe4, debtorAcct, creditorAcct));
        String debtorName = meta.getOrDefault("DBTR", "Debtor " + sender);
        String creditorName = meta.getOrDefault("CDTR", "Creditor " + receiver);
        String day = created.atZone(Settings.settlementZone()).toLocalDate().toString();
        String currency = Settings.settlementCurrency();

        String grpHdr = "<GrpHdr><MsgId>" + xmlEscape(msgId) + "</MsgId><CreDtTm>" + created + "</CreDtTm>"
                + "<NbOfTxs>1</NbOfTxs><CtrlSum>" + amount + "</CtrlSum>"
                + "<TtlIntrBkSttlmAmt Ccy=\"" + currency + "\">" + amount + "</TtlIntrBkSttlmAmt>"
                + "<IntrBkSttlmDt>" + day + "</IntrBkSttlmDt>"
                + "<SttlmInf><SttlmMtd>CLRG</SttlmMtd></SttlmInf>"
                + agent("InstgAgt", sender) + agent("InstdAgt", receiver) + "</GrpHdr>";
        String txInf = "<CdtTrfTxInf><PmtId><EndToEndId>" + xmlEscape(endToEnd) + "</EndToEndId>"
                + "<TxId>" + xmlEscape(txId) + "</TxId><UETR>" + xmlEscape(uetr) + "</UETR></PmtId>"
                + "<IntrBkSttlmAmt Ccy=\"" + currency + "\">" + amount + "</IntrBkSttlmAmt><ChrgBr>SLEV</ChrgBr>"
                + "<Dbtr><Nm>" + xmlEscape(debtorName) + "</Nm></Dbtr>"
                + account("DbtrAcct", debtorAcct)
                + agent("DbtrAgt", sender) + agent("CdtrAgt", receiver)
                + "<Cdtr><Nm>" + xmlEscape(creditorName) + "</Nm></Cdtr>"
                + account("CdtrAcct", creditorAcct) + "</CdtTrfTxInf>";
        String supplement = customerSecurityXml(meta, msg.field(123));
        return finalizeIso20022("pacs.008", IsoProfile.CREDIT, "FIToFICstmrCdtTrf",
                sender, receiver, msgId, created, grpHdr + txInf + supplement);
    }

    private Iso20022Translation statusToIso20022(Iso8583Message msg, String actor, Instant created)
            throws IOException, ParserConfigurationException {
        Map<String, String> meta = parsePrivateData(msg.field(48));
        String sender = msg.hasField(32) ? msg.field(32) : actor;
        if (!actor.equals(sender)) throw new ClearingException("iso_actor_mismatch");
        String stan = msg.requiredField(11);
        String rrn = msg.hasField(37) ? msg.field(37) : "000000000000";
        String msgId = meta.getOrDefault("MSGID", "STS-" + rrn + "-" + stan);
        String origVer = meta.getOrDefault("ORIG_VER", IsoProfile.CREDIT);
        String origMsg = requireMeta(meta, "ORIG_MSG");
        String origTx = requireMeta(meta, "ORIG_TX");
        String respCode = msg.requiredField(39);
        String[] mapped = mapResponseCodeToIso(respCode, meta.get("RSN"));
        String txSts = mapped[0];
        String reason = mapped[1];

        StringBuilder original = new StringBuilder();
        original.append("<OrgnlGrpInf><OrgnlMsgId>").append(xmlEscape(origMsg))
                .append("</OrgnlMsgId><OrgnlMsgNmId>").append(xmlEscape(origVer)).append("</OrgnlMsgNmId></OrgnlGrpInf>");
        if (IsoProfile.CREDIT.equals(origVer)) {
            original.append("<OrgnlEndToEndId>").append(xmlEscape(requireMeta(meta, "ORIG_E2E"))).append("</OrgnlEndToEndId>");
            original.append("<OrgnlTxId>").append(xmlEscape(origTx)).append("</OrgnlTxId>");
            original.append("<OrgnlUETR>").append(xmlEscape(requireMeta(meta, "UETR"))).append("</OrgnlUETR>");
        } else {
            original.append("<OrgnlTxId>").append(xmlEscape(origTx)).append("</OrgnlTxId>");
        }
        String grpHdr = "<GrpHdr><MsgId>" + xmlEscape(msgId) + "</MsgId><CreDtTm>" + created + "</CreDtTm>"
                + agent("InstgAgt", actor) + agent("InstdAgt", IsoProfile.SWITCH) + "</GrpHdr>";
        String txInf = "<TxInfAndSts>" + original + "<TxSts>" + txSts + "</TxSts>"
                + (reason == null ? "" : "<StsRsnInf><Rsn><Cd>" + reason + "</Cd></Rsn></StsRsnInf>")
                + "</TxInfAndSts>";
        return finalizeIso20022("pacs.002", IsoProfile.STATUS, "FIToFIPmtStsRpt",
                actor, IsoProfile.SWITCH, msgId, created, grpHdr + txInf);
    }

    private Iso20022Translation returnToIso20022(Iso8583Message msg, String actor, Instant created)
            throws IOException, ParserConfigurationException {
        requireSettlementCurrency(msg.requiredField(49));
        String sender = msg.requiredField(32);
        String receiver = msg.requiredField(33);
        if (!actor.equals(sender)) throw new ClearingException("iso_actor_mismatch");
        ParticipantProtocol.validateActor(receiver);
        Map<String, String> meta = parsePrivateData(msg.field(48));
        String stan = msg.requiredField(11);
        String rrn = msg.requiredField(37);
        String msgId = meta.getOrDefault("MSGID", "RTRM-" + rrn + "-" + stan);
        String returnId = meta.getOrDefault("RTR_ID", "RTR-" + rrn + "-" + stan);
        String amount = formatMinorAmount(msg.requiredField(4));
        String origAmount = meta.containsKey("ORIG_AMT") ? formatDecimalAmount(meta.get("ORIG_AMT")) : amount;
        String origMsg = requireMeta(meta, "ORIG_MSG");
        String origE2e = requireMeta(meta, "ORIG_E2E");
        String origTx = requireMeta(meta, "ORIG_TX");
        String uetr = requireMeta(meta, "UETR");
        String reason = meta.getOrDefault("RSN", "MS03");
        String day = created.atZone(Settings.settlementZone()).toLocalDate().toString();
        String currency = Settings.settlementCurrency();

        String grpHdr = "<GrpHdr><MsgId>" + xmlEscape(msgId) + "</MsgId><CreDtTm>" + created + "</CreDtTm>"
                + "<NbOfTxs>1</NbOfTxs><CtrlSum>" + amount + "</CtrlSum><GrpRtr>false</GrpRtr>"
                + "<TtlRtrdIntrBkSttlmAmt Ccy=\"" + currency + "\">" + amount + "</TtlRtrdIntrBkSttlmAmt>"
                + "<IntrBkSttlmDt>" + day + "</IntrBkSttlmDt>"
                + "<SttlmInf><SttlmMtd>CLRG</SttlmMtd></SttlmInf>"
                + agent("InstgAgt", sender) + agent("InstdAgt", receiver) + "</GrpHdr>";
        String txInf = "<TxInf><RtrId>" + xmlEscape(returnId) + "</RtrId>"
                + "<OrgnlGrpInf><OrgnlMsgId>" + xmlEscape(origMsg) + "</OrgnlMsgId>"
                + "<OrgnlMsgNmId>" + IsoProfile.CREDIT + "</OrgnlMsgNmId></OrgnlGrpInf>"
                + "<OrgnlEndToEndId>" + xmlEscape(origE2e) + "</OrgnlEndToEndId>"
                + "<OrgnlTxId>" + xmlEscape(origTx) + "</OrgnlTxId>"
                + "<OrgnlUETR>" + xmlEscape(uetr) + "</OrgnlUETR>"
                + "<OrgnlIntrBkSttlmAmt Ccy=\"" + currency + "\">" + origAmount + "</OrgnlIntrBkSttlmAmt>"
                + "<RtrdIntrBkSttlmAmt Ccy=\"" + currency + "\">" + amount + "</RtrdIntrBkSttlmAmt>"
                + "<ChrgBr>SLEV</ChrgBr><RtrRsnInf><Rsn><Cd>" + xmlEscape(reason) + "</Cd></Rsn></RtrRsnInf></TxInf>";
        return finalizeIso20022("pacs.004", IsoProfile.RETURN, "PmtRtr",
                sender, receiver, msgId, created, grpHdr + txInf);
    }

    private Iso20022Translation inquiryToIso20022(Iso8583Message msg, String actor, Instant created)
            throws IOException, ParserConfigurationException {
        Map<String, String> meta = parsePrivateData(msg.field(48));
        String sender = msg.hasField(32) ? msg.field(32) : actor;
        if (!actor.equals(sender)) throw new ClearingException("iso_actor_mismatch");
        String stan = msg.requiredField(11);
        String rrn = msg.hasField(37) ? msg.field(37) : "000000000000";
        String msgId = meta.getOrDefault("MSGID", "INQ-" + rrn + "-" + stan);
        String origVer = meta.getOrDefault("ORIG_VER", IsoProfile.CREDIT);
        String origMsg = requireMeta(meta, "ORIG_MSG");
        String origTx = requireMeta(meta, "ORIG_TX");

        StringBuilder original = new StringBuilder();
        original.append("<OrgnlGrpInf><OrgnlMsgId>").append(xmlEscape(origMsg))
                .append("</OrgnlMsgId><OrgnlMsgNmId>").append(xmlEscape(origVer)).append("</OrgnlMsgNmId></OrgnlGrpInf>");
        if (IsoProfile.CREDIT.equals(origVer)) {
            original.append("<OrgnlEndToEndId>").append(xmlEscape(requireMeta(meta, "ORIG_E2E"))).append("</OrgnlEndToEndId>");
            original.append("<OrgnlTxId>").append(xmlEscape(origTx)).append("</OrgnlTxId>");
            original.append("<OrgnlUETR>").append(xmlEscape(requireMeta(meta, "UETR"))).append("</OrgnlUETR>");
        } else {
            original.append("<OrgnlTxId>").append(xmlEscape(origTx)).append("</OrgnlTxId>");
        }
        String grpHdr = "<GrpHdr><MsgId>" + xmlEscape(msgId) + "</MsgId><CreDtTm>" + created + "</CreDtTm>"
                + agent("InstgAgt", actor) + agent("InstdAgt", IsoProfile.SWITCH) + "</GrpHdr>";
        String txInf = "<TxInf>" + original + "</TxInf>";
        return finalizeIso20022("pacs.028", IsoProfile.INQUIRY, "FIToFIPmtStsReq",
                actor, IsoProfile.SWITCH, msgId, created, grpHdr + txInf);
    }

    private Iso20022Translation finalizeIso20022(String operation, String version, String rootTag,
            String sender, String receiver, String msgId, Instant created, String payload)
            throws IOException, ParserConfigurationException {
        byte[] doc = ("<Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:" + version + "\"><" + rootTag + ">"
                + payload + "</" + rootTag + "></Document>").getBytes(StandardCharsets.UTF_8);
        byte[] header = IsoEnvelope.header(sender, receiver, version, msgId, created);
        byte[] packed = IsoEnvelope.pack(header, doc);
        // Validate the exact produced document + BAH envelope against the pinned XSD schemas.
        envelope.verify(operation, sender, created, packed);
        return new Iso20022Translation(operation, version, sender, receiver, msgId, doc, packed);
    }

    // ---- ISO 20022 -> ISO 8583 ----

    private Iso8583Message creditToIso8583(IsoProfile.Credit c, Instant at) {
        var meta = new LinkedHashMap<String, String>();
        meta.put("UETR", c.uetr().toString());
        meta.put("MSGID", c.messageId());
        meta.put("E2E", c.endToEnd());
        meta.put("TXID", c.transactionId());
        var ctx = c.customerContext();
        meta.put("CH", ctx.channel());
        meta.put("PAYEE_ADDED", ctx.payeeAdded() == null ? "UNKNOWN" : ctx.payeeAdded().toString());
        String idAttestation = null;
        if ("BRANCH".equals(ctx.channel())) {
            meta.put("DOC_TYPE", ctx.document());
            meta.put("VER_REF", ctx.verificationRef().toString());
            meta.put("VER_AT", ctx.verifiedAt().toString());
            idAttestation = ctx.identityAttestation();
        }
        var zone = Settings.settlementZone();
        return Iso8583Message.builder("0200")
                .field(3, PROC_CREDIT)
                .field(4, toMinorAmount(c.amount()))
                .field(7, MMDDHHMMSS.format(at))
                .field(11, deriveStan(c.uetr().toString()))
                .field(12, HHMMSS.withZone(zone).format(at))
                .field(13, MMDD.withZone(zone).format(at))
                .field(15, MMDD.withZone(zone).format(at))
                .field(32, c.sender())
                .field(33, c.receiver())
                .field(37, deriveRrn(c.transactionId()))
                .field(48, encodePrivateData(meta))
                .field(49, Settings.currencyNumericCode())
                .field(102, stripAccountPrefix(c.debtorAccount()))
                .field(103, stripAccountPrefix(c.creditorAccount()))
                .field(123, idAttestation)
                .build();
    }

    private Iso8583Message statusToIso8583(IsoProfile.Status s, String actor, Instant at) {
        var meta = new LinkedHashMap<String, String>();
        meta.put("MSGID", s.messageId());
        meta.put("ORIG_VER", s.original().version());
        meta.put("ORIG_MSG", s.original().messageId());
        meta.put("ORIG_TX", s.original().transactionId());
        if (s.original().endToEnd() != null) meta.put("ORIG_E2E", s.original().endToEnd());
        if (s.original().uetr() != null) meta.put("UETR", s.original().uetr().toString());
        if (s.reason() != null) meta.put("RSN", s.reason());
        return Iso8583Message.builder("0210")
                .field(3, PROC_CREDIT)
                .field(7, MMDDHHMMSS.format(at))
                .field(11, deriveStan(s.messageId()))
                .field(32, actor)
                .field(37, deriveRrn(s.original().transactionId()))
                .field(39, mapIsoStatusToResponseCode(s.code(), s.reason()))
                .field(48, encodePrivateData(meta))
                .build();
    }

    private Iso8583Message returnToIso8583(IsoProfile.PaymentReturn r, String actor, Instant at) {
        var meta = new LinkedHashMap<String, String>();
        meta.put("MSGID", r.messageId());
        meta.put("RTR_ID", r.returnId());
        meta.put("ORIG_MSG", r.original().messageId());
        meta.put("ORIG_E2E", r.original().endToEnd());
        meta.put("ORIG_TX", r.original().transactionId());
        meta.put("UETR", r.original().uetr().toString());
        meta.put("ORIG_AMT", r.originalAmount().setScale(Settings.currencyMinorUnits(), java.math.RoundingMode.UNNECESSARY).toPlainString());
        meta.put("RSN", r.reason());
        var zone = Settings.settlementZone();
        return Iso8583Message.builder("0420")
                .field(3, PROC_RETURN)
                .field(4, toMinorAmount(r.amount()))
                .field(7, MMDDHHMMSS.format(at))
                .field(11, deriveStan(r.returnId()))
                .field(12, HHMMSS.withZone(zone).format(at))
                .field(13, MMDD.withZone(zone).format(at))
                .field(15, MMDD.withZone(zone).format(at))
                .field(32, actor)
                .field(33, r.receiver())
                .field(37, deriveRrn(r.returnId()))
                .field(48, encodePrivateData(meta))
                .field(49, Settings.currencyNumericCode())
                .build();
    }

    private Iso8583Message inquiryToIso8583(IsoProfile.Inquiry i, String actor, Instant at) {
        var meta = new LinkedHashMap<String, String>();
        meta.put("MSGID", i.messageId());
        meta.put("ORIG_VER", i.original().version());
        meta.put("ORIG_MSG", i.original().messageId());
        meta.put("ORIG_TX", i.original().transactionId());
        if (i.original().endToEnd() != null) meta.put("ORIG_E2E", i.original().endToEnd());
        if (i.original().uetr() != null) meta.put("UETR", i.original().uetr().toString());
        return Iso8583Message.builder("0100")
                .field(3, PROC_INQUIRY)
                .field(7, MMDDHHMMSS.format(at))
                .field(11, deriveStan(i.messageId()))
                .field(32, actor)
                .field(37, deriveRrn(i.original().transactionId()))
                .field(48, encodePrivateData(meta))
                .build();
    }

    // ---- Mapping & formatting helpers ----

    public static String mapIsoStatusToResponseCode(String txStatus, String reason) {
        if ("ACSP".equals(txStatus) || "ACCP".equals(txStatus) || "ACTC".equals(txStatus)) return "00";
        if ("PDNG".equals(txStatus)) return "09";
        if (!"RJCT".equals(txStatus)) throw new ClearingException("iso_status_not_allowed");
        if (reason == null) return "05";
        return switch (reason) {
            case "AC01" -> "14";
            case "AC04" -> "52";
            case "AC06" -> "62";
            case "AG01" -> "57";
            case "AM04" -> "51";
            case "MS03" -> "05";
            default -> "05";
        };
    }

    public static String[] mapResponseCodeToIso(String responseCode, String explicitReason) {
        if ("00".equals(responseCode)) return new String[]{"ACSP", null};
        // Indeterminate / timeout / system-malfunction outcomes must never become a final RJCT
        // because the downstream institution may have already credited the beneficiary account.
        if ("09".equals(responseCode) || "68".equals(responseCode)
                || "91".equals(responseCode) || "96".equals(responseCode)) {
            return new String[]{"PDNG", null};
        }
        String reason = explicitReason != null && IsoProfile.STATUS_RJCT_REASONS.contains(explicitReason)
                ? explicitReason
                : switch (responseCode) {
                    case "14" -> "AC01";
                    case "52", "53" -> "AC04";
                    case "62" -> "AC06";
                    case "57" -> "AG01";
                    case "51" -> "AM04";
                    default -> "MS03";
                };
        return new String[]{"RJCT", reason};
    }

    private static void requireSettlementCurrency(String currency) {
        if (!Settings.currencyNumericCode().equals(currency) && !Settings.settlementCurrency().equals(currency)) {
            throw new ClearingException("iso_currency");
        }
    }

    private static String formatMinorAmount(String de4) {
        BigInteger minor = new BigInteger(de4);
        if (minor.signum() <= 0) throw new ClearingException("iso_amount_invalid");
        return new BigDecimal(minor, Settings.currencyMinorUnits()).toPlainString();
    }

    private static String formatDecimalAmount(String raw) {
        BigDecimal d = Money.parse(raw);
        try {
            return d.setScale(Settings.currencyMinorUnits(), java.math.RoundingMode.UNNECESSARY).toPlainString();
        } catch (ArithmeticException precision) {
            throw new ClearingException("iso_currency_precision");
        }
    }

    private static String toMinorAmount(BigDecimal amount) {
        BigInteger minor = amount.movePointRight(Settings.currencyMinorUnits()).toBigIntegerExact();
        if (minor.signum() <= 0 || minor.toString().length() > 12) {
            throw new ClearingException("iso8583_amount_range");
        }
        return String.format("%012d", minor);
    }

    private static String customerSecurityXml(Map<String, String> meta, String de123Attestation) {
        String channel = meta.getOrDefault("CH", "DIGITAL");
        String payeeAdded = meta.getOrDefault("PAYEE_ADDED", "UNKNOWN");
        var sb = new StringBuilder("<SplmtryData><Envlp><CustomerSecurity xmlns=\"urn:elepay:ipn:customer-security:v1\">");
        sb.append("<Channel>").append(xmlEscape(channel)).append("</Channel>");
        sb.append("<PayeeAddedAt>").append(xmlEscape(payeeAdded)).append("</PayeeAddedAt>");
        if ("BRANCH".equals(channel)) {
            String method = meta.getOrDefault("VER_METHOD", Settings.identityVerificationMethods().iterator().next());
            sb.append("<VerificationMethod>").append(xmlEscape(method)).append("</VerificationMethod>");
            sb.append("<DocumentType>").append(xmlEscape(requireMeta(meta, "DOC_TYPE"))).append("</DocumentType>");
            sb.append("<VerificationRef>").append(xmlEscape(requireMeta(meta, "VER_REF"))).append("</VerificationRef>");
            sb.append("<VerifiedAt>").append(xmlEscape(requireMeta(meta, "VER_AT"))).append("</VerifiedAt>");
            String attestation = de123Attestation != null ? de123Attestation : meta.get("ID_ATT");
            if (attestation != null) {
                sb.append("<IdentityAttestation>").append(xmlEscape(attestation)).append("</IdentityAttestation>");
            }
        }
        return sb.append("</CustomerSecurity></Envlp></SplmtryData>").toString();
    }

    private static String agent(String role, String actor) {
        return "<" + role + "><FinInstnId><ClrSysMmbId><MmbId>" + xmlEscape(actor) + "</MmbId></ClrSysMmbId></FinInstnId></" + role + ">";
    }

    private static String account(String tag, String value) {
        if (value.startsWith("IBAN:")) {
            return "<" + tag + "><Id><IBAN>" + xmlEscape(value.substring(5)) + "</IBAN></Id></" + tag + ">";
        }
        String local = value.startsWith("LOCAL:") ? value.substring(6) : value;
        if (local.matches("[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}")) {
            return "<" + tag + "><Id><IBAN>" + xmlEscape(local) + "</IBAN></Id></" + tag + ">";
        }
        return "<" + tag + "><Id><Othr><Id>" + xmlEscape(local) + "</Id></Othr></Id></" + tag + ">";
    }

    private static String stripAccountPrefix(String key) {
        if (key.startsWith("IBAN:")) return key.substring(5);
        if (key.startsWith("LOCAL:")) return key.substring(6);
        return key;
    }

    public static Map<String, String> parsePrivateData(String raw) {
        var map = new LinkedHashMap<String, String>();
        if (raw == null || raw.isEmpty()) return map;
        for (String entry : raw.split(";")) {
            if (entry.isEmpty()) continue;
            int eq = entry.indexOf('=');
            if (eq <= 0 || eq == entry.length() - 1) {
                throw new ClearingException("iso8583_private_data_invalid");
            }
            String k = entry.substring(0, eq);
            String v = entry.substring(eq + 1);
            if (map.putIfAbsent(k, v) != null) {
                throw new ClearingException("iso8583_private_data_duplicate");
            }
        }
        return map;
    }

    public static String encodePrivateData(Map<String, String> meta) {
        var sb = new StringBuilder();
        for (var e : meta.entrySet()) {
            String k = e.getKey(), v = e.getValue();
            if (k.indexOf('=') >= 0 || k.indexOf(';') >= 0 || v.indexOf(';') >= 0) {
                throw new IllegalArgumentException("Invalid delimiter in ISO 8583 DE 48 metadata");
            }
            if (!sb.isEmpty()) sb.append(';');
            sb.append(k).append('=').append(v);
        }
        return sb.toString();
    }

    private static String requireMeta(Map<String, String> meta, String key) {
        String v = meta.get(key);
        if (v == null || v.isBlank()) throw new ClearingException("iso8583_missing_" + key.toLowerCase());
        return v;
    }

    private static String deriveDeterministicUetr(String sender, String receiver, String de7, String stan,
            String rrn, String amountDe4, String debtorAcct, String creditorAcct) {
        try {
            var md = MessageDigest.getInstance("SHA-256");
            for (String part : new String[]{"IPN-ISO8583-UETR-V1", sender, receiver, de7, stan, rrn, amountDe4, debtorAcct, creditorAcct}) {
                byte[] bytes = (part == null ? "" : part).getBytes(StandardCharsets.UTF_8);
                md.update(ByteBuffer.allocate(4).putInt(bytes.length).array());
                md.update(bytes);
            }
            byte[] b = md.digest();
            b[6] = (byte) ((b[6] & 0x0F) | 0x40);
            b[8] = (byte) ((b[8] & 0x3F) | 0x80);
            var buf = ByteBuffer.wrap(b, 0, 16);
            return new UUID(buf.getLong(), buf.getLong()).toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String deriveStan(String seed) {
        int h = Math.floorMod(seed.hashCode(), 1_000_000);
        return String.format("%06d", h);
    }

    private static String deriveRrn(String seed) {
        String alnum = seed.replaceAll("[^A-Za-z0-9]", "");
        if (alnum.length() >= 12) return alnum.substring(alnum.length() - 12);
        return "0".repeat(12 - alnum.length()) + alnum;
    }

    private static String xmlEscape(String s) {
        var b = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '&' -> b.append("&amp;");
                case '<' -> b.append("&lt;");
                case '>' -> b.append("&gt;");
                case '"' -> b.append("&quot;");
                case '\'' -> b.append("&apos;");
                default -> b.append(c);
            }
        }
        return b.toString();
    }
}
