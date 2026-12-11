package com.elepay.ipn.proof;

import com.elepay.ipn.iso.IsoEnvelope;
import com.elepay.ipn.iso.IsoProfile;
import com.elepay.ipn.iso.iso8583.Iso8583Message;
import com.elepay.ipn.iso.iso8583.Iso8583Translator;
import com.elepay.ipn.kernel.ClearingException;
import com.elepay.ipn.kernel.ParticipantProtocol;
import com.elepay.ipn.kernel.ProtocolLimits;
import com.elepay.ipn.kernel.Settings;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Objects;
import java.util.TreeMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.RejectedExecutionException;
import java.util.regex.Pattern;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;

/**
 * Participant-side edge bridge connecting any ISO 8583 institution switch (bank, wallet, card/payment switch)
 * to ELEPAY-IPN's native ISO 20022 mTLS gateway.
 *
 * Runs strictly at the participant edge (zero database or ledger access; holds only the participant's own
 * {@link ParticipantClient} transport). Supports:
 *   - 2-byte big-endian length-prefixed ISO 8583 framing over TLS 1.3 mTLS (with optional SHA-256 peer pin)
 *   - Outbound (Switch -> IPN): 0200 (pacs.008), 0420/0400 (pacs.004), 0100/310000 (pacs.028), 0100/300000 (CoP name enquiry)
 *   - Inbound  (IPN -> Switch): pacs.008 / pacs.004 -> ISO 8583 0200 / 0420 -> Switch 0210 -> pacs.002 (ACSP/RJCT)
 */
public final class Iso8583EdgeBridge {
    public static final String PROC_COP_ENQUIRY = "300000";
    /** Maximum 2-byte unsigned length-prefixed ISO 8583 frame payload size. */
    public static final int MAX_FRAME_BYTES = Math.min(65535, ProtocolLimits.MAX_MESSAGE_BYTES);
    private static final Pattern OUTCOME_VALUE = Pattern.compile("[A-Z_]+");
    private static final Pattern REQ_ID_VALUE = Pattern.compile("[0-9a-f-]{36}");

    /** Abstraction over {@link ParticipantClient} for clean testing and live mTLS transport. */
    @FunctionalInterface
    public interface GatewayTransport {
        ParticipantClient.VerifiedResponse submit(ParticipantClient.Operation operation, byte[] body)
                throws IOException, GeneralSecurityException, InterruptedException;
    }

    /** Abstraction over the participant's downstream ISO 8583 switch (live TLS socket or test peer). */
    @FunctionalInterface
    public interface SwitchPeer {
        Iso8583Message exchange(Iso8583Message request) throws IOException;
    }

    private final String participant;
    private final IsoEnvelope envelope;
    private final Iso8583Translator translator;
    private final GatewayTransport gateway;
    private final Clock clock;
    private final String pinnedPeerSha256;
    private final java.util.function.UnaryOperator<String> accountNormalizer;

    public Iso8583EdgeBridge(String participant, IsoProfile profile, GatewayTransport gateway, Clock clock) {
        this(participant, profile, gateway, clock, null, java.util.function.UnaryOperator.identity());
    }

    public Iso8583EdgeBridge(String participant, IsoProfile profile, GatewayTransport gateway, Clock clock, String pinnedPeerSha256) {
        this(participant, profile, gateway, clock, pinnedPeerSha256, java.util.function.UnaryOperator.identity());
    }

    public Iso8583EdgeBridge(String participant, IsoProfile profile, GatewayTransport gateway, Clock clock,
                             String pinnedPeerSha256, java.util.function.UnaryOperator<String> accountNormalizer) {
        ParticipantProtocol.validateActor(participant);
        if (pinnedPeerSha256 != null && !pinnedPeerSha256.matches("[0-9a-f]{64}")) {
            throw new IllegalArgumentException("pinned peer SHA-256 must be 64 lowercase hex characters");
        }
        Objects.requireNonNull(profile, "profile");
        this.participant = participant;
        this.envelope = new IsoEnvelope(profile);
        this.translator = new Iso8583Translator(profile);
        this.gateway = Objects.requireNonNull(gateway, "gateway");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.pinnedPeerSha256 = pinnedPeerSha256;
        this.accountNormalizer = Objects.requireNonNull(accountNormalizer, "accountNormalizer");
    }

    public static GatewayTransport fromClient(ParticipantClient client) {
        Objects.requireNonNull(client, "client");
        return (op, body) -> client.send(client.prepare(op, body));
    }

    /** Connects to a downstream ISO 8583 switch over TLS 1.3 with strict hostname verification and 2-byte framing. */
    public static SwitchPeer tlsPeer(String host, int port, SSLContext tls, int timeoutMs) {
        Objects.requireNonNull(host, "host");
        Objects.requireNonNull(tls, "tls");
        if (port < 1 || port > 65535 || timeoutMs < 100) throw new IllegalArgumentException("invalid peer config");
        return request -> {
            byte[] wire = request.encode();
            try (var sock = (SSLSocket) tls.getSocketFactory().createSocket()) {
                var params = sock.getSSLParameters();
                params.setProtocols(new String[]{"TLSv1.3"});
                params.setEndpointIdentificationAlgorithm("HTTPS");
                sock.setSSLParameters(params);
                sock.connect(new InetSocketAddress(host, port), timeoutMs);
                sock.setSoTimeout(timeoutMs);
                sock.startHandshake();
                writeFrame(sock.getOutputStream(), wire);
                return Iso8583Message.decode(readFrame(sock.getInputStream()));
            }
        };
    }

    /** Handles an outbound ISO 8583 message from the participant's switch and submits it to ELEPAY-IPN. */
    public Iso8583Message handleOutbound(Iso8583Message request) {
        Objects.requireNonNull(request, "request");
        String responseMti = responseMti(request.mti());
        Instant now = clock.instant();
        try {
            if ("0100".equals(request.mti()) && PROC_COP_ENQUIRY.equals(request.field(3))) {
                return handleCopEnquiry(request);
            }
            Iso8583Message normalized = normalizeAccounts(request);
            var translated = translator.toIso20022(normalized, participant, now);
            var op = operationFor(translated.operation());
            var reply = gateway.submit(op, translated.envelope());
            // HTTP 202 means IPN admitted the payment (pending receiver acceptance), NOT final settlement.
            String respCode = reply.status() == 200 ? "00" : (reply.status() == 202 ? "09" : "96");
            var meta = new LinkedHashMap<String, String>();
            meta.put("OP", translated.operation());
            meta.put("MSGID", translated.messageId());
            String reqId = extractJsonString(new String(reply.body(), StandardCharsets.UTF_8), "requestId");
            if (reqId != null && REQ_ID_VALUE.matcher(reqId).matches()) meta.put("REQ_ID", reqId);
            return buildReply(responseMti, request, respCode, Iso8583Translator.encodePrivateData(meta));
        } catch (ClearingException | IllegalArgumentException e) {
            return buildReply(responseMti, request, "30", "ERR=INVALID_MESSAGE");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return buildReply(responseMti, request, "96", "ERR=GATEWAY_UNAVAILABLE");
        } catch (Exception e) {
            return buildReply(responseMti, request, "96", "ERR=GATEWAY_UNAVAILABLE");
        }
    }

    /** Handles an inbound ISO 20022 delivery (pacs.008 or pacs.004) from ELEPAY-IPN, forwards ISO 8583 to the peer switch, and submits pacs.002 back. */
    public ParticipantClient.VerifiedResponse processInboundDelivery(
            String operation, String sender, byte[] packedEnvelope, SwitchPeer peerSwitch) throws Exception {
        ParticipantProtocol.validateActor(sender);
        Objects.requireNonNull(peerSwitch, "peerSwitch");
        IsoEnvelope.Header header = envelope.readHeader(IsoEnvelope.unpack(packedEnvelope).header());
        return processInboundDelivery(operation, sender, header.created(), packedEnvelope, peerSwitch);
    }

    /**
     * Handles an inbound ISO 20022 delivery using an explicit admission/envelope timestamp for BAH-vs-Document
     * verification while stamping outbound ISO 8583 and pacs.002 messages with the current bridge clock.
     */
    public ParticipantClient.VerifiedResponse processInboundDelivery(
            String operation, String sender, Instant envelopeTimestamp, byte[] packedEnvelope, SwitchPeer peerSwitch) throws Exception {
        ParticipantProtocol.validateActor(sender);
        Objects.requireNonNull(envelopeTimestamp, "envelopeTimestamp");
        Objects.requireNonNull(peerSwitch, "peerSwitch");
        IsoProfile.Message parsed = envelope.verify(operation, sender, envelopeTimestamp, packedEnvelope);
        Iso8583Message outboundToPeer = translator.toIso8583(parsed, sender, clock.instant());
        if (!participant.equals(outboundToPeer.field(33))) {
            throw new ClearingException("inbound_receiver_mismatch");
        }
        Iso8583Message peerReply = peerSwitch.exchange(outboundToPeer);
        String expectedReplyMti = responseMti(outboundToPeer.mti());
        if (!expectedReplyMti.equals(peerReply.mti())) {
            throw new ClearingException("invalid_peer_response_mti");
        }
        // Strictly verify request/reply correlation and bind DE 48 references to the sent payment.
        Iso8583Message enrichedReply = enrichDecisionReply(operation, outboundToPeer, peerReply);
        var pacs002 = translator.toIso20022(enrichedReply, participant, clock.instant());
        return gateway.submit(ParticipantClient.Operation.DECISION, pacs002.envelope());
    }

    /** Serves a single 2-byte length-prefixed ISO 8583 request/response on an accepted socket. */
    public void serveConnection(Socket socket) throws IOException {
        int timeoutMs = Math.toIntExact(Settings.get(Settings.Key.GATEWAY_REQUEST_DEADLINE_SECONDS) * 1000L);
        socket.setSoTimeout(timeoutMs);
        if (socket instanceof SSLSocket ssl) {
            verifyTlsPeer(ssl);
        } else if (pinnedPeerSha256 != null) {
            throw new IOException("TLSv1.3 mutual authentication required when peer pin is configured");
        }
        byte[] frame = readFrame(socket.getInputStream());
        Iso8583Message request = Iso8583Message.decode(frame);
        Iso8583Message reply = handleOutbound(request);
        writeFrame(socket.getOutputStream(), reply.encode());
    }

    /** Runs an accept loop on a TLS 1.3 mTLS server socket until interrupted or closed. */
    public void serveLoop(SSLServerSocket server, ExecutorService workers) throws IOException {
        server.setEnabledProtocols(new String[]{"TLSv1.3"});
        server.setNeedClientAuth(true);
        while (!Thread.currentThread().isInterrupted() && !server.isClosed()) {
            Socket client = server.accept();
            try {
                workers.execute(() -> {
                    try (client) {
                        serveConnection(client);
                    } catch (IOException | RuntimeException ignored) {
                        // Fail closed: malformed, unauthenticated, or timed-out client connections are dropped.
                    }
                });
            } catch (RejectedExecutionException rejected) {
                try {
                    client.close();
                } catch (IOException ignored) {
                    // Best-effort close on overload or shutdown.
                }
                if (workers.isShutdown()) {
                    break;
                }
            }
        }
    }

    private void verifyTlsPeer(SSLSocket ssl) throws IOException {
        var session = ssl.getSession();
        if (!"TLSv1.3".equals(session.getProtocol())) {
            throw new IOException("TLSv1.3 required");
        }
        try {
            var cert = (java.security.cert.X509Certificate) session.getPeerCertificates()[0];
            cert.checkValidity();
            if (pinnedPeerSha256 != null) {
                String fp = java.util.HexFormat.of().formatHex(
                        java.security.MessageDigest.getInstance("SHA-256").digest(cert.getEncoded()));
                if (!java.security.MessageDigest.isEqual(
                        fp.getBytes(StandardCharsets.US_ASCII),
                        pinnedPeerSha256.getBytes(StandardCharsets.US_ASCII))) {
                    throw new IOException("TLS peer certificate pin mismatch");
                }
            }
        } catch (IOException e) {
            throw e;
        } catch (Exception e) {
            throw new IOException("TLS peer certificate verification failed", e);
        }
    }

    public static byte[] readFrame(InputStream in) throws IOException {
        var dis = new DataInputStream(in);
        int len = dis.readUnsignedShort();
        if (len == 0 || len > MAX_FRAME_BYTES) {
            throw new IOException("Invalid ISO 8583 frame length: " + len);
        }
        byte[] buf = new byte[len];
        dis.readFully(buf);
        return buf;
    }

    public static void writeFrame(OutputStream out, byte[] payload) throws IOException {
        if (payload == null || payload.length == 0 || payload.length > MAX_FRAME_BYTES) {
            throw new IOException("Invalid ISO 8583 frame payload length");
        }
        var dos = new DataOutputStream(out);
        dos.writeShort(payload.length);
        dos.write(payload);
        dos.flush();
    }

    private Iso8583Message handleCopEnquiry(Iso8583Message request)
            throws IOException, GeneralSecurityException, InterruptedException {
        String target = request.requiredField(33);
        ParticipantProtocol.validateActor(target);
        String acct = normalizeAccount(request.requiredField(103));
        byte[] body = (target + "|" + acct).getBytes(StandardCharsets.US_ASCII);
        var reply = gateway.submit(ParticipantClient.Operation.COP_REQUEST, body);
        String json = new String(reply.body(), StandardCharsets.UTF_8);
        String outcome = extractJsonString(json, "outcome");
        if (outcome != null && !OUTCOME_VALUE.matcher(outcome).matches()) {
            outcome = null;
        }
        if ("FOUND".equals(outcome)) {
            String name = sanitizePrivateValue(extractJsonString(json, "name"));
            var meta = new LinkedHashMap<String, String>();
            meta.put("OUTCOME", "FOUND");
            if (!name.isEmpty()) meta.put("NAME", name);
            return buildReply("0110", request, "00", Iso8583Translator.encodePrivateData(meta));
        }
        if ("PENDING".equals(outcome) || "QUEUED".equals(outcome)) {
            return buildReply("0110", request, "09", "OUTCOME=PENDING");
        }
        return buildReply("0110", request, "14", "OUTCOME=NOT_FOUND");
    }

    private static String sanitizePrivateValue(String raw) {
        if (raw == null) return "";
        var sb = new StringBuilder(Math.min(raw.length(), 140));
        for (int i = 0; i < raw.length() && sb.length() < 140; i++) {
            char c = raw.charAt(i);
            if (c >= 0x20 && c <= 0x7E && c != ';' && c != '=') sb.append(c);
            else sb.append(' ');
        }
        return sb.toString().strip();
    }

    private String normalizeAccount(String raw) {
        if (raw == null || raw.isBlank()) throw new IllegalArgumentException("account required");
        String normalized = accountNormalizer.apply(raw.strip());
        if (normalized == null || normalized.isBlank()) throw new IllegalArgumentException("account required");
        return normalized;
    }

    private Iso8583Message normalizeAccounts(Iso8583Message msg) {
        if (!msg.hasField(102) && !msg.hasField(103)) return msg;
        var updated = new TreeMap<>(msg.fields());
        if (updated.containsKey(102)) updated.put(102, normalizeAccount(updated.get(102)));
        if (updated.containsKey(103)) updated.put(103, normalizeAccount(updated.get(103)));
        return new Iso8583Message(msg.mti(), updated);
    }

    private Iso8583Message enrichDecisionReply(String originalOp, Iso8583Message sentToMomo, Iso8583Message momoReply) {
        String sentStan = sentToMomo.requiredField(11);
        if (!momoReply.hasField(11) || !sentStan.equals(momoReply.field(11))) {
            throw new ClearingException("peer_reply_stan_mismatch");
        }
        String sentRrn = sentToMomo.field(37);
        if (momoReply.hasField(37) && sentRrn != null && !sentRrn.equals(momoReply.field(37))) {
            throw new ClearingException("peer_reply_rrn_mismatch");
        }
        if (momoReply.hasField(4) && sentToMomo.hasField(4) && !sentToMomo.field(4).equals(momoReply.field(4))) {
            throw new ClearingException("peer_reply_amount_mismatch");
        }
        if (momoReply.hasField(49) && sentToMomo.hasField(49) && !sentToMomo.field(49).equals(momoReply.field(49))) {
            throw new ClearingException("peer_reply_currency_mismatch");
        }

        var sentMeta = Iso8583Translator.parsePrivateData(sentToMomo.field(48));
        var replyMeta = new LinkedHashMap<>(Iso8583Translator.parsePrivateData(momoReply.field(48)));
        String expectedOrigVer = IsoProfile.versionFor(originalOp);
        String expectedOrigMsg = sentMeta.get("MSGID");
        bindCheckedMeta(replyMeta, "ORIG_VER", expectedOrigVer);
        bindCheckedMeta(replyMeta, "ORIG_MSG", expectedOrigMsg);
        if ("pacs.004".equals(originalOp)) {
            bindCheckedMeta(replyMeta, "ORIG_TX", sentMeta.get("RTR_ID"));
        } else {
            bindCheckedMeta(replyMeta, "ORIG_E2E", sentMeta.get("E2E"));
            bindCheckedMeta(replyMeta, "ORIG_TX", sentMeta.get("TXID"));
            bindCheckedMeta(replyMeta, "UETR", sentMeta.get("UETR"));
        }
        return Iso8583Message.builder("0210")
                .field(3, sentToMomo.field(3))
                .field(11, sentStan)
                .field(32, participant)
                .field(37, sentRrn)
                .field(39, momoReply.requiredField(39))
                .field(48, Iso8583Translator.encodePrivateData(replyMeta))
                .build();
    }

    private static void bindCheckedMeta(java.util.Map<String, String> replyMeta, String key, String expected) {
        if (expected == null) return;
        String supplied = replyMeta.get(key);
        if (supplied != null && !expected.equals(supplied)) {
            throw new ClearingException("peer_reply_reference_mismatch");
        }
        replyMeta.put(key, expected);
    }

    private Iso8583Message buildReply(String mti, Iso8583Message req, String responseCode, String privateData) {
        var b = Iso8583Message.builder(mti)
                .field(3, req.field(3))
                .field(4, req.field(4))
                .field(11, req.field(11))
                .field(32, participant)
                .field(33, req.field(33))
                .field(37, req.field(37))
                .field(39, responseCode)
                .field(49, req.field(49));
        if (privateData != null && !privateData.isEmpty()) b.field(48, privateData);
        return b.build();
    }

    private static ParticipantClient.Operation operationFor(String op) {
        return switch (op) {
            case "pacs.008" -> ParticipantClient.Operation.CREDIT;
            case "pacs.002" -> ParticipantClient.Operation.DECISION;
            case "pacs.028" -> ParticipantClient.Operation.INQUIRY;
            case "pacs.004" -> ParticipantClient.Operation.RETURN;
            default -> throw new ClearingException("unsupported_iso_operation");
        };
    }

    private static String responseMti(String mti) {
        return switch (mti) {
            case "0100" -> "0110";
            case "0200" -> "0210";
            case "0400" -> "0410";
            case "0420" -> "0430";
            default -> "0210";
        };
    }

    static String extractJsonString(String json, String field) {
        if (json == null || field == null) return null;
        int len = json.length();
        int depth = 0;
        int i = 0;
        while (i < len) {
            char c = json.charAt(i);
            if (c == '{' || c == '[') {
                depth++;
                i++;
            } else if (c == '}' || c == ']') {
                depth--;
                i++;
            } else if (c == '"') {
                var key = parseJsonString(json, i);
                if (key == null) return null;
                i = key.nextIndex();
                while (i < len && Character.isWhitespace(json.charAt(i))) i++;
                if (i < len && json.charAt(i) == ':') {
                    i++;
                    while (i < len && Character.isWhitespace(json.charAt(i))) i++;
                    if (depth == 1 && field.equals(key.value())) {
                        if (i < len && json.charAt(i) == '"') {
                            var val = parseJsonString(json, i);
                            return val == null ? null : val.value();
                        }
                        return null;
                    }
                    if (i < len && json.charAt(i) == '"') {
                        var skipped = parseJsonString(json, i);
                        if (skipped == null) return null;
                        i = skipped.nextIndex();
                    }
                }
            } else {
                i++;
            }
        }
        return null;
    }

    private record ParsedJsonString(String value, int nextIndex) {}

    private static ParsedJsonString parseJsonString(String json, int startQuote) {
        int len = json.length();
        if (startQuote >= len || json.charAt(startQuote) != '"') return null;
        var sb = new StringBuilder();
        int i = startQuote + 1;
        while (i < len) {
            char c = json.charAt(i++);
            if (c == '"') {
                return new ParsedJsonString(sb.toString(), i);
            }
            if (c == '\\') {
                if (i >= len) return null;
                char esc = json.charAt(i++);
                switch (esc) {
                    case '"' -> sb.append('"');
                    case '\\' -> sb.append('\\');
                    case '/' -> sb.append('/');
                    case 'b' -> sb.append('\b');
                    case 'f' -> sb.append('\f');
                    case 'n' -> sb.append('\n');
                    case 'r' -> sb.append('\r');
                    case 't' -> sb.append('\t');
                    case 'u' -> {
                        if (i + 4 > len) return null;
                        int code = 0;
                        for (int j = 0; j < 4; j++) {
                            int d = Character.digit(json.charAt(i + j), 16);
                            if (d < 0) return null;
                            code = (code << 4) | d;
                        }
                        sb.append((char) code);
                        i += 4;
                    }
                    default -> { return null; }
                }
            } else if (c < 0x20) {
                return null;
            } else {
                sb.append(c);
            }
        }
        return null;
    }
}
