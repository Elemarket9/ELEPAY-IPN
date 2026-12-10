package com.elepay.ipn.kernel;

import java.io.PrintStream;
import java.time.Instant;
import java.util.Locale;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * One JSON line per terminal event (a gateway request answered, a clearing message finished), for log shipping
 * and latency tracking. JDK only. Lines carry identifiers, outcome codes and timing, never personal data: no
 * names, account numbers, national ID numbers or message bodies.
 *
 * <pre>{"ts":"2026-12-07T02:50:01.123Z","event":"clearing.message","actor":"BANK-A","request":"…","uetr":"…",
 *  "outcome":"PDNG","latency_ms":4.21}</pre>
 *
 * Writes to standard output by default; one synchronized println per event, so lines never interleave.
 */
public final class AuditLog {
    private static final Pattern CODE = Pattern.compile("[A-Za-z0-9_.:\\-]{1,64}");
    private static volatile PrintStream out = System.out;
    private AuditLog() {}

    /** Redirects output (tests). */
    public static void to(PrintStream stream) { out = java.util.Objects.requireNonNull(stream); }

    /**
     * @param event   dotted event name, e.g. "gateway.request"
     * @param actor   participant ID the event belongs to
     * @param request bank request ID, or null
     * @param uetr    payment UETR, or null
     * @param outcome status or error code (e.g. "PDNG", "ACSC", "insufficient_prefund", "403")
     * @param startNanos {@link System#nanoTime()} when handling began
     * @param detail  optional short code (e.g. the operation name), or null
     */
    public static void event(String event, String actor, UUID request, UUID uetr, String outcome, long startNanos, String detail) {
        long elapsed = Math.max(0,System.nanoTime() - startNanos);
        OperationalMetrics.record(event,outcome,detail,elapsed);
        double ms = elapsed / 1_000_000.0;
        var b = new StringBuilder(192).append("{\"ts\":\"").append(Instant.now()).append('"');
        field(b, "event", event); field(b, "actor", actorCode(actor));
        if (request != null) field(b, "request", request.toString());
        if (uetr != null) field(b, "uetr", uetr.toString());
        field(b, "outcome", outcome == null ? "unknown" : outcome);
        if (detail != null) field(b, "operation", detail);
        b.append(",\"latency_ms\":").append(String.format(Locale.ROOT, "%.2f", ms)).append('}');
        var stream = out;
        synchronized (stream) { stream.println(b); }
    }

    /** Never log exception messages or untrusted actor text. */
    public static String failureCode(Throwable failure) {
        if(failure instanceof ClearingException c)return c.code();
        if(failure instanceof java.sql.SQLException s)return s.getSQLState()==null?"sql_failure":s.getSQLState();
        return failure.getClass().getSimpleName();
    }

    public static String actorCode(String actor) {
        return ParticipantProtocol.isParticipantId(actor)?actor:"invalid_actor";
    }

    /** Only short codes are logged; anything else (free text that could carry personal data) becomes "redacted". */
    private static void field(StringBuilder b, String name, String value) {
        b.append(",\"").append(name).append("\":\"").append(value != null && CODE.matcher(value).matches() ? value : "redacted").append('"');
    }
}
