package com.elepay.ipn.ledger;

import com.elepay.ipn.kernel.Settings;
import com.elepay.ipn.kernel.ParticipantProtocol;
import com.elepay.ipn.kernel.ClearingException;
import com.elepay.ipn.kernel.Money;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

import static com.elepay.ipn.ledger.LedgerSql.*;
import java.util.regex.Pattern;
import javax.sql.DataSource;

/**
 * Internal, transport-neutral settlement service. The future gateway must supply
 * the authenticated participant; this class is not a client authentication boundary.
 */
public final class JdbcClearingStore {
    private static final Pattern PARTICIPANT = ParticipantProtocol.ID;
    private static final Pattern SHA256 = Pattern.compile("[0-9a-f]{64}");
    private static final String TRANSFER_FIELDS = "id,sender,receiver,amount,state";
    private final DataSource source;
    private final Connection boundConnection;

    public enum State { AWAITING, PENDING_INQUIRY, SETTLED_FINAL, REJECTED }
    public enum Decision { ACCEPT, REJECT }
    public record Transfer(UUID id, String sender, String receiver, BigDecimal amount, State state) {}
    public record Event(long sequence, UUID transferId, String kind, String sender, String receiver,
                        BigDecimal amount, OffsetDateTime emittedAt) {}
    private record ParticipantRow(String id, String state, BigDecimal limit) {}

    public JdbcClearingStore(DataSource source) { this(source,null); }
    private JdbcClearingStore(DataSource source,Connection bound) {
        this.source=Objects.requireNonNull(source);this.boundConnection=bound;
    }
    /** Internal worker owns commit and rollback for the whole ISO transaction. */
    public JdbcClearingStore boundTo(Connection c) throws SQLException {
        if(c.getAutoCommit())throw new SQLException("ISO worker requires explicit transaction");
        return new JdbcClearingStore(source,c);
    }

    /** Direct API: consumes the sender's signed canonical "ipn.transfer" mandate for this transfer id. */
    public Transfer reserve(String sender, String receiver, UUID id, String rawAmount) throws SQLException {
        return auditedReserve(sender,receiver,id,rawAmount,null,null,false,null);
    }

    /** Trusted ingress supplies the digest of the complete authenticated business payload. */
    public Transfer reserve(String sender,String receiver,UUID id,String rawAmount,String payloadSha256)
            throws SQLException {
        return reserve(sender,receiver,id,rawAmount,payloadSha256,null);
    }

    /** As above, consuming the mandate the sender's gateway recorded for its signed request (V034). */
    public Transfer reserve(String sender,String receiver,UUID id,String rawAmount,String payloadSha256,UUID sourceRequest)
            throws SQLException {
        return auditedReserve(sender,receiver,id,rawAmount,payloadSha256,sourceRequest,true,null);
    }

    /** As above, reusing a VerifiedInbox.Entry already verified in the same transaction. */
    public Transfer reserve(String sender,String receiver,UUID id,String rawAmount,String payloadSha256,UUID sourceRequest,
                            com.elepay.ipn.kernel.VerifiedInbox.Entry preverified)
            throws SQLException {
        return auditedReserve(sender,receiver,id,rawAmount,payloadSha256,sourceRequest,true,preverified);
    }

    private Transfer auditedReserve(String sender,String receiver,UUID id,String amount,String hash,UUID request,boolean requireHash,
                                    com.elepay.ipn.kernel.VerifiedInbox.Entry preverified)throws SQLException{
        return auditedMoney("reserve",sender,request,id,()->{
            if(requireHash&&(hash==null||!SHA256.matcher(hash).matches()))throw new ClearingException("invalid_payload_hash");
            return reserveInternal(sender,receiver,id,amount,hash,request,preverified);
        });
    }

    private Transfer reserveInternal(String sender,String receiver,UUID id,String rawAmount,String payloadSha256,
                                     UUID sourceRequest,com.elepay.ipn.kernel.VerifiedInbox.Entry preverified) throws SQLException {
        participant(sender);
        participant(receiver);
        if (sender.equals(receiver)) throw new ClearingException("same_participant");
        if (id == null) throw new ClearingException("invalid_transfer_id");
        BigDecimal amount = Money.parse(rawAmount);
        String digest = payloadSha256 == null ? canonicalDigest(sender,receiver,id,amount) : payloadSha256;
        return transact(false, c -> {
            try(var p=c.prepareStatement("SELECT pg_advisory_xact_lock(hashtextextended(?,0))")){
                p.setString(1,"uetr:"+id);p.execute();
            }
            Transfer existing = one(c, "SELECT " + TRANSFER_FIELDS + " FROM transfers WHERE id=?",
                    JdbcClearingStore::readTransfer, id);
            if (existing != null) return replay(c,existing,sender,receiver,amount,digest);
            assertOpen(c,sender,receiver);

            var people = query(c, "SELECT * FROM lock_ipn_participants(?,?)", rs ->
                new ParticipantRow(rs.getString("id"), rs.getString("status"), rs.getBigDecimal("per_transfer")),
                sender, receiver);
            if (people.size() != 2 || people.stream().anyMatch(p -> !p.state().equals("ACTIVE")))
                throw new ClearingException("participant_unavailable");
            BigDecimal limit = people.stream().filter(p -> p.id().equals(sender)).findFirst().orElseThrow().limit();
            if (amount.compareTo(limit) > 0) throw new ClearingException("transfer_limit");

            // The participant's authority: the gateway's mandate, independently re-verified here against
            // the participant's own signature on the stored message before the database will debit.
            UUID source = sourceRequest != null ? sourceRequest : one(c, """
                    SELECT financial_pick_debit(?,?,?,?)
                    """, rs -> rs.getObject(1,UUID.class), sender, receiver, id, amount);
            if (source == null) throw new ClearingException("debit_not_authorized");
            SignedSource.verify(c,sender,source,receiver,id,amount,preverified);

            Transfer created;
            try {
                created = one(c, "SELECT * FROM ipn_reserve(?,?,?,?,?,?)", JdbcClearingStore::readTransfer,
                    sender,receiver,id,amount,digest,source);
            } catch (SQLException e) {
                throw mapped(e);
            }
            if (created == null) {
                return replay(c,one(c, "SELECT " + TRANSFER_FIELDS + " FROM transfers WHERE id=?",
                    JdbcClearingStore::readTransfer, id),sender,receiver,amount,digest);
            }
            return created;
        });
    }

    public Transfer decide(String receiver, UUID id, Decision decision) throws SQLException {
        return auditedMoney("decide",receiver,null,id,()->decideInternal(receiver,id,decision));
    }

    private Transfer decideInternal(String receiver, UUID id, Decision decision) throws SQLException {
        participant(receiver);
        if (id == null) throw new ClearingException("invalid_transfer_id");
        if (decision == null) throw new ClearingException("invalid_decision");
        State desired = decision == Decision.ACCEPT ? State.SETTLED_FINAL : State.REJECTED;
        return transact(false, c -> {
            Transfer row = one(c, "SELECT " + TRANSFER_FIELDS +
                " FROM transfers WHERE id=? AND receiver=?", JdbcClearingStore::readTransfer, id, receiver);
            if (row == null) throw new ClearingException("transfer_not_found");
            if (row.state() == desired) return row;
            if (row.state() != State.AWAITING && row.state() != State.PENDING_INQUIRY)
                throw new ClearingException("decision_conflict");

            assertOpen(c,row.sender(),row.receiver());
            // The database settles to the transfer's own receiver or releases to its own sender, nothing else.
            try {
                try(var p=c.prepareStatement("SELECT native_assert_participants_active(?,?)")){
                    p.setString(1,row.sender());p.setString(2,row.receiver());p.execute();
                }
                return one(c, "SELECT * FROM ipn_decide(?,?,?)", JdbcClearingStore::readTransfer,
                    receiver, id, desired == State.SETTLED_FINAL);
            } catch (SQLException e) {
                throw mapped(e);
            }
        });
    }

    /** A bound transaction is only staged here; the outer clearing receipt logs its committed result. */
    private Transfer auditedMoney(String operation,String actor,UUID request,UUID id,MoneyWork work)throws SQLException{
        long started=System.nanoTime();
        boolean bound=boundConnection!=null;
        String event=bound?"ledger.staged":"ledger.result";
        try{
            Transfer result=work.run();
            com.elepay.ipn.kernel.AuditLog.event(event,actor,request,id,
                bound?"STAGED_"+result.state().name():result.state().name(),started,operation);
            return result;
        }catch(SQLException|RuntimeException|Error failure){
            com.elepay.ipn.kernel.AuditLog.event(bound?"ledger.attempt":"ledger.failure",actor,request,id,
                com.elepay.ipn.kernel.AuditLog.failureCode(failure),started,operation);
            throw failure;
        }
    }
    @FunctionalInterface private interface MoneyWork { Transfer run() throws SQLException; }

    public Transfer inquiry(String participant, UUID id) throws SQLException {
        participant(participant);
        if (id == null) throw new ClearingException("invalid_transfer_id");
        return transact(true, c -> {
            var record = one(c, "SELECT "+TRANSFER_FIELDS+" FROM transfers WHERE id=? AND (sender=? OR receiver=?)",
                JdbcClearingStore::readTransfer,id,participant,participant);
            if (record == null) throw new ClearingException("transfer_not_found");
            return record;
        });
    }

    public List<Event> events(String actor, long after, int limit) throws SQLException {
        participant(actor);
        if (after < 0 || limit < 1 || limit > Settings.getInt(Settings.Key.EVENT_PAGE_LIMIT)) throw new ClearingException("invalid_event_cursor");
        if (boundConnection == null) {
            try {
                transact(false, c -> one(c, "SELECT project_participant_events(?,NULL)", rs -> rs.getInt(1), actor));
            } catch (SQLException ex) {
                if (!"25006".equals(ex.getSQLState()) && !"22023".equals(ex.getSQLState())) throw ex;
            }
        }
        return transact(true,c -> List.copyOf(query(c, """
                SELECT sequence,transfer,kind,sender,receiver,amount,emitted_at
                FROM participant_event WHERE recipient=? AND sequence>?
                ORDER BY sequence LIMIT ?
                """, rs -> new Event(rs.getLong(1),rs.getObject(2,UUID.class),rs.getString(3),
                    rs.getString(4),rs.getString(5),rs.getBigDecimal(6),rs.getObject(7,OffsetDateTime.class)),
                actor,after,limit)));
    }

    /** Moves expired transfers to inquiry. It does not credit or release any funds. */
    public int markOverdue(int limit) throws SQLException {
        long maxBatch = Settings.Key.OVERDUE_SWEEP_BATCH.max();
        if (limit < 1 || limit > maxBatch) throw new IllegalArgumentException("expiry batch limit must be 1–" + maxBatch);
        return transact(false, c -> one(c,"SELECT ipn_mark_overdue(?)",rs -> rs.getInt(1),limit));
    }

    /** Participant-scoped pass for an existing clearing worker. No monetary mutation. */
    public int markOverdue(String sender, int limit) throws SQLException {
        participant(sender);
        long maxBatch = Settings.Key.OVERDUE_SWEEP_BATCH.max();
        if (limit < 1 || limit > maxBatch) throw new IllegalArgumentException("expiry batch limit must be 1–" + maxBatch);
        return transact(false, c -> one(c,"SELECT ipn_mark_overdue(?,?)",rs -> rs.getInt(1),sender,limit));
    }

    /** Result of an operator sweep: transfers moved, and the sending banks whose pass failed (others still ran). */
    public record SweepResult(int moved, java.util.List<String> failed) {}

    /**
     * Operator overdue sweep, one sending bank at a time: each pass gives every bank with overdue outgoing
     * transfers one batch, in its own transaction. A bank with a large backlog therefore cannot starve the others,
     * and a failure in one bank's pass (a lock timeout, say) does not stop the rest. No balance changes.
     */
    public SweepResult sweepOverdueBySender(int batch, int passes) throws SQLException {
        long maxBatch = Settings.Key.OVERDUE_SWEEP_BATCH.max();
        long maxPasses = Settings.Key.OVERDUE_SWEEP_PASSES.max();
        if (batch < 1 || batch > maxBatch) throw new IllegalArgumentException("expiry batch limit must be 1–" + maxBatch);
        if (passes < 1 || passes > maxPasses) throw new IllegalArgumentException("sweep passes must be 1–" + maxPasses);
        int moved = 0; var failed = new java.util.TreeSet<String>();
        for (int pass = 0; pass < passes; pass++) {
            var senders = transact(true, c -> {
                var list = new java.util.ArrayList<String>();
                try (var p = c.prepareStatement("SELECT DISTINCT sender FROM transfers WHERE state='AWAITING' AND deadline<=statement_timestamp() ORDER BY sender")) {
                    p.setQueryTimeout(Settings.queryTimeoutSeconds());
                    try (var r = p.executeQuery()) { while (r.next()) list.add(r.getString(1)); }
                }
                return list;
            });
            senders.removeAll(failed);
            if (senders.isEmpty()) break;
            int thisPass = 0;
            for (String sender : senders) {
                try { thisPass += markOverdue(sender, batch); }
                catch (SQLException | ClearingException e) { failed.add(sender); }
            }
            moved += thisPass;
            if (thisPass == 0) break;
        }
        return new SweepResult(moved, java.util.List.copyOf(failed));
    }

    /**
     * V111: drains pending participant_event_outbox rows using one independent bounded transaction per recipient
     * so no participant's cursor lock is ever held while projecting or waiting on another participant.
     */
    public int projectAllParticipantEvents() throws SQLException {
        if (boundConnection != null) return 0;
        int total = 0;
        var failed = new java.util.TreeSet<String>();
        while (true) {
            List<String> pending;
            try {
                pending = transact(true, c -> query(c,
                    "SELECT DISTINCT recipient FROM participant_event_outbox ORDER BY recipient",
                    rs -> rs.getString(1)));
            } catch (SQLException ex) {
                if ("42501".equals(ex.getSQLState())) return total;
                throw ex;
            }
            pending.removeAll(failed);
            if (pending.isEmpty()) break;
            int movedThisPass = 0;
            for (String recipient : pending) {
                try {
                    movedThisPass += transact(false, c -> one(c, "SELECT project_participant_events(?,NULL)", rs -> rs.getInt(1), recipient));
                } catch (SQLException ex) {
                    String st = ex.getSQLState();
                    if ("25006".equals(st) || "42501".equals(st)) return total;
                    if ("55P03".equals(st) || "57014".equals(st)) { failed.add(recipient); continue; }
                    throw ex;
                }
            }
            total += movedThisPass;
            if (movedThisPass == 0) break;
        }
        return total;
    }

    /** Read-side independent validation against a consistent database snapshot. See {@link Reconciliation}. */
    public boolean reconcile() throws SQLException {
        projectAllParticipantEvents();
        return transact(true, Settings.Key.RECOVERY_STATEMENT_TIMEOUT_MS, Reconciliation::check);
    }

    private static void participant(String actor) {
        if (actor == null || !PARTICIPANT.matcher(actor).matches())
            throw new ClearingException("invalid_participant");
    }

    private static void assertOpen(Connection c,String a,String b)throws SQLException{
        try(var p=c.prepareStatement("SELECT gov_assert_open(?,?)")){p.setString(1,a);p.setString(2,b);p.execute();}
    }
    /** Database refusals raised inside the money functions, as the typed errors callers already handle. */
    private static SQLException mapped(SQLException e) {
        String code = switch (String.valueOf(e.getSQLState())) {
            case "P1001" -> "daily_limit";
            case "P1703" -> "velocity_limit";
            // P1901 (quarantined/inactive participant) and P3408 (stripe shrink race) are intentionally transient:
            // leaving them unmapped preserves the lease so queued messages succeed once quarantine lifts or retries run.
            case "P3402", "P3501" -> "debit_not_authorized";
            case "P3502" -> "decision_not_authorized";
            case "P3409" -> "instruction_expired";
            case "P3101" -> "branch_identity_verification_required";
            case "P4001" -> "payee_name_not_confirmed";
            case "P3403" -> "insufficient_prefund";
            case "P3404" -> "participant_unavailable";
            case "P3405" -> "transfer_limit";
            case "P3406" -> "transfer_not_found";
            case "P3407" -> "decision_conflict";
            case "P3701" -> "same_sponsor_not_allowed";
            case "P3702" -> "indirect_not_sponsored";
            case "P3703" -> "indirect_unavailable";
            case "P3704" -> "indirect_transfer_limit";
            case "P3705" -> "indirect_daily_limit";
            case "P3706" -> "sponsor_exposure_limit";
            default -> null;
        };
        if (code != null) throw new ClearingException(code, e);
        return e;
    }

    private static Transfer readTransfer(ResultSet rs) throws SQLException {
        return new Transfer(rs.getObject("id",UUID.class),rs.getString("sender"),rs.getString("receiver"),
                rs.getBigDecimal("amount"),State.valueOf(rs.getString("state")));
    }

    private static Transfer replay(Connection c,Transfer record,String sender,String receiver,BigDecimal amount,
                                   String digest) throws SQLException {
        if (record==null || !record.sender().equals(sender)) throw new ClearingException("transfer_not_found");
        if (!record.receiver().equals(receiver) || record.amount().compareTo(amount)!=0
                || !digest.equals(one(c,"SELECT payload_hash FROM transfers WHERE id=?",rs -> rs.getString(1),record.id())))
            throw new ClearingException("idempotency_conflict");
        return record;
    }

    private static String canonicalDigest(String sender,String receiver,UUID id,BigDecimal amount) {
        try {
            String canonical = sender+"\n"+receiver+"\n"+id+"\n"+amount.toPlainString();
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(canonical.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable",e);
        }
    }

    private <T> T transact(boolean readOnly, Work<T> work) throws SQLException {
        return transact(readOnly, Settings.Key.DB_STATEMENT_TIMEOUT_MS, work);
    }

    private <T> T transact(boolean readOnly, Settings.Key statementTimeout, Work<T> work) throws SQLException {
        if(!readOnly)Settings.requireOperationalMode();
        if(boundConnection!=null){
            if(!readOnly)com.elepay.ipn.kernel.SigningDomain.current().requireDatabase(boundConnection);
            return work.run(boundConnection);
        }
        try (Connection c = source.getConnection()) {
            int prevNetworkTimeout = -1;
            boolean adjustedNetworkTimeout = false;
            if (statementTimeout != Settings.Key.DB_STATEMENT_TIMEOUT_MS) {
                try {
                    prevNetworkTimeout = c.getNetworkTimeout();
                    long target = Settings.get(statementTimeout) + Settings.get(Settings.Key.DB_SOCKET_TIMEOUT_SECONDS) * 1000L;
                    int targetNetworkTimeout = (int) Math.min(Integer.MAX_VALUE, target);
                    if (prevNetworkTimeout > 0 && targetNetworkTimeout > prevNetworkTimeout) {
                        c.setNetworkTimeout(Runnable::run, targetNetworkTimeout);
                        adjustedNetworkTimeout = true;
                    }
                } catch (java.sql.SQLFeatureNotSupportedException | UnsupportedOperationException ignored) {
                }
            }
            try {
                c.setReadOnly(readOnly);
                c.setTransactionIsolation(readOnly ? Connection.TRANSACTION_REPEATABLE_READ : Connection.TRANSACTION_READ_COMMITTED);
                c.setAutoCommit(false);
                try {
                    Settings.applyTransactionTimeouts(c, Settings.Key.DB_LOCK_TIMEOUT_MS, statementTimeout);
                    if(!readOnly)com.elepay.ipn.kernel.SigningDomain.current().requireDatabase(c);
                    T answer = work.run(c);
                    c.commit();
                    return answer;
                } catch (SQLException | RuntimeException | Error e) {
                    try { c.rollback(); } catch (SQLException rollback) { e.addSuppressed(rollback); }
                    throw e;
                }
            } finally {
                if (adjustedNetworkTimeout) {
                    try {
                        c.setNetworkTimeout(Runnable::run, prevNetworkTimeout);
                    } catch (SQLException | UnsupportedOperationException ignored) {
                    }
                }
            }
        }
    }

    @FunctionalInterface private interface Work<T> { T run(Connection connection) throws SQLException; }
}
