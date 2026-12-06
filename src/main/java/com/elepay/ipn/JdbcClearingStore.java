package com.elepay.ipn;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import java.util.regex.Pattern;
import javax.sql.DataSource;

/**
 * Internal, transport-neutral settlement service. The future gateway must supply
 * the authenticated participant; this class is not a client authentication boundary.
 */
public final class JdbcClearingStore {
    private static final Pattern PARTICIPANT = Pattern.compile("[A-Z0-9][A-Z0-9-]{0,31}");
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
    private record JournalRow(long sequence, UUID transfer, String debit, String credit,
                              BigDecimal amount, byte[] previous, byte[] hash) {}
    private record Head(long sequence, byte[] hash) {}

    public JdbcClearingStore(DataSource source) { this(source,null); }
    private JdbcClearingStore(DataSource source,Connection bound) {
        this.source=Objects.requireNonNull(source);this.boundConnection=bound;
    }
    /** Internal worker owns commit and rollback for the whole ISO transaction. */
    JdbcClearingStore boundTo(Connection c) throws SQLException {
        if(c.getAutoCommit())throw new SQLException("ISO worker requires explicit transaction");
        return new JdbcClearingStore(source,c);
    }

    /** Direct API: consumes the sender's signed canonical "ipn.transfer" mandate for this transfer id. */
    public Transfer reserve(String sender, String receiver, UUID id, String rawAmount) throws SQLException {
        return reserveInternal(sender,receiver,id,rawAmount,null,null);
    }

    /** Trusted ingress supplies the digest of the complete authenticated business payload. */
    public Transfer reserve(String sender,String receiver,UUID id,String rawAmount,String payloadSha256)
            throws SQLException {
        return reserve(sender,receiver,id,rawAmount,payloadSha256,null);
    }

    /** As above, consuming the mandate the sender's gateway recorded for its signed request (V034). */
    public Transfer reserve(String sender,String receiver,UUID id,String rawAmount,String payloadSha256,UUID sourceRequest)
            throws SQLException {
        if (payloadSha256 == null || !SHA256.matcher(payloadSha256).matches())
            throw new ClearingException("invalid_payload_hash");
        return reserveInternal(sender,receiver,id,rawAmount,payloadSha256,sourceRequest);
    }

    private Transfer reserveInternal(String sender,String receiver,UUID id,String rawAmount,String payloadSha256,
                                     UUID sourceRequest) throws SQLException {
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
                    SELECT m.request_id FROM debit_mandates m
                    WHERE m.participant=? AND m.transfer_id=? AND m.receiver=? AND m.amount=?
                      AND NOT EXISTS (SELECT 1 FROM transfers t WHERE t.sender=m.participant AND t.source_request=m.request_id)
                    ORDER BY m.created_at DESC LIMIT 1
                    """, rs -> rs.getObject(1,UUID.class), sender, id, receiver, amount);
            if (source == null) throw new ClearingException("debit_not_authorized");
            SignedSource.verify(c,sender,source,receiver,id,amount);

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
            try(var p=c.prepareStatement("SELECT native_assert_participants_active(?,?)")){
                p.setString(1,row.sender());p.setString(2,row.receiver());p.execute();
            }
            // The database settles to the transfer's own receiver or releases to its own sender, nothing else.
            try {
                return one(c, "SELECT * FROM ipn_decide(?,?,?)", JdbcClearingStore::readTransfer,
                    receiver, id, desired == State.SETTLED_FINAL);
            } catch (SQLException e) {
                throw mapped(e);
            }
        });
    }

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
        if (after < 0 || limit < 1 || limit > 100) throw new ClearingException("invalid_event_cursor");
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
        if (limit < 1 || limit > 1000) throw new IllegalArgumentException("expiry batch limit must be 1–1000");
        return transact(false, c -> one(c,"SELECT ipn_mark_overdue(?)",rs -> rs.getInt(1),limit));
    }

    /** Read-side independent validation against a consistent database snapshot. */
    public boolean reconcile() throws SQLException {
        return transact(true, c -> {
            long seen = 0;
            byte[] previous = new byte[32];
            try (var statement = c.prepareStatement("SELECT * FROM journal ORDER BY seq")) {
                statement.setFetchSize(512);
                try (var rows = statement.executeQuery()) {
                    while (rows.next()) {
                        var row = new JournalRow(rows.getLong("seq"),rows.getObject("transfer",UUID.class),
                            rows.getString("debit"),rows.getString("credit"),rows.getBigDecimal("amount"),
                            rows.getBytes("prev_hash"),rows.getBytes("entry_hash"));
                        seen++;
                        byte[] computed = JournalDigest.hash(previous,seen,row.transfer(),row.debit(),row.credit(),row.amount());
                        if (row.sequence()!=seen || !MessageDigest.isEqual(row.previous(),previous)
                                || !MessageDigest.isEqual(row.hash(),computed)) return false;
                        previous = computed;
                    }
                }
            }
            Head head = one(c,"SELECT seq,hash FROM chain_head WHERE singleton",rs -> new Head(rs.getLong(1),rs.getBytes(2)));
            if (head == null || head.sequence()!=seen || !MessageDigest.isEqual(head.hash(),previous)) return false;
            return !Boolean.TRUE.equals(one(c, """
                WITH legs AS (
                   SELECT debit AS participant,-amount AS delta FROM journal UNION ALL SELECT credit,amount FROM journal
                ), booked AS (SELECT participant,sum(delta) AS delta FROM legs GROUP BY participant),
                   holds AS (SELECT sender,sum(amount) AS amount FROM transfers WHERE state IN ('AWAITING','PENDING_INQUIRY')
                             GROUP BY sender),
                   streams AS (SELECT recipient,count(*) AS events,max(sequence) AS last FROM participant_event GROUP BY recipient),
                   admissions AS (SELECT sender AS participant,admission_day AS business_day,sum(amount) AS admitted FROM transfers GROUP BY sender,admission_day)
                SELECT EXISTS (
                   SELECT 1 FROM positions p LEFT JOIN booked b USING(participant)
                   LEFT JOIN holds h ON h.sender=p.participant
                   WHERE p.available+p.reserved<>p.opening+coalesce(b.delta,0) OR p.reserved<>coalesce(h.amount,0)
                ) OR EXISTS (
                   SELECT 1 FROM transfers t LEFT JOIN journal j ON j.transfer=t.id
                   WHERE (t.state='SETTLED_FINAL')<>(j.transfer IS NOT NULL)
                   OR (j.transfer IS NOT NULL AND (t.amount<>j.amount OR t.sender<>j.debit OR t.receiver<>j.credit))
                ) OR EXISTS (
                   SELECT 1 FROM iso_payment_returns r JOIN transfers o ON o.id=r.original_uetr
                   JOIN transfers t ON t.id=r.reverse_transfer
                   WHERE o.state<>'SETTLED_FINAL' OR t.sender<>o.receiver OR t.receiver<>o.sender
                   OR EXISTS(SELECT 1 FROM iso_transfer_reference f WHERE f.uetr=t.id)
                ) OR EXISTS (
                   SELECT 1 FROM iso_payment_returns r JOIN transfers o ON o.id=r.original_uetr
                   JOIN transfers t ON t.id=r.reverse_transfer WHERE t.state<>'REJECTED'
                   GROUP BY o.id,o.amount HAVING sum(t.amount)>o.amount
                ) OR EXISTS (
                   SELECT 1 FROM iso_recall_cases c JOIN transfers t ON t.id=c.original_uetr
                   WHERE c.requester<>t.sender OR c.recipient<>t.receiver
                   OR (c.original_state='SETTLED_FINAL' AND t.state<>'SETTLED_FINAL')
                ) OR EXISTS (
                   SELECT 1 FROM iso_recall_return_links l JOIN iso_payment_returns r ON r.reverse_transfer=l.reverse_transfer
                   JOIN iso_recall_cases c ON c.original_uetr=l.original_uetr JOIN transfers t ON t.id=l.reverse_transfer
                   WHERE r.original_uetr<>l.original_uetr OR r.reason<>'FOCR' OR t.sender<>c.recipient OR t.receiver<>c.requester
                ) OR EXISTS (
                   SELECT 1 FROM iso_recall_resolutions r JOIN iso_recall_cases c ON c.original_uetr=r.original_uetr
                   JOIN transfers t ON t.id=r.original_uetr
                   WHERE r.responder<>c.recipient OR (r.outcome='CNCL' AND t.state<>'REJECTED'
                    AND (t.state<>'SETTLED_FINAL' OR t.amount<>(SELECT coalesce(sum(v.amount),0)
                    FROM iso_recall_return_links l JOIN transfers v ON v.id=l.reverse_transfer
                    WHERE l.original_uetr=t.id AND v.state='SETTLED_FINAL')))
                ) OR EXISTS (
                   SELECT 1 FROM iso_rtp_requests r JOIN transfers t ON t.id=r.uetr
                   LEFT JOIN iso_rtp_payment_links l ON l.uetr=r.uetr
                   LEFT JOIN iso_rtp_decisions d ON d.uetr=r.uetr
                   LEFT JOIN iso_transfer_reference f ON f.uetr=t.id
                   WHERE l.uetr IS NULL OR d.outcome IS DISTINCT FROM 'ACCP' OR d.payer<>r.payer
                     OR t.sender<>r.payer OR t.receiver<>r.creditor OR t.amount<>r.amount
                     OR l.party_digest<>r.party_digest OR f.end_to_end_id IS DISTINCT FROM r.end_to_end_id
                     OR t.created_at<r.execution_at OR t.created_at>=r.expires_at
                ) OR EXISTS (
                   SELECT 1 FROM iso_rtp_decisions d JOIN iso_rtp_requests r USING(uetr)
                   WHERE d.payer<>r.payer OR d.decided_at>=r.expires_at
                ) OR EXISTS (
                   SELECT 1 FROM iso_transfer_reference f JOIN transfers t ON t.id=f.uetr
                   WHERE f.sender<>t.sender
                   OR resolve_transaction_identity(f.sender,'ISO20022_UETR','*',f.uetr::text) IS DISTINCT FROM f.uetr
                   OR resolve_transaction_identity(f.sender,'ISO20022_MSGID',f.sender,f.original_message_id) IS DISTINCT FROM f.uetr
                   OR resolve_transaction_identity(f.sender,'ISO20022_TXID',f.sender,f.transaction_id) IS DISTINCT FROM f.uetr
                ) OR EXISTS (
                   SELECT 1 FROM iso_payment_returns r JOIN transfers t ON t.id=r.reverse_transfer
                   WHERE resolve_transaction_identity(t.sender,'ISO20022_RTRID',t.sender,r.return_id) IS DISTINCT FROM t.id
                ) OR EXISTS (
                   SELECT 1 FROM transfers t LEFT JOIN debit_mandates m
                     ON m.participant=t.sender AND m.request_id=t.source_request
                   WHERE m.participant IS NULL OR m.receiver<>t.receiver OR m.amount<>t.amount
                     OR (m.transfer_id IS NOT NULL AND m.transfer_id<>t.id)
                ) OR EXISTS (
                   SELECT 1 FROM participant_event_cursor c FULL JOIN streams s USING(recipient)
                   WHERE c.last_sequence IS DISTINCT FROM s.last OR c.last_sequence IS DISTINCT FROM s.events
                ) OR EXISTS (
                   SELECT 1 FROM participant_daily_usage u FULL JOIN admissions a USING(participant,business_day)
                   WHERE u.admitted IS DISTINCT FROM a.admitted
                ) OR EXISTS (
                   SELECT 1 FROM transfers t CROSS JOIN LATERAL unnest(ARRAY[t.sender,t.receiver]) p(party)
                   WHERE NOT EXISTS (
                     SELECT 1 FROM participant_event e WHERE e.transfer=t.id AND e.recipient=p.party
                     AND e.kind=CASE t.state WHEN 'AWAITING' THEN 'TRANSFER_RESERVED'
                       WHEN 'PENDING_INQUIRY' THEN 'INQUIRY_REQUIRED'
                       WHEN 'SETTLED_FINAL' THEN 'TRANSFER_SETTLED' WHEN 'REJECTED' THEN 'TRANSFER_REJECTED' END
                   )
                )
                """,rs -> rs.getBoolean(1)));
        });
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
            case "P3402" -> "debit_not_authorized";
            case "P3101" -> "branch_identity_verification_required";
            case "P3403" -> "insufficient_prefund";
            case "P3404" -> "participant_unavailable";
            case "P3405" -> "transfer_limit";
            case "P3406" -> "transfer_not_found";
            case "P3407" -> "decision_conflict";
            default -> null;
        };
        if (code != null) throw new ClearingException(code);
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
        if(boundConnection!=null)return work.run(boundConnection);
        try (Connection c = source.getConnection()) {
            c.setReadOnly(readOnly);
            c.setTransactionIsolation(readOnly ? Connection.TRANSACTION_REPEATABLE_READ : Connection.TRANSACTION_READ_COMMITTED);
            c.setAutoCommit(false);
            try {
                try (var statement = c.createStatement()) {
                    statement.execute("SET LOCAL lock_timeout='3s'");
                    statement.execute("SET LOCAL statement_timeout='5s'");
                }
                T answer = work.run(c);
                c.commit();
                return answer;
            } catch (SQLException | RuntimeException | Error e) {
                try { c.rollback(); } catch (SQLException rollback) { e.addSuppressed(rollback); }
                throw e;
            }
        }
    }

    private static <T> T one(Connection c,String sql,Mapper<T> mapper,Object... args) throws SQLException {
        var rows = query(c,sql,mapper,args);
        if (rows.size()>1) throw new SQLException("Unexpected multiple rows");
        return rows.isEmpty() ? null : rows.getFirst();
    }

    private static <T> List<T> query(Connection c,String sql,Mapper<T> mapper,Object... args) throws SQLException {
        try(var p=c.prepareStatement(sql)) {
            for(int i=0;i<args.length;i++) p.setObject(i+1,args[i]);
            try(var r=p.executeQuery()) {
                var result=new ArrayList<T>();
                while(r.next()) result.add(mapper.map(r));
                return result;
            }
        }
    }

    private static int update(Connection c,String sql,Object... args) throws SQLException {
        try(var p=c.prepareStatement(sql)) {
            for(int i=0;i<args.length;i++) p.setObject(i+1,args[i]);
            return p.executeUpdate();
        }
    }

    @FunctionalInterface private interface Mapper<T> { T map(ResultSet result) throws SQLException; }
    @FunctionalInterface private interface Work<T> { T run(Connection connection) throws SQLException; }
}
