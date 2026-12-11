package com.elepay.ipn.ledger;

import com.elepay.ipn.kernel.JournalDigest;
import com.elepay.ipn.kernel.ProtocolLimits;
import com.elepay.ipn.kernel.Settings;
import java.math.BigDecimal;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.UUID;

import static com.elepay.ipn.ledger.LedgerSql.one;

/**
 * Independent consistency audit over one snapshot: recomputes the journal hash chain from genesis, checks the
 * chain head, then checks in one query that positions (and each stripe), holds, transfers, references, returns, mandates,
 * event streams and daily usage all agree. Returns false on the first inconsistency.
 */
final class Reconciliation {
    private Reconciliation(){}
    record JournalRow(long sequence, UUID transfer, String debit, String credit,
                              BigDecimal amount, byte[] previous, byte[] hash) {}
    record Head(long sequence, byte[] hash) {}

    static boolean check(Connection c) throws SQLException {
            // V048: one contiguous hash chain per journal shard, each ending at that shard's head.
            var seen = new java.util.HashMap<Integer,Long>();
            var previous = new java.util.HashMap<Integer,byte[]>();
            try (var statement = c.prepareStatement("SELECT * FROM journal ORDER BY shard,shard_seq")) {
                statement.setFetchSize(Settings.getInt(Settings.Key.RECONCILIATION_FETCH_SIZE));
                try (var rows = statement.executeQuery()) {
                    while (rows.next()) {
                        int shard = rows.getInt("shard");
                        var row = new JournalRow(rows.getLong("shard_seq"),rows.getObject("transfer",UUID.class),
                            rows.getString("debit"),rows.getString("credit"),rows.getBigDecimal("amount"),
                            rows.getBytes("prev_hash"),rows.getBytes("entry_hash"));
                        long next = seen.merge(shard,1L,Long::sum);
                        byte[] before = previous.getOrDefault(shard,new byte[32]);
                        byte[] computed = JournalDigest.hash(shard,before,next,row.transfer(),row.debit(),row.credit(),row.amount());
                        if (row.sequence()!=next || !MessageDigest.isEqual(row.previous(),before)
                                || !MessageDigest.isEqual(row.hash(),computed)) return false;
                        previous.put(shard,computed);
                    }
                }
            }
            try (var statement = c.prepareStatement("SELECT shard,seq,hash FROM journal_heads ORDER BY shard");
                 var heads = statement.executeQuery()) {
                int count = 0;
                while (heads.next()) {
                    count++;
                    int shard = heads.getInt(1);
                    if (heads.getLong(2)!=seen.getOrDefault(shard,0L)
                            || !MessageDigest.isEqual(heads.getBytes(3),previous.getOrDefault(shard,new byte[32]))) return false;
                }
                if (count!=ProtocolLimits.MAX_JOURNAL_SHARD+1) return false;
            }
            return Boolean.FALSE.equals(one(c, """
                WITH legs AS (
                   SELECT debit AS participant,-amount AS delta FROM journal UNION ALL SELECT credit,amount FROM journal
                ), booked AS (SELECT participant,sum(delta) AS delta FROM legs GROUP BY participant),
                   claim_holds AS MATERIALIZED (SELECT * FROM claim_hold_accounting()),
                   pending AS (SELECT sender,stripe,amount FROM transfers WHERE state IN ('AWAITING','PENDING_INQUIRY')
                       UNION ALL SELECT sponsor,stripe,amount FROM claim_holds WHERE open),
                   holds AS (SELECT sender,sum(amount) AS amount FROM pending GROUP BY sender),
                   streams AS (SELECT recipient,count(*) AS events,max(sequence) AS last FROM participant_event GROUP BY recipient),
                   admission_rows AS (SELECT sender AS participant,admission_day AS business_day,stripe,amount FROM transfers t WHERE NOT EXISTS(SELECT 1 FROM claim_converted_transfers() x WHERE x.transfer=t.id)
                       UNION ALL SELECT sponsor,business_day,stripe,amount FROM claim_holds),
                   admissions AS (SELECT participant,business_day,stripe,sum(amount) AS admitted FROM admission_rows GROUP BY participant,business_day,stripe)
                SELECT NOT financial_debit_evidence_consistent() OR NOT customer_observation_evidence_consistent()
                   OR EXISTS (SELECT 1 FROM claim_holds WHERE consistent IS DISTINCT FROM true) OR EXISTS (
                   SELECT 1 FROM positions p LEFT JOIN booked b USING(participant)
                   LEFT JOIN holds h ON h.sender=p.participant
                   WHERE p.available+p.reserved<>p.opening+coalesce(b.delta,0) OR p.reserved<>coalesce(h.amount,0)
                ) OR EXISTS (
                   -- Striped positions (V047): each stripe's reservation equals the pending payments reserved on it.
                   SELECT 1 FROM position_stripes s LEFT JOIN (SELECT sender,stripe,sum(amount) AS amount FROM pending GROUP BY sender,stripe) h ON h.sender=s.participant AND h.stripe=s.stripe
                   WHERE s.reserved<>coalesce(h.amount,0)
                ) OR EXISTS (
                   SELECT 1 FROM transfers t WHERE t.state IN ('AWAITING','PENDING_INQUIRY')
                   AND NOT EXISTS(SELECT 1 FROM position_stripes s WHERE s.participant=t.sender AND s.stripe=t.stripe)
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
                   SELECT 1 FROM streams s WHERE s.last < s.events
                ) OR EXISTS (
                   SELECT 1 FROM participant_daily_usage u FULL JOIN admissions a USING(participant,business_day,stripe)
                   WHERE coalesce(u.admitted,0)<>coalesce(a.admitted,0)
                ) OR EXISTS (
                   SELECT 1 FROM (
                      SELECT transfer,recipient,kind,sender,receiver,amount FROM participant_event
                      UNION ALL
                      SELECT transfer,recipient,kind,sender,receiver,amount FROM participant_event_outbox
                   ) e JOIN transfers t ON t.id=e.transfer
                   WHERE e.sender<>t.sender OR e.receiver<>t.receiver OR e.amount<>t.amount
                      OR e.recipient NOT IN (t.sender,t.receiver)
                      OR (e.kind='TRANSFER_SETTLED' AND t.state<>'SETTLED_FINAL')
                      OR (e.kind='TRANSFER_REJECTED' AND t.state<>'REJECTED')
                      OR (e.kind='INQUIRY_REQUIRED' AND t.state='AWAITING')
                ) OR EXISTS (
                   -- Compare required receipts in bulk across projected stream and atomically staged outbox (V109).
                   WITH required AS (
                      SELECT id AS transfer,sender,receiver,'TRANSFER_RESERVED'::text AS kind FROM transfers
                      UNION ALL
                      SELECT id,sender,receiver,CASE state
                        WHEN 'PENDING_INQUIRY' THEN 'INQUIRY_REQUIRED'
                        WHEN 'SETTLED_FINAL' THEN 'TRANSFER_SETTLED'
                        WHEN 'REJECTED' THEN 'TRANSFER_REJECTED' END
                      FROM transfers WHERE state<>'AWAITING'
                   )
                   (SELECT transfer,sender AS recipient,kind FROM required
                    UNION ALL
                    SELECT transfer,receiver,kind FROM required)
                   EXCEPT (SELECT transfer,recipient,kind FROM participant_event
                           UNION ALL
                           SELECT transfer,recipient,kind FROM participant_event_outbox)
                )
                """,rs -> rs.getBoolean(1)));
    }
}
