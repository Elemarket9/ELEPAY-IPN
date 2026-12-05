"""Hash-chain sealing, verification and ledger reconciliation.

Why a separate sealer: extending a single global chain inside each settlement transaction
forces every settlement to hold one global lock across its synchronous dual-DC commit,
capping throughput at roughly 1 / commit-latency (a few hundred TPS with sync replication),
far below the 2,500 TPS burst target. It also forks the chain if IDs are allocated before
commit. Instead, postings commit freely and ONE sealer (serialised by an advisory lock)
appends them to ledger_chain in the order it observes committed rows. Settlement finality
does not wait for sealing; the sealing lag is monitored and alarmed (SPEC_REVIEW R2).

The chain detects in-place edits, deletions and reordering of sealed history. It cannot by
itself detect truncation of the newest entries by a database superuser: periodically anchor
the chain head (chain_seq, entry_hash) outside the cluster (WORM storage / regulator feed).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from decimal import Decimal

from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from .hashing import GENESIS_HASH, entry_hash

SEALER_LOCK_KEY = 0x1E9A0001
OPEN_STATES = ("RESERVED", "HELD_FOR_REVIEW", "FORWARDED_TO_RECEIVER", "PENDING_INQUIRY")
USAGE_STATES = OPEN_STATES + ("SETTLED_FINAL",)


def _hash_row(chain_seq: int, prev: str, p: dict) -> str:
    return entry_hash(
        chain_seq=chain_seq, posting_seq=p["posting_seq"], transfer_id=p["transfer_id"],
        end_to_end_id=p["end_to_end_id"], debit_participant=p["debit_participant"],
        credit_participant=p["credit_participant"], amount=p["amount"], currency=p["currency"],
        posting_type=p["posting_type"], created_at=p["created_at"], prev_hash=prev)


class ChainSealer:
    def __init__(self, pool: ConnectionPool, *, lookback: int = 200_000):
        self._pool = pool
        # Postings below (max sealed posting_seq - lookback) are assumed sealed; verify_hash_chain
        # checks ALL postings, so anything missed here is still reported as unsealed.
        self._lookback = lookback

    def seal_pending(self, max_batch: int = 5000) -> int:
        with self._pool.connection() as conn, conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
            cur.execute("SELECT pg_advisory_xact_lock(%s)", (SEALER_LOCK_KEY,))
            cur.execute("SELECT chain_seq, entry_hash FROM ledger_chain ORDER BY chain_seq DESC LIMIT 1")
            last = cur.fetchone()
            seq, prev = (last["chain_seq"], last["entry_hash"]) if last else (0, GENESIS_HASH)
            cur.execute("SELECT COALESCE(MAX(posting_seq), 0) AS m FROM ledger_chain")
            floor = max(0, cur.fetchone()["m"] - self._lookback)
            cur.execute("""SELECT p.* FROM ledger_postings p
                           WHERE p.posting_seq > %s
                             AND NOT EXISTS (SELECT 1 FROM ledger_chain c WHERE c.posting_seq = p.posting_seq)
                           ORDER BY p.posting_seq LIMIT %s""", (floor, max_batch))
            rows = cur.fetchall()
            batch = []
            for p in rows:
                seq += 1
                h = _hash_row(seq, prev, p)
                batch.append((seq, p["posting_seq"], prev, h))
                prev = h
            if batch:
                cur.executemany("INSERT INTO ledger_chain (chain_seq, posting_seq, prev_hash, entry_hash) "
                                "VALUES (%s, %s, %s, %s)", batch)
            return len(batch)

    def seal_all(self) -> int:
        total = 0
        while (n := self.seal_pending()) > 0:
            total += n
        return total


@dataclass
class ChainReport:
    sealed: int = 0
    unsealed: int = 0
    oldest_unsealed_age_s: float = 0.0
    head_seq: int = 0
    head_hash: str = GENESIS_HASH
    failures: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.failures


def verify_hash_chain(pool: ConnectionPool, *, max_unsealed_age_s: float = 60.0,
                      max_failures: int = 50) -> ChainReport:
    rep = ChainReport()
    with pool.connection() as conn, conn.transaction():
        conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        with conn.cursor(name="ipn_chain_walk", row_factory=dict_row) as cur:
            cur.itersize = 10_000
            cur.execute("""SELECT c.chain_seq, c.prev_hash AS c_prev, c.entry_hash AS c_hash, p.*
                           FROM ledger_chain c JOIN ledger_postings p ON p.posting_seq = c.posting_seq
                           ORDER BY c.chain_seq""")
            expected_seq, prev = 1, GENESIS_HASH
            for r in cur:
                if len(rep.failures) >= max_failures:
                    break
                if r["chain_seq"] != expected_seq:
                    rep.failures.append(f"gap: expected chain_seq {expected_seq}, found {r['chain_seq']}")
                if r["c_prev"] != prev:
                    rep.failures.append(f"chain_seq {r['chain_seq']}: prev_hash does not link to predecessor")
                if _hash_row(r["chain_seq"], r["c_prev"], r) != r["c_hash"]:
                    rep.failures.append(f"chain_seq {r['chain_seq']} (posting {r['posting_seq']}): content altered")
                prev, expected_seq = r["c_hash"], r["chain_seq"] + 1
                rep.sealed += 1
            rep.head_seq, rep.head_hash = expected_seq - 1, prev
        with conn.cursor(row_factory=dict_row) as cur:
            cur.execute("SELECT count(*) AS n FROM ledger_chain c "
                        "LEFT JOIN ledger_postings p ON p.posting_seq = c.posting_seq WHERE p.posting_seq IS NULL")
            if (n := cur.fetchone()["n"]):
                rep.failures.append(f"{n} chain entries reference missing postings")
            cur.execute("""SELECT count(*) AS n, COALESCE(EXTRACT(EPOCH FROM now() - min(created_at)), 0) AS age
                           FROM ledger_postings p
                           WHERE NOT EXISTS (SELECT 1 FROM ledger_chain c WHERE c.posting_seq = p.posting_seq)""")
            u = cur.fetchone()
            rep.unsealed, rep.oldest_unsealed_age_s = u["n"], float(u["age"])
            if rep.unsealed and rep.oldest_unsealed_age_s > max_unsealed_age_s:
                rep.failures.append(f"{rep.unsealed} postings unsealed, oldest {rep.oldest_unsealed_age_s:.1f}s")
    return rep


def reconcile(pool: ConnectionPool, *, system_participant: str = "IPN-SETTLEMENT") -> list[str]:
    """Recompute every position, reservation and daily-usage figure from first principles
    in one consistent snapshot. Returns a list of discrepancies (empty == reconciled)."""
    out: list[str] = []
    with pool.connection() as conn, conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
        cur.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")

        # 1. Positions vs postings and open reservations.
        cur.execute("""
            WITH flows AS (
                SELECT credit_participant AS pid, currency, amount FROM ledger_postings
                UNION ALL
                SELECT debit_participant, currency, -amount FROM ledger_postings),
            net AS (SELECT pid, currency, SUM(amount) AS v FROM flows GROUP BY pid, currency),
            held AS (SELECT pid, currency, SUM(v) AS v FROM (
                         SELECT debit_participant AS pid, currency, amount AS v FROM transfers WHERE state = ANY(%(open)s)
                         UNION ALL
                         SELECT debit_participant, currency, amount FROM id_claims WHERE status = 'RESERVED') x
                     GROUP BY 1, 2)
            SELECT COALESCE(pos.participant_id, net.pid, held.pid) AS pid,
                   COALESCE(pos.currency, net.currency, held.currency) AS ccy,
                   pos.prefund_balance, COALESCE(net.v, 0) AS exp_prefund,
                   pos.reserved_balance, COALESCE(held.v, 0) AS exp_reserved
            FROM participant_positions pos
            FULL JOIN net  ON net.pid = pos.participant_id AND net.currency = pos.currency
            FULL JOIN held ON held.pid = COALESCE(pos.participant_id, net.pid)
                          AND held.currency = COALESCE(pos.currency, net.currency)
            WHERE COALESCE(pos.participant_id, net.pid, held.pid) <> %(sys)s
              AND (pos.participant_id IS NULL
                   OR pos.prefund_balance  <> COALESCE(net.v, 0)
                   OR pos.reserved_balance <> COALESCE(held.v, 0))""",
                    {"open": list(OPEN_STATES), "sys": system_participant})
        for r in cur.fetchall():
            out.append(f"position {r['pid']}/{r['ccy']}: prefund {r['prefund_balance']} vs postings {r['exp_prefund']}; "
                       f"reserved {r['reserved_balance']} vs open holds {r['exp_reserved']}")

        # 2. Settlement finality <-> postings, both directions.
        cur.execute("""
            SELECT t.transfer_id, 'settled transfer without matching posting' AS issue
            FROM transfers t LEFT JOIN ledger_postings p
                 ON p.transfer_id = t.transfer_id AND p.posting_type = 'CREDIT_TRANSFER'
            WHERE t.state = 'SETTLED_FINAL'
              AND (p.posting_seq IS NULL OR p.amount <> t.amount OR p.currency <> t.currency
                   OR p.debit_participant <> t.debit_participant OR p.credit_participant <> t.credit_participant)
            UNION ALL
            SELECT p.transfer_id, 'posting without settled transfer'
            FROM ledger_postings p LEFT JOIN transfers t ON t.transfer_id = p.transfer_id
            WHERE p.posting_type = 'CREDIT_TRANSFER' AND (t.transfer_id IS NULL OR t.state <> 'SETTLED_FINAL')""")
        out += [f"transfer {r['transfer_id']}: {r['issue']}" for r in cur.fetchall()]

        # 3. Daily usage vs non-released transfers.
        cur.execute("""
            WITH exp AS (SELECT pid, business_date, currency, SUM(v) AS v FROM (
                             SELECT instructing_participant AS pid, business_date, currency, amount AS v
                             FROM transfers WHERE state = ANY(%s) AND claim_id IS NULL
                             UNION ALL
                             SELECT instructing_participant, business_date, currency, amount
                             FROM id_claims WHERE status IN ('RESERVED', 'CLAIMED')) x
                         GROUP BY 1, 2, 3)
            SELECT COALESCE(u.participant_id, e.pid) AS pid, COALESCE(u.business_date, e.business_date) AS d,
                   COALESCE(u.used_amount, 0) AS used, COALESCE(e.v, 0) AS expected
            FROM participant_daily_usage u
            FULL JOIN exp e ON e.pid = u.participant_id AND e.business_date = u.business_date AND e.currency = u.currency
            WHERE COALESCE(u.used_amount, 0) <> COALESCE(e.v, 0)""", (list(USAGE_STATES),))
        out += [f"daily usage {r['pid']} {r['d']}: {r['used']} vs {r['expected']}" for r in cur.fetchall()]

        # 4a. Sponsor sub-accounts: balance = movements, reserved = open holds, carve-out fits sponsor.
        cur.execute("""
            WITH mv AS (SELECT sponsored_id, currency,
                               SUM(CASE WHEN movement_type IN ('ALLOCATE', 'TRANSFER_IN', 'RETURN_IN')
                                        THEN amount ELSE -amount END) AS net
                        FROM sub_account_movements GROUP BY 1, 2),
            held AS (SELECT pid, currency, SUM(v) AS v FROM (
                         SELECT instructing_participant AS pid, currency, amount AS v FROM transfers
                         WHERE state = ANY(%s) AND instructing_participant <> debit_participant
                         UNION ALL
                         SELECT instructing_participant, currency, amount FROM id_claims
                         WHERE status = 'RESERVED' AND instructing_participant <> debit_participant) x
                     GROUP BY 1, 2)
            SELECT s.sponsored_id, s.available_balance, s.reserved_balance,
                   COALESCE(mv.net, 0) AS net, COALESCE(held.v, 0) AS held
            FROM sponsor_sub_accounts s
            LEFT JOIN mv ON mv.sponsored_id = s.sponsored_id AND mv.currency = s.currency
            LEFT JOIN held ON held.pid = s.sponsored_id AND held.currency = s.currency
            WHERE s.available_balance + s.reserved_balance <> COALESCE(mv.net, 0)
               OR s.reserved_balance <> COALESCE(held.v, 0)""", (list(OPEN_STATES),))
        out += [f"sub-account {r['sponsored_id']}: balance {r['available_balance'] + r['reserved_balance']} vs "
                f"movements {r['net']}; reserved {r['reserved_balance']} vs holds {r['held']}" for r in cur.fetchall()]
        cur.execute("""
            SELECT p.participant_id, p.available_balance, p.reserved_balance,
                   SUM(s.available_balance) AS sub_av, SUM(s.reserved_balance) AS sub_res
            FROM participant_positions p JOIN sponsor_sub_accounts s
                 ON s.sponsor_id = p.participant_id AND s.currency = p.currency
            GROUP BY p.participant_id, p.currency, p.available_balance, p.reserved_balance
            HAVING SUM(s.available_balance) > p.available_balance OR SUM(s.reserved_balance) > p.reserved_balance""")
        out += [f"sponsor {r['participant_id']}: carve-outs ({r['sub_av']}/{r['sub_res']}) exceed position "
                f"({r['available_balance']}/{r['reserved_balance']})" for r in cur.fetchall()]

        # 4b. Returns <-> RETURN postings, and never more than the original.
        cur.execute("""
            SELECT r.return_id AS id, 'return without matching posting' AS issue
            FROM transfer_returns r LEFT JOIN ledger_postings p ON p.transfer_id = r.return_id AND p.posting_type = 'RETURN'
            WHERE p.posting_seq IS NULL OR p.amount <> r.amount OR p.debit_participant <> r.debit_participant
               OR p.credit_participant <> r.credit_participant
            UNION ALL
            SELECT p.transfer_id, 'RETURN posting without return record'
            FROM ledger_postings p LEFT JOIN transfer_returns r ON r.return_id = p.transfer_id
            WHERE p.posting_type = 'RETURN' AND r.return_id IS NULL
            UNION ALL
            SELECT t.transfer_id, 'returns exceed original amount'
            FROM transfers t JOIN transfer_returns r ON r.original_transfer_id = t.transfer_id
            GROUP BY t.transfer_id, t.amount HAVING SUM(r.amount) > t.amount""")
        out += [f"return {r['id']}: {r['issue']}" for r in cur.fetchall()]

        # 4b2. Ghana Card claims: every non-on-us CLAIMED claim has exactly its settled transfer.
        cur.execute("""
            SELECT c.claim_id FROM id_claims c LEFT JOIN transfers t ON t.claim_id = c.claim_id
            WHERE (c.status = 'CLAIMED' AND NOT c.on_us AND (t.transfer_id IS NULL OR t.state <> 'SETTLED_FINAL'
                   OR t.amount <> c.amount OR t.transfer_id <> c.redeemed_transfer_id))
               OR (c.status <> 'CLAIMED' AND t.transfer_id IS NOT NULL)
               OR (c.on_us AND t.transfer_id IS NOT NULL)""")
        out += [f"claim {r['claim_id']}: status and settlement disagree" for r in cur.fetchall()]

        # 4c. Fee invoices equal their lines.
        cur.execute("""
            SELECT i.invoice_id FROM fee_invoices i
            LEFT JOIN fee_invoice_lines l ON l.invoice_id = i.invoice_id
            LEFT JOIN fee_entries e ON e.fee_entry_id = l.fee_entry_id
            GROUP BY i.invoice_id, i.total_amount, i.line_count
            HAVING COALESCE(SUM(e.fee_amount), 0) <> i.total_amount OR count(e.fee_entry_id) <> i.line_count""")
        out += [f"invoice {r['invoice_id']}: total or line count does not match its lines" for r in cur.fetchall()]

        # 4d. RTGS matches agree with the statement line they claim.
        cur.execute("""
            SELECT m.line_id FROM rtgs_matches m
            JOIN rtgs_statement_lines s ON s.line_id = m.line_id
            LEFT JOIN ledger_postings p ON p.posting_seq = m.posting_seq
            WHERE m.match_type <> 'FEE_PAYMENT' AND (
                  p.amount <> s.amount OR p.currency <> s.currency OR p.posting_type <> m.match_type
               OR (m.match_type = 'LIQUIDITY_TOPUP' AND (s.direction <> 'CREDIT' OR p.credit_participant <> s.counterparty))
               OR (m.match_type = 'LIQUIDITY_SWEEP' AND (s.direction <> 'DEBIT' OR p.debit_participant <> s.counterparty)))""")
        out += [f"RTGS line {r['line_id']}: match disagrees with statement" for r in cur.fetchall()]

        # 4. Double-entry closure: system account mirrors the sum of all participant prefunding.
        cur.execute("""SELECT currency,
                              SUM(CASE WHEN credit_participant = %(s)s THEN amount ELSE 0 END)
                            - SUM(CASE WHEN debit_participant  = %(s)s THEN amount ELSE 0 END) AS sys_net
                       FROM ledger_postings GROUP BY currency""", {"s": system_participant})
        sys_net = {r["currency"]: r["sys_net"] for r in cur.fetchall()}
        cur.execute("SELECT currency, SUM(prefund_balance) AS total FROM participant_positions GROUP BY currency")
        for r in cur.fetchall():
            if sys_net.get(r["currency"], Decimal(0)) + r["total"] != 0:
                out.append(f"{r['currency']}: settlement account mirror {sys_net.get(r['currency'])} "
                           f"does not offset total prefunding {r['total']}")
    return out
