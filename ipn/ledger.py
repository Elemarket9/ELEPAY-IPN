"""PostgreSQL clearing core. IDs are UUIDs, currency is GHS, values are exact decimals."""
from decimal import Decimal
from hashlib import sha256
from hmac import compare_digest
import json
import re
from uuid import UUID

import psycopg
from psycopg.rows import dict_row

_OPEN = ('AWAITING', 'PENDING_INQUIRY')
_ZERO = bytes(32)
_MONEY = re.compile(r'[0-9]{1,16}(?:\.[0-9]{1,4})?\Z')
_MAX = Decimal('9999999999999999.9999')


class ClearingError(Exception):
    def __init__(self, status, code):
        self.status, self.code = status, code
        super().__init__(code)


def money(raw):
    if not isinstance(raw, str) or not _MONEY.fullmatch(raw):
        raise ClearingError(400, 'invalid_amount')
    value = Decimal(raw)
    if not 0 < value <= _MAX:
        raise ClearingError(400, 'invalid_amount')
    return value.quantize(Decimal('0.0001'))


def transfer_id(raw):
    try:
        return UUID(str(raw))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ClearingError(400, 'invalid_transfer_id') from exc


def digest(previous, seq, tid, debit, credit, amount):
    value = json.dumps([seq, str(tid), debit, credit, format(amount, '.4f'), 'GHS'],
                       ensure_ascii=True, separators=(',', ':')).encode()
    return sha256(b'ELEPAY-IPN-JOURNAL-V1\x00' + previous + value).digest()


class Ledger:
    def __init__(self, dsn):
        self.dsn = dsn

    def connect(self):
        return psycopg.connect(self.dsn, row_factory=dict_row, connect_timeout=5,
                               options='-c statement_timeout=5000 -c lock_timeout=3000')

    @staticmethod
    def _view(row):
        return {'id': str(row['id']), 'sender': row['sender'], 'receiver': row['receiver'],
                'amount': format(row['amount'], '.4f'), 'currency': 'GHS', 'state': row['state'],
                'request_reference': str(row['payment_request']) if row['payment_request'] else None}

    def admit(self, participant, nonce, expires_at):
        """One atomic persistent quota/nonce check. Failed admission cannot consume a nonce."""
        with self.connect() as db:
            result = db.execute("""
                INSERT INTO ingress_windows(participant,bucket,requests)
                VALUES (%s,floor(extract(epoch FROM clock_timestamp())/60)::bigint,1)
                ON CONFLICT(participant) DO UPDATE SET
                 requests = CASE WHEN ingress_windows.bucket=excluded.bucket THEN ingress_windows.requests+1 ELSE 1 END,
                 bucket = excluded.bucket
                WHERE ingress_windows.bucket < excluded.bucket OR
                 (ingress_windows.bucket = excluded.bucket AND ingress_windows.requests < 120)
                RETURNING requests
                """, (participant,)).fetchone()
            if result is None:
                raise ClearingError(429, 'participant_rate_limited')
            fresh = db.execute("INSERT INTO ingress_nonces VALUES (%s,%s,%s) ON CONFLICT DO NOTHING",
                               (participant, nonce, expires_at)).rowcount
            return fresh == 1

    def create(self, sender, receiver, raw_id, raw_amount, request_ref=None):
        tid, amount = transfer_id(raw_id), money(raw_amount)
        ref = transfer_id(request_ref) if request_ref is not None else None
        if sender == receiver:
            raise ClearingError(400, 'same_participant')
        with self.connect() as db:
            row = db.execute("SELECT * FROM transfers WHERE id=%s", (tid,)).fetchone()
            if row:
                return self._replay(row, sender, receiver, amount, ref)
            people = db.execute("SELECT * FROM lock_ipn_participants(%s,%s)", (sender, receiver)).fetchall()
            if len(people) != 2 or any(p['status'] not in ('ACTIVE',) for p in people):
                raise ClearingError(409, 'participant_unavailable')
            limit = next(p['per_transfer'] for p in people if p['id'] == sender)
            if amount > limit:
                raise ClearingError(409, 'transfer_limit')
            if ref is not None:
                request = db.execute('''SELECT amount,state,expires_at>clock_timestamp() AS current
                     FROM ipn_payment_request WHERE reference=%s AND merchant_participant=%s
                     AND merchant_account=%s AND payer_participant=%s AND payer_account=%s FOR NO KEY UPDATE''',
                     (ref,receiver,receiver,sender,sender)).fetchone()
                if not request or request['state'] != 'ACCEPTED' or not request['current'] or request['amount'] != amount:
                    raise ClearingError(409, 'payment_request_invalid')
                used = db.execute("SELECT * FROM transfers WHERE payment_request=%s", (ref,)).fetchone()
                if used:
                    if used['id'] == tid:
                        return self._replay(used, sender, receiver, amount, ref)
                    raise ClearingError(409,'payment_request_already_used')
            # Keep the lock order positions -> outbox counters, as in decide().
            # ON CONFLICT claims the business key before changing balances.
            locked = db.execute("""SELECT participant FROM positions WHERE participant IN (%s,%s)
                                  ORDER BY participant FOR NO KEY UPDATE""", (sender, receiver)).fetchall()
            if len(locked) != 2:
                raise ClearingError(409, 'participant_unavailable')
            row = db.execute("""INSERT INTO transfers(id,sender,receiver,amount,payment_request) VALUES (%s,%s,%s,%s,%s)
                                ON CONFLICT(id) DO NOTHING RETURNING *""",
                             (tid, sender, receiver, amount, ref)).fetchone()
            if row is None:
                original = db.execute("SELECT * FROM transfers WHERE id=%s", (tid,)).fetchone()
                return self._replay(original, sender, receiver, amount, ref)
            n = db.execute("""UPDATE positions SET available=available-%s,reserved=reserved+%s
                              WHERE participant=%s AND available >= %s""", (amount, amount, sender, amount)).rowcount
            if n != 1:
                raise ClearingError(409, 'insufficient_prefund')
            return self._view(row)

    def _replay(self, row, sender, receiver, amount, ref):
        if row['sender'] != sender:
            raise ClearingError(404, 'transfer_not_found')
        if row['receiver'] != receiver or row['amount'] != amount or row['payment_request'] != ref:
            raise ClearingError(409, 'idempotency_conflict')
        return self._view(row)

    def _get(self, db, actor, tid, *, receiver_only=False, lock=False):
        where = 'receiver=%s' if receiver_only else '(sender=%s OR receiver=%s)'
        bindings = (tid, actor) if receiver_only else (tid, actor, actor)
        row = db.execute('SELECT * FROM transfers WHERE id=%s AND '+where+(' FOR UPDATE' if lock else ''),
                         bindings).fetchone()
        if row is None:
            raise ClearingError(404, 'transfer_not_found')
        return row

    def status(self, actor, raw_id):
        with self.connect() as db:
            row = self._get(db, actor, transfer_id(raw_id))
            view = self._view(row)
            if view['state'] == 'AWAITING' and db.execute(
                    'SELECT clock_timestamp() AS now').fetchone()['now'] >= row['deadline']:
                view['state'] = 'PENDING_INQUIRY'
            return view

    def inbox(self, actor):
        with self.connect() as db:
            rows = db.execute("""SELECT * FROM transfers WHERE receiver=%s
                               AND state IN ('AWAITING','PENDING_INQUIRY') ORDER BY created_at,id LIMIT 100""",
                              (actor,)).fetchall()
            now = db.execute('SELECT clock_timestamp() AS now').fetchone()['now']
            return [{**self._view(row), 'state': 'PENDING_INQUIRY'
                     if row['deadline'] <= now else row['state']} for row in rows]

    def decide(self, actor, raw_id, status):
        if status not in ('ACCP', 'RJCT'):
            raise ClearingError(400, 'invalid_decision')
        desired = 'SETTLED_FINAL' if status == 'ACCP' else 'REJECTED'
        with self.connect() as db:
            row = self._get(db, actor, transfer_id(raw_id), receiver_only=True, lock=True)
            if row['state'] == desired:
                return self._view(row)
            if row['state'] not in _OPEN:
                raise ClearingError(409, 'decision_conflict')
            # Process only the receiver's definitive decision; the 3s deadline never releases liquidity.
            sender, receiver, amount = row['sender'], row['receiver'], row['amount']
            db.execute("""SELECT participant FROM positions WHERE participant IN (%s,%s)
                          ORDER BY participant FOR NO KEY UPDATE""", (sender, receiver)).fetchall()
            if desired == 'SETTLED_FINAL':
                db.execute("UPDATE positions SET reserved=reserved-%s WHERE participant=%s", (amount, sender))
                db.execute("UPDATE positions SET available=available+%s WHERE participant=%s", (amount, receiver))
                head = db.execute("SELECT seq,hash FROM chain_head WHERE singleton FOR UPDATE").fetchone()
                seq, previous = head['seq'] + 1, bytes(head['hash'])
                entry = digest(previous, seq, row['id'], sender, receiver, amount)
                db.execute("INSERT INTO journal VALUES (%s,%s,%s,%s,%s,%s,%s)",
                           (seq, row['id'], sender, receiver, amount, previous, entry))
                db.execute("UPDATE chain_head SET seq=%s,hash=%s WHERE singleton", (seq, entry))
            else:
                db.execute("""UPDATE positions SET reserved=reserved-%s,available=available+%s
                              WHERE participant=%s""", (amount, amount, sender))
            result = db.execute("""UPDATE transfers SET state=%s,decided_at=clock_timestamp()
                                   WHERE id=%s RETURNING *""", (desired, row['id'])).fetchone()
            return self._view(result)

    def events(self, actor, after=0, limit=100):
        if (type(after) is not int or not 0 <= after < (1 << 63) or
                type(limit) is not int or not 1 <= limit <= 100):
            raise ClearingError(400, 'invalid_event_cursor')
        with self.connect() as db:
            rows = db.execute("""SELECT sequence,transfer,kind,sender,receiver,amount,emitted_at
                                 FROM participant_event WHERE recipient=%s AND sequence>%s
                                 ORDER BY sequence LIMIT %s""", (actor, after, limit)).fetchall()
        return [{'sequence': row['sequence'], 'transfer_id': str(row['transfer']),
                 'kind': row['kind'], 'sender': row['sender'], 'receiver': row['receiver'],
                 'amount': format(row['amount'], '.4f'), 'currency': 'GHS',
                 'emitted_at': row['emitted_at'].isoformat()} for row in rows]

    def expire(self, limit=100):
        # Use a single globally ordered cursor-lock plan per transaction.
        # Do not let each row in a batch lock a new pair of counters in arbitrary order.
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError('invalid expiry batch limit')
        with self.connect() as db:
            due = db.execute("""SELECT id,sender,receiver FROM transfers WHERE state='AWAITING'
                               AND deadline<=clock_timestamp() ORDER BY deadline,id
                               LIMIT %s FOR UPDATE SKIP LOCKED""", (limit,)).fetchall()
            if due:
                # All successful reservations already own both stream counter rows.
                ordered = sorted({row[k] for row in due for k in ('sender','receiver')})
                db.execute("""SELECT lock_participant_event_cursors(%s::text[])""",(ordered,)).fetchone()
                db.execute("""UPDATE transfers SET state='PENDING_INQUIRY' WHERE id=ANY(%s::uuid[])""",
                           ([row['id'] for row in due],))
            db.execute("DELETE FROM ingress_nonces WHERE expires_at < clock_timestamp()")
            return len(due)

    def audit(self):
        with self.connect() as db:
            db.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
            previous, seq = _ZERO, 0
            for posting in db.execute('SELECT * FROM journal ORDER BY seq'):
                seq += 1
                expected = digest(previous, seq, posting['transfer'], posting['debit'], posting['credit'],
                                  posting['amount'])
                if posting['seq'] != seq or bytes(posting['prev_hash']) != previous or not compare_digest(
                        bytes(posting['entry_hash']), expected):
                    return False
                previous = expected
            head = db.execute('SELECT seq,hash FROM chain_head WHERE singleton').fetchone()
            if head['seq'] != seq or not compare_digest(bytes(head['hash']), previous):
                return False
            bad = db.execute("""WITH legs AS (
                       SELECT debit AS participant,-amount AS delta FROM journal UNION ALL
                       SELECT credit,amount FROM journal), booked AS (
                       SELECT participant,sum(delta) delta FROM legs GROUP BY participant), holds AS (
                       SELECT sender,sum(amount) amount FROM transfers WHERE state IN ('AWAITING','PENDING_INQUIRY')
                       GROUP BY sender)
                       SELECT EXISTS (SELECT 1 FROM positions p LEFT JOIN booked b USING(participant)
                       LEFT JOIN holds h ON h.sender=p.participant WHERE
                       p.available+p.reserved <> p.opening+coalesce(b.delta,0) OR p.reserved <> coalesce(h.amount,0))
                       OR EXISTS(SELECT 1 FROM transfers t LEFT JOIN journal j ON j.transfer=t.id WHERE
                       (t.state='SETTLED_FINAL') <> (j.transfer IS NOT NULL) OR
                       (j.transfer IS NOT NULL AND (t.amount <> j.amount OR t.sender <> j.debit OR t.receiver <> j.credit)))
                       AS bad""").fetchone()['bad']
            return not bad
