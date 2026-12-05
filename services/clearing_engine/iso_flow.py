"""ISO 20022 clearing flow (spec Task 3): messages in, ledger transitions, messages out.

  pacs.008 from sender   -> reserve -> (risk gate) -> forward pacs.008 to receiver, or pacs.002 RJCT/PDNG
  pacs.002 from receiver -> ACCP/ACSP/ACSC: settle, pacs.002 ACSC to both | RJCT: release, RJCT to sender
  pacs.028 from a party  -> pacs.002 with the authoritative current state (only to sender or receiver)
  pacs.004 from receiver -> return settled, pacs.004 forwarded to the original sender, pacs.002 to returner
  camt.056 from sender   -> forwarded to the receiver (recall request)
  camt.053               -> statement of a participant's settlement position
  inquire_receiver       -> pacs.028 from the switch to a silent receiver (PENDING_INQUIRY)

Every message in and out is logged by (sender, BizMsgIdr). A resend of identical bytes is
answered from current state and never reprocessed; a reused id with different bytes is
refused. A participant asking about a payment it is not party to gets the same answer as for
a payment that does not exist, so nothing leaks across participants.
"""
from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal
from typing import Callable, Optional

from lxml import etree
from psycopg.rows import dict_row

from packages.elepay_iso20022 import MessageReader, ProfileViolation, secure_parse
from packages.elepay_iso20022 import messages as M
from packages.elepay_iso20022 import profile as P
from packages.elepay_iso20022.status import status_for
from services.positions_ledger import PositionsLedger
from services.positions_ledger.ledger import ReturnRequest


@dataclass(frozen=True)
class Reply:
    to: str
    kind: str
    payload: bytes


def _new_id() -> str:
    return "IPN" + uuid.uuid4().hex[:28].upper()


class IsoClearing:
    def __init__(self, pool, ledger: PositionsLedger, *, reader: Optional[MessageReader] = None,
                 risk_gate: Optional[Callable[[M.CreditTransfer], str]] = None):
        self._pool, self._ledger = pool, ledger
        self._reader = reader or MessageReader()
        self._gate = risk_gate or (lambda ct: "ALLOW")

    # ---------------------------------------------------------------- message log
    def _log(self, direction: str, sender: str, receiver: str, biz: str, msg_def: str, uetr: Optional[str],
             raw: bytes) -> bool:
        """True if new; False for an identical resend. Same id + different bytes: refused."""
        sha = hashlib.sha256(raw).hexdigest()
        with self._pool.connection() as conn, conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
            cur.execute("""INSERT INTO iso_messages (direction, sender, receiver, biz_msg_idr, msg_def, uetr, payload_sha256)
                           VALUES (%s, %s, %s, %s, %s, %s, %s) ON CONFLICT ON CONSTRAINT iso_messages_once DO NOTHING
                           RETURNING message_id""", (direction, sender, receiver, biz, msg_def, uetr, sha))
            if cur.fetchone():
                return True
            cur.execute("SELECT payload_sha256 FROM iso_messages WHERE direction = %s AND sender = %s AND biz_msg_idr = %s",
                        (direction, sender, biz))
            if cur.fetchone()["payload_sha256"] != sha:
                raise ProfileViolation("AM05", "AppHdr/BizMsgIdr", "message id reused with different content")
            return False

    def _in(self, msg, raw: bytes, uetr: Optional[str]) -> bool:
        h = msg.header
        return self._log("IN", h.fr, h.to, h.biz_msg_idr, h.msg_def, uetr, raw)

    def _out(self, to: str, kind: str, raw: bytes, biz: str, uetr: Optional[str]) -> Reply:
        self._log("OUT", P.SWITCH_MEMBER_ID, to, biz, P.MESSAGES[kind].name, uetr, raw)
        return Reply(to, kind, raw)

    def _original_msg_id(self, uetr: str) -> str:
        with self._pool.connection() as conn:
            row = conn.execute("""SELECT biz_msg_idr FROM iso_messages WHERE direction = 'IN' AND uetr = %s
                                  AND msg_def = %s ORDER BY message_id LIMIT 1""",
                               (uetr, P.MESSAGES["pacs.008"].name)).fetchone()
        return row[0] if row else "UNKNOWN"

    def _status(self, t: dict, to: str, *, original_name: str = "pacs.008.001.08",
                original_msg_id: Optional[str] = None) -> Reply:
        ws = status_for(t)
        biz = _new_id()
        uetr = str(t["transfer_id"])
        raw = M.build_pacs002(to=to, msg_id=biz, original_msg_id=original_msg_id or self._original_msg_id(uetr),
                              original_msg_name=original_name, uetr=uetr, end_to_end_id=t["end_to_end_id"],
                              status=ws.tx_sts, reason_code=ws.reason_code, proprietary_reason=ws.proprietary,
                              additional_info=ws.info)
        return self._out(to, "pacs.002", raw, biz, uetr)

    def _party_transfer(self, uetr: str, participant: str, *, roles: tuple[str, ...]) -> dict:
        t = self._ledger.get_transfer(uuid.UUID(uetr))
        if t is None or participant not in [t[r] for r in roles]:
            raise ProfileViolation("RC01", "OrgnlUETR", "no such payment for this participant")
        return t

    # ---------------------------------------------------------------- pacs.008
    def handle_pacs008(self, raw: bytes, participant: str) -> list[Reply]:
        ct = self._reader.read(raw, authenticated_participant=participant, expected="pacs.008")
        if not self._in(ct, raw, ct.uetr):
            t = self._ledger.get_transfer(ct.transfer_id)
            return [self._status(t, participant, original_msg_id=ct.msg_id)] if t else []
        out = self._ledger.reserve_position(ct.to_reserve_request())
        if out.state == "REJECTED":
            t = self._ledger.get_transfer(ct.transfer_id) or {
                "transfer_id": ct.transfer_id, "end_to_end_id": ct.end_to_end_id, "state": "REJECTED",
                "reason_code": out.reason_code}
            return [self._status(t, participant, original_msg_id=ct.msg_id)]
        if out.duplicate:
            return [self._status(self._ledger.get_transfer(ct.transfer_id), participant, original_msg_id=ct.msg_id)]
        decision = self._gate(ct)
        if decision == "BLOCK":
            self._ledger.release_reservation(ct.transfer_id, "NOT_DISPATCHED", reason_code="FRAD")
            return [self._status(self._ledger.get_transfer(ct.transfer_id), participant, original_msg_id=ct.msg_id)]
        if decision == "HOLD":
            self._ledger.hold_for_review(ct.transfer_id, "risk score in review band")
            h = ct.header
            with self._pool.connection() as conn, conn.transaction():
                conn.execute("""INSERT INTO iso_held_documents (transfer_id, document, hdr_fr, hdr_to, hdr_biz_msg_idr,
                                    hdr_msg_def, hdr_cre_dt, receiver) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)""",
                             (ct.transfer_id, etree.tostring(ct.document), h.fr, h.to, h.biz_msg_idr, h.msg_def,
                              h.cre_dt, ct.instructed))
            return [self._status(self._ledger.get_transfer(ct.transfer_id), participant, original_msg_id=ct.msg_id)]
        self._ledger.mark_forwarded(ct.transfer_id)        # before anything leaves the switch
        biz = _new_id()
        return [self._out(ct.instructed, "pacs.008",
                          M.forward(kind="pacs.008", document=ct.document, to=ct.instructed, biz_msg_idr=biz,
                                    related=ct.header), biz, ct.uetr)]

    def dispatch_after_review(self, transfer_id: uuid.UUID) -> list[Reply]:
        """After a fraud hold is APPROVED (transfer back in RESERVED, reviewer recorded), send the
        original Document on unchanged. A rejected or expired hold just discards it."""
        t = self._ledger.get_transfer(transfer_id)
        with self._pool.connection() as conn, conn.cursor(row_factory=dict_row) as cur:
            held = cur.execute("SELECT * FROM iso_held_documents WHERE transfer_id = %s", (transfer_id,)).fetchone()
        if held is None:
            return []
        if t["state"] == "RELEASED":
            self._drop_held(transfer_id)
            return [self._status(t, t["instructing_participant"])]
        if t["state"] != "RESERVED" or not t["reviewed_by"]:
            raise ProfileViolation("FF01", "transfer", f"not approved for dispatch (state {t['state']})")
        document = secure_parse(bytes(held["document"]))
        related = M.Header(held["hdr_fr"], held["hdr_to"], held["hdr_biz_msg_idr"], held["hdr_msg_def"],
                           held["hdr_cre_dt"])
        self._ledger.mark_forwarded(transfer_id)
        self._drop_held(transfer_id)
        biz = _new_id()
        return [self._out(held["receiver"], "pacs.008",
                          M.forward(kind="pacs.008", document=document, to=held["receiver"], biz_msg_idr=biz,
                                    related=related), biz, str(transfer_id))]

    def _drop_held(self, transfer_id: uuid.UUID) -> None:
        with self._pool.connection() as conn, conn.transaction():
            conn.execute("DELETE FROM iso_held_documents WHERE transfer_id = %s", (transfer_id,))

    # ---------------------------------------------------------------- pacs.002 from the receiver
    def handle_pacs002(self, raw: bytes, participant: str) -> list[Reply]:
        sr = self._reader.read(raw, authenticated_participant=participant, expected="pacs.002")
        if not self._in(sr, raw, sr.original_uetr):
            return []
        t = self._party_transfer(sr.original_uetr, participant, roles=("receiving_participant",))
        if sr.status in ("ACCP", "ACSP", "ACSC"):
            self._ledger.commit_settlement(t["transfer_id"])
            t = self._ledger.get_transfer(t["transfer_id"])
            return [self._status(t, t["instructing_participant"]), self._status(t, t["receiving_participant"])]
        if sr.status == "RJCT":
            self._ledger.release_reservation(t["transfer_id"], "RECEIVER_REJECTION", reason_code=sr.reason_code)
            return [self._status(self._ledger.get_transfer(t["transfer_id"]), t["instructing_participant"])]
        return []                                          # PDNG: keep waiting; never final

    # ---------------------------------------------------------------- pacs.028 status inquiry
    def handle_pacs028(self, raw: bytes, participant: str) -> list[Reply]:
        q = self._reader.read(raw, authenticated_participant=participant, expected="pacs.028")
        self._in(q, raw, q.original_uetr)
        if q.original_uetr is None:
            raise ProfileViolation("FF01", "OrgnlUETR", "inquiries are answered by UETR")
        t = self._party_transfer(q.original_uetr, participant, roles=("instructing_participant", "receiving_participant"))
        return [self._status(t, participant)]

    def inquire_receiver(self, transfer_id: uuid.UUID) -> Reply:
        t = self._ledger.get_transfer(transfer_id)
        biz = _new_id()
        raw = M.build_pacs028(fr=P.SWITCH_MEMBER_ID, to=t["receiving_participant"], msg_id=biz,
                              uetr=str(transfer_id), end_to_end_id=t["end_to_end_id"])
        return self._out(t["receiving_participant"], "pacs.028", raw, biz, str(transfer_id))

    # ---------------------------------------------------------------- pacs.004 return
    def handle_pacs004(self, raw: bytes, participant: str) -> list[Reply]:
        r = self._reader.read(raw, authenticated_participant=participant, expected="pacs.004")
        if not self._in(r, raw, r.original_uetr):
            return []
        t = self._party_transfer(r.original_uetr, participant, roles=("receiving_participant",))
        req = ReturnRequest(return_id=uuid.uuid5(uuid.NAMESPACE_URL, f"elepay-ipn:return:{participant}:{r.return_id}"),
                            original_transfer_id=t["transfer_id"], return_end_to_end_id=r.return_id,
                            instructing_participant=participant, amount=r.amount, reason_code=r.reason_code,
                            payload_hash=M.business_hash({"rtr": r.return_id, "uetr": r.original_uetr,
                                                          "amt": str(r.amount), "rsn": r.reason_code}))
        out = self._ledger.execute_return(req)
        state = {"transfer_id": t["transfer_id"], "end_to_end_id": r.return_id,
                 "state": "SETTLED_FINAL" if out.state == "SETTLED_FINAL" else "REJECTED", "reason_code": out.reason_code}
        replies = [self._status(state, participant, original_name=r.header.msg_def, original_msg_id=r.header.biz_msg_idr)]
        if out.state == "SETTLED_FINAL" and not out.duplicate:
            biz = _new_id()
            replies.append(self._out(t["instructing_participant"], "pacs.004",
                                     M.forward(kind="pacs.004", document=r.document, to=t["instructing_participant"],
                                               biz_msg_idr=biz, related=r.header), biz, r.original_uetr))
        return replies

    # ---------------------------------------------------------------- camt.056 recall request
    def handle_camt056(self, raw: bytes, participant: str) -> list[Reply]:
        c = self._reader.read(raw, authenticated_participant=participant, expected="camt.056")
        if not self._in(c, raw, c.original_uetr):
            return []
        t = self._party_transfer(c.original_uetr, participant, roles=("instructing_participant",))
        biz = _new_id()
        return [self._out(t["receiving_participant"], "camt.056",
                          M.forward(kind="camt.056", document=c.document, to=t["receiving_participant"],
                                    biz_msg_idr=biz, related=c.header), biz, c.original_uetr)]

    # ---------------------------------------------------------------- camt.053 statement
    def statement(self, participant: str, start: datetime, end: datetime, currency: str = "GHS") -> Reply:
        with self._pool.connection() as conn, conn.cursor(row_factory=dict_row) as cur:
            cur.execute("""SELECT COALESCE(SUM(CASE WHEN credit_participant = %(p)s THEN amount ELSE -amount END), 0) AS v
                           FROM ledger_postings WHERE (credit_participant = %(p)s OR debit_participant = %(p)s)
                             AND currency = %(c)s AND created_at < %(s)s""", {"p": participant, "c": currency, "s": start})
            opening = cur.fetchone()["v"]
            cur.execute("""SELECT posting_seq, amount, credit_participant = %(p)s AS credit, created_at, posting_type
                           FROM ledger_postings WHERE (credit_participant = %(p)s OR debit_participant = %(p)s)
                             AND currency = %(c)s AND created_at >= %(s)s AND created_at < %(e)s
                           ORDER BY posting_seq""", {"p": participant, "c": currency, "s": start, "e": end})
            rows = cur.fetchall()
        closing = opening + sum((r["amount"] if r["credit"] else -r["amount"] for r in rows), Decimal(0))
        biz = _new_id()
        raw = M.build_camt053(to=participant, msg_id=biz, statement_id=biz, account_id=participant, opening=opening,
                              closing=closing, as_of=end,
                              entries=[{"amount": r["amount"], "credit": r["credit"], "booked_at": r["created_at"],
                                        "reference": f"IPN{r['posting_seq']}", "code": r["posting_type"]} for r in rows])
        return self._out(participant, "camt.053", raw, biz, None)
