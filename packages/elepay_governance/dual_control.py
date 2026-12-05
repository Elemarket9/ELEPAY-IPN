"""Four-eyes approval (DualControl).

Flow: a maker calls request(); a different person calls approve(); the action is then
executed by code that calls DualControl.consume() INSIDE the same database transaction
as the effect, so an approval is used exactly once and only for the exact payload that
was approved. The database enforces maker != checker and the allowed status transitions.
"""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import timedelta
from typing import Any

from psycopg.rows import dict_row
from psycopg.types.json import Jsonb


class DualControlError(Exception):
    pass


class FourEyesViolation(DualControlError):
    pass


class ApprovalNotUsable(DualControlError):
    pass


def payload_hash(payload: dict) -> str:
    canon = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def _check_payload(payload: dict) -> None:
    def walk(v: Any):
        if isinstance(v, float):
            raise TypeError("dual control payloads must not contain floats; use strings for amounts")
        if isinstance(v, dict):
            [walk(x) for x in v.values()]
        elif isinstance(v, (list, tuple)):
            [walk(x) for x in v]
    walk(payload)


class DualControl:
    def __init__(self, pool, *, ttl: timedelta = timedelta(hours=24)):
        self._pool = pool
        self._ttl = ttl

    def request(self, action: str, subject: str, payload: dict, requested_by: str) -> uuid.UUID:
        _check_payload(payload)
        if not requested_by or not requested_by.strip():
            raise ValueError("requested_by is required")
        rid = uuid.uuid4()
        with self._pool.connection() as conn, conn.transaction():
            conn.execute("""INSERT INTO dual_control_requests (request_id, action, subject, payload, payload_hash,
                                requested_by, expires_at) VALUES (%s, %s, %s, %s, %s, %s, now() + %s)""",
                         (rid, action, subject, Jsonb(payload), payload_hash(payload), requested_by.strip(), self._ttl))
        return rid

    def _decide(self, request_id: uuid.UUID, decided_by: str, status: str, reason: str | None) -> None:
        decided_by = (decided_by or "").strip()
        with self._pool.connection() as conn, conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
            cur.execute("SELECT * FROM dual_control_requests WHERE request_id = %s FOR UPDATE", (request_id,))
            r = cur.fetchone()
            if r is None:
                raise ApprovalNotUsable(f"{request_id} not found")
            if r["status"] != "PENDING":
                raise ApprovalNotUsable(f"{request_id} is {r['status']}")
            if not decided_by or decided_by == r["requested_by"]:
                raise FourEyesViolation("the approver must be a different person from the requester")
            cur.execute("SELECT now() > %s AS expired", (r["expires_at"],))
            if cur.fetchone()["expired"]:
                cur.execute("UPDATE dual_control_requests SET status = 'EXPIRED' WHERE request_id = %s", (request_id,))
                return
            cur.execute("""UPDATE dual_control_requests SET status = %s, decided_by = %s, decided_at = now(), reason = %s
                           WHERE request_id = %s""", (status, decided_by, reason, request_id))

    def approve(self, request_id: uuid.UUID, approver: str) -> None:
        self._decide(request_id, approver, "APPROVED", None)

    def reject(self, request_id: uuid.UUID, approver: str, reason: str) -> None:
        self._decide(request_id, approver, "REJECTED", reason)

    def status(self, request_id: uuid.UUID) -> str | None:
        with self._pool.connection() as conn:
            row = conn.execute("SELECT status FROM dual_control_requests WHERE request_id = %s", (request_id,)).fetchone()
        return row[0] if row else None

    @staticmethod
    def consume(cur, request_id: uuid.UUID, action: str, subject: str) -> dict:
        """Use an approval inside the caller's transaction. Raises unless it is APPROVED,
        unexpired, for this action and subject, with an unaltered payload."""
        with cur.connection.cursor(row_factory=dict_row) as c:   # same transaction, any caller row factory
            r = c.execute("SELECT *, now() > expires_at AS expired FROM dual_control_requests "
                          "WHERE request_id = %s FOR UPDATE", (request_id,)).fetchone()
        if r is None:
            raise ApprovalNotUsable(f"{request_id} not found")
        if r["status"] != "APPROVED":
            raise ApprovalNotUsable(f"{request_id} is {r['status']}, not APPROVED")
        if r["expired"]:
            raise ApprovalNotUsable(f"{request_id} has expired")
        if r["action"] != action or r["subject"] != subject:
            raise ApprovalNotUsable(f"{request_id} approves {r['action']} on {r['subject']}, not {action} on {subject}")
        if payload_hash(r["payload"]) != r["payload_hash"]:
            raise ApprovalNotUsable(f"{request_id} payload does not match its approved hash")
        cur.execute("UPDATE dual_control_requests SET status = 'EXECUTED', executed_at = now() WHERE request_id = %s",
                    (request_id,))
        return r["payload"]
