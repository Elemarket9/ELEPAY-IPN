"""Per-participant KillSwitch (spec §7).

trip() only ever escalates a single participant (ACTIVE < THROTTLED < QUARANTINED <
SUSPENDED) and never touches anyone else. In-flight transfers still settle: the ledger
blocks only NEW outbound reservations from QUARANTINED/SUSPENDED participants.
Any de-escalation (including back to ACTIVE) needs a DualControl approval.
"""
from __future__ import annotations

import uuid
from typing import Optional

from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from .dual_control import DualControl

SEVERITY = {"ACTIVE": 0, "THROTTLED": 1, "QUARANTINED": 2, "SUSPENDED": 3}
REACTIVATE = "PARTICIPANT_STATUS_DOWNGRADE"


class KillSwitch:
    def __init__(self, pool, dual_control: DualControl):
        self._pool = pool
        self._dc = dual_control

    def trip(self, participant_id: str, to_status: str, trigger: str, detail: Optional[dict] = None,
             actor: str = "killswitch") -> bool:
        """Escalate one participant. Returns True if its status changed."""
        if SEVERITY.get(to_status, 0) == 0:
            raise ValueError("trip() can only escalate to THROTTLED, QUARANTINED or SUSPENDED")
        with self._pool.connection() as conn, conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
            cur.execute("SELECT status, tier FROM participants WHERE participant_id = %s FOR UPDATE", (participant_id,))
            row = cur.fetchone()
            if row is None:
                raise KeyError(participant_id)
            if row["tier"] == "SYSTEM":
                raise ValueError("the settlement mirror account cannot be tripped")
            if SEVERITY[row["status"]] >= SEVERITY[to_status]:
                return False
            cur.execute("UPDATE participants SET status = %s, updated_at = now() WHERE participant_id = %s",
                        (to_status, participant_id))
            cur.execute("""INSERT INTO participant_status_events (participant_id, from_status, to_status, trigger, detail, actor)
                           VALUES (%s, %s, %s, %s, %s, %s)""",
                        (participant_id, row["status"], to_status, trigger, Jsonb(detail or {}), actor))
            cur.execute("""INSERT INTO outbox (aggregate_id, destination, event_type, payload)
                           VALUES (%s, %s, 'PARTICIPANT_STATUS_CHANGED', %s)""",
                        (uuid.uuid4(), participant_id,
                         Jsonb({"participant_id": participant_id, "status": to_status, "trigger": trigger})))
            return True

    def request_downgrade(self, participant_id: str, to_status: str, requested_by: str, reason: str) -> uuid.UUID:
        if to_status not in SEVERITY:
            raise ValueError(to_status)
        return self._dc.request(REACTIVATE, participant_id, {"to_status": to_status, "reason": reason}, requested_by)

    def execute_downgrade(self, request_id: uuid.UUID, participant_id: str, actor: str) -> str:
        with self._pool.connection() as conn, conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
            payload = DualControl.consume(cur, request_id, REACTIVATE, participant_id)
            to_status = payload["to_status"]
            cur.execute("SELECT status FROM participants WHERE participant_id = %s FOR UPDATE", (participant_id,))
            current = cur.fetchone()["status"]
            if SEVERITY[to_status] >= SEVERITY[current]:
                raise ValueError(f"{participant_id} is {current}; {to_status} is not a downgrade")
            cur.execute("UPDATE participants SET status = %s, updated_at = now() WHERE participant_id = %s",
                        (to_status, participant_id))
            cur.execute("""INSERT INTO participant_status_events (participant_id, from_status, to_status, trigger, detail,
                               actor, dual_control_request) VALUES (%s, %s, %s, 'DUAL_CONTROL_REACTIVATION', %s, %s, %s)""",
                        (participant_id, current, to_status, Jsonb({"reason": payload.get("reason")}), actor, request_id))
            return to_status
