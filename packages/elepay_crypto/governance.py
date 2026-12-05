"""Dual-controlled emergency key rollover (Security v2.1 §5, target: under 5 minutes).

On suspected compromise: Security requests promotion of the participant's pre-registered
STANDBY key, Operations approves, and execution revokes every active key and activates
the standby. The participant can optionally be quarantined in the same step; lifting the
quarantine is a separate dual-controlled action.
"""
from __future__ import annotations

import uuid
from typing import Optional

from psycopg.types.json import Jsonb

from packages.elepay_governance import DualControl, KillSwitch

from .hybrid_jws import KeyRegistry

PROMOTE = "KEY_STANDBY_PROMOTION"


class KeyGovernance:
    def __init__(self, pool, registry: KeyRegistry, dc: DualControl, killswitch: Optional[KillSwitch] = None):
        self._pool, self._reg, self._dc, self._ks = pool, registry, dc, killswitch

    def request_promotion(self, participant_id: str, requested_by: str, reason: str, *, quarantine: bool = True) -> uuid.UUID:
        standby = self._reg.standby(participant_id)
        if standby is None:
            raise ValueError(f"{participant_id} has no STANDBY key; register one before an emergency")
        return self._dc.request(PROMOTE, participant_id,
                                {"standby_kid": standby, "reason": reason, "quarantine": quarantine}, requested_by)

    def execute_promotion(self, request_id: uuid.UUID, participant_id: str, actor: str) -> str:
        with self._pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            payload = DualControl.consume(cur, request_id, PROMOTE, participant_id)
            if self._reg.standby(participant_id) != payload["standby_kid"]:
                raise ValueError("the STANDBY key changed after approval; request again")
            new_kid, revoked = self._reg.promote_standby(participant_id)
            for kid in revoked:
                cur.execute("""INSERT INTO key_events (participant_id, event_type, kid, actor, dual_control_request, detail)
                               VALUES (%s, 'REVOKED', %s, %s, %s, %s)""",
                            (participant_id, kid, actor, request_id, Jsonb({"reason": payload["reason"]})))
            cur.execute("""INSERT INTO key_events (participant_id, event_type, kid, actor, dual_control_request, detail)
                           VALUES (%s, 'STANDBY_PROMOTED', %s, %s, %s, %s)""",
                        (participant_id, new_kid, actor, request_id, Jsonb({"revoked": revoked})))
        if payload.get("quarantine") and self._ks is not None:
            self._ks.trip(participant_id, "QUARANTINED", "KEY_COMPROMISE", {"revoked": revoked}, actor=actor)
        return new_kid
