"""Wire contract (spec §4): internal transfer state -> ISO 20022 pacs.002 status.

| Internal state          | TxSts | Reason                                   |
| RECEIVED / VALIDATED    | PDNG  | Prtry RECEIVED                           |
| RESERVED                | PDNG  | Prtry RESERVED                           |
| HELD_FOR_REVIEW         | PDNG  | Prtry FRAUD_HOLD (+ hold expiry)         |
| FORWARDED_TO_RECEIVER   | PDNG  | Prtry AWAITING_RECEIVER                  |
| PENDING_INQUIRY         | PDNG  | Prtry AWAITING_RECEIVER (inquiry running)|
| SETTLED_FINAL           | ACSC  | -                                        |
| REJECTED                | RJCT  | the switch's ISO reason code             |
| REJECTED_BY_RECEIVER    | RJCT  | the receiver's ISO reason code           |
| RELEASED                | RJCT  | FRAD for fraud holds, else code or NARR  |

ACSC is final and irrevocable: a receiving bank credits its customer ONLY on ACSC from the
switch, never on its own ACCP. PDNG is never final; callers keep asking with pacs.028.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional

_ISO_REASON = re.compile(r"^[A-Z0-9]{4}$")


@dataclass(frozen=True)
class WireStatus:
    tx_sts: str
    reason_code: Optional[str] = None
    proprietary: Optional[str] = None
    info: Optional[str] = None

    @property
    def final(self) -> bool:
        return self.tx_sts in ("ACSC", "RJCT")


def status_for(t: dict) -> WireStatus:
    state = t["state"]
    code = t.get("reason_code")
    iso = code if code and _ISO_REASON.match(code) else None
    if state in ("RECEIVED", "VALIDATED"):
        return WireStatus("PDNG", proprietary="RECEIVED")
    if state == "RESERVED":
        return WireStatus("PDNG", proprietary="RESERVED")
    if state == "HELD_FOR_REVIEW":
        exp = t.get("hold_expires_at")
        return WireStatus("PDNG", proprietary="FRAUD_HOLD", info=f"hold until {exp.isoformat()}" if exp else None)
    if state in ("FORWARDED_TO_RECEIVER", "PENDING_INQUIRY"):
        return WireStatus("PDNG", proprietary="AWAITING_RECEIVER",
                          info="status inquiry in progress" if state == "PENDING_INQUIRY" else None)
    if state == "SETTLED_FINAL":
        return WireStatus("ACSC")
    if state in ("REJECTED", "REJECTED_BY_RECEIVER"):
        return WireStatus("RJCT", reason_code=iso or "NARR", info=None if iso else (code or "rejected"))
    if state == "RELEASED":
        if (t.get("release_evidence") or "").startswith("FRAUD_"):
            return WireStatus("RJCT", reason_code="FRAD", info=t.get("release_evidence"))
        return WireStatus("RJCT", reason_code=iso or "NARR", info=None if iso else t.get("release_evidence"))
    raise ValueError(f"no wire mapping for state {state}")
