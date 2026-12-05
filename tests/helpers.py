import hashlib
import uuid
from decimal import Decimal

from services.positions_ledger import ReserveRequest


def req(sender="GH-BANK-001", receiver="GH-BANK-002", amount="10.0000", e2e=None, tid=None, salt=""):
    e2e = e2e or f"E2E-{uuid.uuid4().hex[:24]}"
    body = f"{sender}|{receiver}|{amount}|{e2e}|{salt}"
    return ReserveRequest(
        transfer_id=tid or uuid.uuid4(),
        end_to_end_id=e2e, instructing_participant=sender, receiving_participant=receiver,
        amount=amount, payload_hash=hashlib.sha256(body.encode()).hexdigest())


def fund(ledger, pid, amount):
    return ledger.apply_liquidity_topup(pid, amount, reference_id=uuid.uuid4(), external_ref=f"RTGS-{uuid.uuid4().hex[:10]}")


def position(sql, pid, ccy="GHS"):
    r = sql.execute("SELECT prefund_balance, available_balance, reserved_balance FROM participant_positions "
                    "WHERE participant_id=%s AND currency=%s", (pid, ccy)).fetchone()
    return tuple(Decimal(x) for x in r)


def allocate(ledger, dc, sponsored, amount, direction="ALLOCATE"):
    rid = ledger.request_sub_account_change(dc, sponsored, direction, amount, requested_by="sponsor.maker")
    dc.approve(rid, "sponsor.checker")
    return ledger.execute_sub_account_change(rid, sponsored)
