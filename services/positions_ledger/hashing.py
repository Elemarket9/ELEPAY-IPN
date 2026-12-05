"""Hash-chain encoding for ledger postings.

entry_hash = SHA-256( DOMAIN || field_1 || ... || field_n )
where each field is length-prefixed ("<len>:<utf8 bytes>") so no delimiter inside a
field (an end_to_end_id can contain anything) can make two different postings encode
identically. Every column of the posting is covered, plus the chain position and the
previous hash. Changing the encoding requires a new DOMAIN version and a chain epoch.
"""
from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timezone
from decimal import Decimal

from .money import canonical

DOMAIN = b"ELEPAY-IPN-LEDGER-v1"
GENESIS_HASH = "0" * 64


def _field(value: str) -> bytes:
    data = value.encode("utf-8")
    return str(len(data)).encode("ascii") + b":" + data


def _ts(value: datetime) -> str:
    if value.tzinfo is None:
        raise ValueError("posting timestamps must be timezone-aware")
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def entry_hash(
    *,
    chain_seq: int,
    posting_seq: int,
    transfer_id: uuid.UUID,
    end_to_end_id: str,
    debit_participant: str,
    credit_participant: str,
    amount: Decimal,
    currency: str,
    posting_type: str,
    created_at: datetime,
    prev_hash: str,
) -> str:
    parts = [
        str(chain_seq),
        str(posting_seq),
        str(transfer_id).lower(),
        end_to_end_id,
        debit_participant,
        credit_participant,
        canonical(amount),
        currency,
        posting_type,
        _ts(created_at),
        prev_hash,
    ]
    h = hashlib.sha256(DOMAIN)
    for p in parts:
        h.update(_field(p))
    return h.hexdigest()
