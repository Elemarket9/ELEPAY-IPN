"""Outcomes and errors for the positions ledger.

ISO 20022 ExternalStatusReason codes used below are the switch's proposed mapping.
They must be confirmed against the published participant rulebook (spec §4 wire contract).
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Optional

# Proposed reason-code mapping (confirm with scheme rulebook before go-live).
AM02_PER_TX_LIMIT = "AM02"      # NotAllowedAmount
AM03_CURRENCY = "AM03"          # NotAllowedCurrency
AM04_INSUFFICIENT = "AM04"      # InsufficientFunds
AM05_DUPLICATE = "AM05"         # Duplication (same reference, different payload)
AM09_WRONG_AMOUNT = "AM09"      # WrongAmount (return exceeds what remains returnable)
AM14_DAILY_LIMIT = "AM14"       # AmountExceedsAgreedLimit
AG01_FORBIDDEN = "AG01"         # TransactionForbidden (participant status / tier)
AG03_NOT_SUPPORTED = "AG03"     # TransactionNotSupported
RC01_UNKNOWN_AGENT = "RC01"     # BankIdentifierIncorrect


@dataclass(frozen=True)
class Outcome:
    transfer_id: uuid.UUID
    state: str
    reason_code: Optional[str] = None
    duplicate: bool = False      # True when an identical earlier request is being replayed
    persisted: bool = True       # False for routing rejections that never reached storage


class LedgerError(Exception):
    pass


class IdempotencyConflict(LedgerError):
    """Same reference reused with a different payload (reject as AM05)."""
    reason_code = AM05_DUPLICATE


class TransferNotFound(LedgerError):
    pass


class IllegalTransition(LedgerError):
    """Requested action is not valid from the transfer's current state."""


class TerminalConflict(LedgerError):
    """A second, different terminal outcome was attempted. Must page operations:
    e.g. a late receiver rejection arriving after SETTLED_FINAL."""

    def __init__(self, transfer_id, existing_state, attempted):
        super().__init__(f"{transfer_id}: already {existing_state}, refused {attempted}")
        self.transfer_id = transfer_id
        self.existing_state = existing_state
        self.attempted = attempted


class DualControlRequired(LedgerError):
    pass


class HoldAuthorityError(LedgerError):
    """Only the sending participant (or its settling sponsor) or the IPN may act on a hold."""


class HoldLimitExceeded(LedgerError):
    """A hold may not run past the bank's own maximum or the 72-hour scheme limit."""
