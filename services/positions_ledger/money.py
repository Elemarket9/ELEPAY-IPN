"""Exact fixed-point money handling (Invariant 4).

Amounts are Decimal with at most 4 fractional digits, matching NUMERIC(20, 4).
Floats are refused outright, and excess precision is rejected rather than rounded:
silently rounding a payment amount is a reconciliation break waiting to happen.
"""
from __future__ import annotations

from decimal import Decimal, InvalidOperation

SCALE = Decimal("0.0001")
MAX_AMOUNT = Decimal("9999999999999999.9999")  # NUMERIC(20, 4) upper bound


class InvalidAmount(ValueError):
    pass


def parse_amount(value: Decimal | str | int) -> Decimal:
    if isinstance(value, float) or isinstance(value, bool):
        raise InvalidAmount("amounts must be Decimal, str or int, never float/bool")
    try:
        amount = Decimal(value) if not isinstance(value, Decimal) else value
    except (InvalidOperation, TypeError) as exc:
        raise InvalidAmount(f"not a decimal amount: {value!r}") from exc
    if not amount.is_finite():
        raise InvalidAmount("amount must be finite")
    if amount <= 0:
        raise InvalidAmount("amount must be > 0")
    if amount > MAX_AMOUNT:
        raise InvalidAmount("amount exceeds NUMERIC(20,4) range")
    if amount != amount.quantize(SCALE):
        raise InvalidAmount("amount has more than 4 decimal places")
    return amount.quantize(SCALE)


def canonical(amount: Decimal) -> str:
    """Stable textual form used in hashes, e.g. Decimal('5') -> '5.0000'."""
    return format(amount.quantize(SCALE), "f")
