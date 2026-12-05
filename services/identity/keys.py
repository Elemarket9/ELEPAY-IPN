"""Ghana Card identity key.

ghana_card_hash = HMAC-SHA256(identity_key_vN, "ghana-card" 0x00 normalised PIN)

The identity key is NOT the alias key: a Ghana Card PIN has roughly a billion possible values,
so anyone holding the key could rebuild the whole mapping. It lives in the HSM, is used only
by the identity service, and never leaves it; this software hasher is for tests and
development. Raw PINs arrive over the encrypted participant channel, are hashed at once,
and are never stored or logged.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import unicodedata

_PIN = re.compile(r"^GHA-?(\d{9})-?(\d)$")
_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


class InvalidGhanaCard(ValueError):
    pass


def normalize_ghana_card(raw: str) -> str:
    """'gha 123456789 0' / 'GHA-123456789-0' -> 'GHA-123456789-0'. The check digit's algorithm
    is NIA's; it is validated by NIA during biometric verification, not here."""
    s = re.sub(r"[\s]", "", unicodedata.normalize("NFKC", raw or "")).upper()
    m = _PIN.match(s)
    if not m:
        raise InvalidGhanaCard("not a Ghana Card PIN (GHA-XXXXXXXXX-X)")
    return f"GHA-{m.group(1)}-{m.group(2)}"


class IdentityHasher:
    """Software stand-in for the HSM identity-key operations (development and tests only)."""

    def __init__(self, keys: dict[int, bytes], current: int):
        if current not in keys or any(len(k) < 32 for k in keys.values()):
            raise ValueError("identity keys must be >= 32 bytes and include the current version")
        self.keys, self.current = keys, current

    def _mac(self, version: int, domain: str, value: str) -> str:
        return hmac.new(self.keys[version], f"{domain}\x00{value}".encode(), hashlib.sha256).hexdigest()

    def card_hash(self, normalized_pin: str, version: int | None = None) -> str:
        return self._mac(version or self.current, "ghana-card", normalized_pin)

    def card_hashes(self, normalized_pin: str) -> list[tuple[int, str]]:
        """Current key first, then older versions (records made before a rotation)."""
        order = [self.current] + sorted((v for v in self.keys if v != self.current), reverse=True)
        return [(v, self.card_hash(normalized_pin, v)) for v in order]

    def mtcn_hash(self, code: str) -> str:
        return self._mac(self.current, "mtcn", normalize_mtcn(code))


def new_mtcn() -> str:
    """16 Crockford base32 characters = 80 bits, shown as XXXX-XXXX-XXXX-XXXX."""
    raw = "".join(secrets.choice(_CROCKFORD) for _ in range(16))
    return "-".join(raw[i:i + 4] for i in range(0, 16, 4))


def normalize_mtcn(code: str) -> str:
    s = (code or "").upper().replace("-", "").replace(" ", "")
    s = s.replace("O", "0").replace("I", "1").replace("L", "1")      # Crockford reading rules
    if len(s) != 16 or any(c not in _CROCKFORD for c in s):
        raise ValueError("claim code must be 16 Crockford base32 characters")
    return s


def subject_digest(jti: str, normalized_pin: str) -> str:
    """What a participant attestation binds to: the card, without carrying the PIN itself."""
    return hashlib.sha256(f"{jti}|{normalized_pin}".encode()).hexdigest()
