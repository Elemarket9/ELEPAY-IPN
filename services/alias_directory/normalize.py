"""Alias normalisation, keyed hashing and name masking.

Every alias is normalised to one canonical form before hashing, so "024 412 3456",
"+233244123456" and "00233244123456" are the same key.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import unicodedata

_E164 = re.compile(r"^\+[1-9]\d{7,14}$")
_GH_NSN = re.compile(r"^[235]\d{8}$")            # Ghana: 9-digit national number (mobile 2x/5x, fixed 3x)
_EMAIL = re.compile(r"^[a-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
_HANDLE = re.compile(r"^[a-z0-9](?:[a-z0-9_.]{1,28}[a-z0-9])$")
RESERVED_HANDLES = frozenset({"admin", "administrator", "bog", "bankofghana", "elepay", "elepayipn", "ghipss", "ipn",
                              "official", "support", "help", "security", "fraud", "root", "system", "treasury",
                              "gra", "momo", "test"})


class InvalidAlias(ValueError):
    pass


def normalize_phone(raw: str, default_region: str = "GH") -> str:
    s = re.sub(r"[\s\-().]", "", unicodedata.normalize("NFKC", raw or ""))
    if s.startswith("00"):
        s = "+" + s[2:]
    if not s.startswith("+"):
        if default_region != "GH":
            raise InvalidAlias("phone numbers outside Ghana must be in +E.164 form")
        if s.startswith("233") and len(s) == 12:
            s = "+" + s
        elif s.startswith("0") and len(s) == 10:
            s = "+233" + s[1:]
        else:
            raise InvalidAlias("unrecognised phone number format")
    if not _E164.match(s):
        raise InvalidAlias("not a valid E.164 number")
    if s.startswith("+233") and not _GH_NSN.match(s[4:]):
        raise InvalidAlias("not a valid Ghana number")
    return s


def normalize_email(raw: str) -> str:
    s = unicodedata.normalize("NFKC", (raw or "").strip())
    if s.count("@") != 1:
        raise InvalidAlias("email must contain exactly one @")
    local, domain = s.split("@")
    try:
        domain = domain.encode("idna").decode("ascii")
    except UnicodeError:
        raise InvalidAlias("invalid email domain") from None
    # Whole address lowercased: most providers treat the local part case-insensitively, and two
    # aliases differing only in case would be a phishing vector. Dots and +tags are NOT stripped
    # (provider-specific semantics).
    s = f"{local}@{domain}".lower()
    if len(s) > 254 or not _EMAIL.match(s) or ".." in local or local.startswith(".") or local.endswith("."):
        raise InvalidAlias("invalid email address")
    return s


def normalize_handle(raw: str) -> str:
    s = unicodedata.normalize("NFKC", (raw or "").strip()).lstrip("@").lower()
    if not s.isascii():
        raise InvalidAlias("handles are ASCII-only (prevents look-alike characters)")
    if not _HANDLE.match(s) or ".." in s:
        raise InvalidAlias("handles are 3-30 chars: a-z, 0-9, '_' and '.', starting and ending alphanumeric")
    if s.replace(".", "").replace("_", "") in RESERVED_HANDLES:
        raise InvalidAlias("handle is reserved")
    return "@" + s


NORMALIZERS = {"PHONE": normalize_phone, "EMAIL": normalize_email, "HANDLE": normalize_handle}


def normalize(alias_type: str, raw: str) -> str:
    try:
        return NORMALIZERS[alias_type](raw)
    except KeyError:
        raise InvalidAlias(f"unknown alias type {alias_type}") from None


def keyed_hash(key: bytes, domain: str, value: str) -> str:
    return hmac.new(key, f"{domain}\x00{value}".encode("utf-8"), hashlib.sha256).hexdigest()


def mask_name(full_name: str) -> str:
    """'Kofi Boateng' -> 'KOFI B.'; 'Ama Serwaa Mensah' -> 'AMA M.'; 'Kwame' -> 'KWAME'."""
    parts = [p for p in re.split(r"\s+", unicodedata.normalize("NFKC", full_name or "").strip()) if p]
    if not parts:
        raise ValueError("name required")
    first = parts[0].upper()[:24]
    if len(parts) == 1:
        return first
    return f"{first} {parts[-1][0].upper()}."
