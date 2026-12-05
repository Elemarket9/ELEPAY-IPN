"""Single-schema hardened validator (kept for callers that validate one bare Document).
Message-level reading with the business header and profile rules is in `messages.py`."""
from __future__ import annotations

from pathlib import Path

from lxml import etree

from .secure import DEFAULT_MAX_BYTES, XmlRejected, load_schema, secure_parse

__all__ = ["DEFAULT_MAX_BYTES", "Iso20022Validator", "XmlRejected"]


class Iso20022Validator:
    def __init__(self, xsd_path: str | Path, *, expected_namespace: str | None = None,
                 max_bytes: int = DEFAULT_MAX_BYTES):
        self._schema = load_schema(xsd_path)
        self._ns = expected_namespace
        self._max = max_bytes

    def validate(self, raw: bytes) -> etree._Element:
        root = secure_parse(raw, self._max)
        if self._ns is not None and etree.QName(root).namespace != self._ns:
            raise XmlRejected("SCHEMA", "unexpected message namespace")
        if not self._schema.validate(root):
            err = self._schema.error_log.last_error
            raise XmlRejected("SCHEMA", f"line {err.line}: {err.type_name}" if err else "invalid")
        return root
