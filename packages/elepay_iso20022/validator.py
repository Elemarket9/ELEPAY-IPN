"""Hardened ISO 20022 XML validation (Invariant 5).

Defence in depth, cheapest checks first:
  1. size cap before any parsing (default 64 KB)
  2. UTF-8 only (blocks UTF-16/32 tricks that hide '<!DOCTYPE' from byte scans)
  3. reject any DOCTYPE / ENTITY declaration outright (no DTDs at all, so no XXE or
     entity-expansion "billion laughs")
  4. parse with entity resolution, network access, DTD loading and huge trees disabled
  5. reject XInclude elements and processing instructions (XInclude is never executed)
  6. root namespace pin + strict XSD validation against locally stored schemas

Errors carry a short code and never echo payload content back to the caller.
"""
from __future__ import annotations

import re
from pathlib import Path

from lxml import etree

DEFAULT_MAX_BYTES = 64 * 1024
XINCLUDE_NS = "http://www.w3.org/2001/XInclude"
_DECL_ENCODING = re.compile(rb'^<\?xml[^>]*?encoding\s*=\s*["\']([A-Za-z0-9._-]+)["\']')
_FORBIDDEN_DECL = re.compile(rb"<!\s*(DOCTYPE|ENTITY|ELEMENT|ATTLIST|NOTATION)", re.IGNORECASE)


class XmlRejected(ValueError):
    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


def _hardened_parser() -> etree.XMLParser:
    return etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, dtd_validation=False,
                           huge_tree=False, remove_blank_text=False, collect_ids=False)


class Iso20022Validator:
    def __init__(self, xsd_path: str | Path, *, expected_namespace: str | None = None,
                 max_bytes: int = DEFAULT_MAX_BYTES):
        # Schemas are loaded from local disk only; includes/imports cannot reach the network.
        xsd_doc = etree.parse(str(xsd_path), _hardened_parser())
        self._schema = etree.XMLSchema(xsd_doc)
        self._ns = expected_namespace
        self._max = max_bytes

    def validate(self, raw: bytes) -> etree._Element:
        if not isinstance(raw, (bytes, bytearray)):
            raise TypeError("validate() takes raw request bytes")
        raw = bytes(raw)
        if len(raw) > self._max:
            raise XmlRejected("SIZE", f"payload exceeds {self._max} bytes")
        if not raw:
            raise XmlRejected("MALFORMED", "empty payload")
        if raw[:2] in (b"\xff\xfe", b"\xfe\xff") or raw[:4] in (b"\x00\x00\xfe\xff", b"\xff\xfe\x00\x00") or b"\x00" in raw:
            raise XmlRejected("ENCODING", "only UTF-8 is accepted")
        if raw.startswith(b"\xef\xbb\xbf"):
            raw = raw[3:]
        m = _DECL_ENCODING.match(raw)
        if m and m.group(1).lower() not in (b"utf-8", b"utf8"):
            raise XmlRejected("ENCODING", "only UTF-8 is accepted")
        try:
            raw.decode("utf-8")
        except UnicodeDecodeError:
            raise XmlRejected("ENCODING", "invalid UTF-8") from None
        if _FORBIDDEN_DECL.search(raw):
            raise XmlRejected("DTD", "DTD/entity declarations are not permitted")

        try:
            root = etree.fromstring(raw, _hardened_parser())
        except etree.XMLSyntaxError:
            raise XmlRejected("MALFORMED", "not well-formed XML") from None

        tree = root.getroottree()
        if tree.docinfo.internalDTD is not None or tree.docinfo.externalDTD is not None or tree.docinfo.doctype:
            raise XmlRejected("DTD", "DTD present")
        if next(root.iter(f"{{{XINCLUDE_NS}}}*"), None) is not None:
            raise XmlRejected("XINCLUDE", "XInclude is not permitted")
        if next(root.iter(etree.ProcessingInstruction), None) is not None or any(
                isinstance(s, etree._ProcessingInstruction) for s in root.itersiblings(preceding=True)):
            raise XmlRejected("PI", "processing instructions are not permitted")
        if self._ns is not None and etree.QName(root).namespace != self._ns:
            raise XmlRejected("SCHEMA", "unexpected message namespace")
        if not self._schema.validate(root):
            err = self._schema.error_log.last_error
            raise XmlRejected("SCHEMA", f"line {err.line}: {err.type_name}" if err else "invalid")
        return root
