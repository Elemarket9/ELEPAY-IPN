"""Hardened XML intake shared by every ISO 20022 reader (Invariant 5).

Cheapest checks first: size cap, UTF-8 only (blocks UTF-16/32 tricks that hide '<!DOCTYPE'
from byte scans), no DTD/ENTITY/ELEMENT/ATTLIST/NOTATION declarations at all, then a parser
with entity resolution, network access, DTD loading and huge trees disabled, then no
XInclude elements and no processing instructions. Errors never echo payload content.
"""
from __future__ import annotations

import re

from lxml import etree

DEFAULT_MAX_BYTES = 64 * 1024
XINCLUDE_NS = "http://www.w3.org/2001/XInclude"
_DECL_ENCODING = re.compile(rb'^<\?xml[^>]*?encoding\s*=\s*["\']([A-Za-z0-9._-]+)["\']')
_FORBIDDEN_DECL = re.compile(rb"<!\s*(DOCTYPE|ENTITY|ELEMENT|ATTLIST|NOTATION)", re.IGNORECASE)


class XmlRejected(ValueError):
    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


def hardened_parser() -> etree.XMLParser:
    return etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, dtd_validation=False,
                           huge_tree=False, remove_blank_text=False, collect_ids=False)


def secure_parse(raw: bytes, max_bytes: int = DEFAULT_MAX_BYTES) -> etree._Element:
    if not isinstance(raw, (bytes, bytearray)):
        raise TypeError("expects raw request bytes")
    raw = bytes(raw)
    if len(raw) > max_bytes:
        raise XmlRejected("SIZE", f"payload exceeds {max_bytes} bytes")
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
        root = etree.fromstring(raw, hardened_parser())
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
    return root


def load_schema(path) -> etree.XMLSchema:
    """Schemas are read from local disk only; includes and imports cannot reach the network."""
    return etree.XMLSchema(etree.parse(str(path), hardened_parser()))
