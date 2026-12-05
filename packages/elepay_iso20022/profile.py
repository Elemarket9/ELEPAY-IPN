"""ELEPAY IPN participant profile for ISO 20022, version 1.

Base: the 2019 message versions (pacs.008.001.08 family) that bank payment stacks already
implement for CBPR+ / HVPS+. A move to the 2025 base versions will be a new profile version
with a dual-running window. JSON variants of ISO messages are not accepted: XML only.

Every message travels in an IPN envelope:

    <Message xmlns="urn:elepay:ipn:envelope:1">
        <AppHdr xmlns="urn:iso:std:iso:20022:tech:xsd:head.001.001.02">...</AppHdr>
        <Document xmlns="urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08">...</Document>
    </Message>

and the HTTP request carries the hybrid ML-DSA/ECDSA signature over the raw envelope bytes
(X-Signature-PQ). XML Digital Signature is deliberately not used: signing raw bytes avoids
the canonicalisation and signature-wrapping attacks that XML-DSig is known for.
"""
from __future__ import annotations

import hashlib
import pathlib
import re
from dataclasses import dataclass
from decimal import Decimal
from functools import lru_cache

from .secure import load_schema

PROFILE_ID = "elepay.ipn.iso20022.v1"
ENVELOPE_NS = "urn:elepay:ipn:envelope:1"
SWITCH_MEMBER_ID = "ELEPAY-IPN"            # the switch's own member id in headers and agents
CLEARING_SYSTEM = "ELEPAYIPN"              # ClrSysId/Prtry for member ids
CURRENCY = "GHS"
SETTLEMENT_METHOD = "CLRG"
CHARGE_BEARER = "SLEV"
MAX_CLOCK_SKEW_S = 300                     # AppHdr CreDt vs switch clock
SCHEMA_DIR = pathlib.Path(__file__).resolve().parents[2] / "docs" / "iso20022-schemas"

UETR = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
MEMBER_ID = re.compile(r"^[A-Z0-9-]{3,32}$")
MAX35 = re.compile(r"^[\x21-\x7e](?:[\x20-\x7e]{0,33}[\x21-\x7e])?$")   # printable, no edge spaces


@dataclass(frozen=True)
class MessageType:
    name: str            # e.g. pacs.008.001.08
    root: str            # first child of Document
    xsd: str
    inbound: bool        # participants may send it to the switch

    @property
    def namespace(self) -> str:
        return f"urn:iso:std:iso:20022:tech:xsd:{self.name}"


MESSAGES = {
    "pacs.008": MessageType("pacs.008.001.08", "FIToFICstmrCdtTrf", "pacs.008.001.08.xsd", True),
    "pacs.002": MessageType("pacs.002.001.10", "FIToFIPmtStsRpt", "pacs.002.001.10.xsd", True),
    "pacs.004": MessageType("pacs.004.001.09", "PmtRtr", "pacs.004.001.09.xsd", True),
    "pacs.028": MessageType("pacs.028.001.03", "FIToFIPmtStsReq", "pacs.028.001.03.xsd", True),
    "camt.056": MessageType("camt.056.001.08", "FIToFIPmtCxlReq", "camt.056.001.08.xsd", True),
    "camt.053": MessageType("camt.053.001.08", "BkToCstmrStmt", "camt.053.001.08.xsd", False),
}
HEAD = MessageType("head.001.001.02", "AppHdr", "head.001.001.02.xsd", True)


@lru_cache(maxsize=None)
def schema(xsd_file: str):
    return load_schema(SCHEMA_DIR / xsd_file)


def verify_schema_manifest() -> list[str]:
    """Compare the vendored XSDs with MANIFEST.sha256 (tamper / drift detection)."""
    problems = []
    for line in (SCHEMA_DIR / "MANIFEST.sha256").read_text().splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        digest, name = line.split()
        actual = hashlib.sha256((SCHEMA_DIR / name).read_bytes()).hexdigest()
        if actual != digest:
            problems.append(f"{name}: sha256 {actual} does not match the manifest")
    return problems


def amount_ok(value: Decimal) -> bool:
    """Profile: positive, at most 4 decimal places (the XSD alone allows 5)."""
    return value > 0 and value == value.quantize(Decimal("0.0001")) and value <= Decimal("9999999999999999.9999")
