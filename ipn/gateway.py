"""Participant identity, signed envelopes, and bounded development XML intake.

This is not the official ISO 20022 profile, JOSE/JWKS, or an HSM/PQ implementation.
An embedding server must terminate TLS directly using the supplied server context.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import re
import ssl
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from lxml import etree

MAX_BODY = 65_536
DEVELOPMENT_NS = "urn:elepay:ipn:development:1"
PARTICIPANT_URI_PREFIX = "urn:elepay:ipn:participant:"
WINDOW = timedelta(seconds=30)
_PARTICIPANT_RE = re.compile(r"[A-Z0-9][A-Z0-9-]{0,31}")
_REFERENCE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}")
_NONCE_RE = re.compile(r"[A-Za-z0-9_-]{16,64}")
_TIMESTAMP_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_SIGNATURE_RE = re.compile(r"[A-Za-z0-9_-]{86}")
_FINGERPRINT_RE = re.compile(r"[0-9a-f]{64}")
_AMOUNT_RE = re.compile(r"(?:0|[1-9][0-9]{0,15})(?:\.[0-9]{1,4})?")
_METHOD_RE = re.compile(r"[A-Z]{3,10}")
_PATH_RE = re.compile(r"/[A-Za-z0-9/_-]{1,255}")
_KINDS = frozenset(("pacs008", "pacs002", "pacs028"))


class GatewayError(Exception):
    def __init__(self, status: int, code: str):
        super().__init__(code)
        self.status = status
        self.code = code


def server_tls_context(certfile: str, keyfile: str, cafile: str) -> ssl.SSLContext:
    """Create a 1.3-only participant server context with mandatory client certificates."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_cert_chain(certfile, keyfile)
    context.load_verify_locations(cafile=cafile)
    context.num_tickets = 0
    return context


def _parser() -> etree.XMLParser:
    return etree.XMLParser(
        resolve_entities=False, load_dtd=False, no_network=True, huge_tree=False,
        recover=False, remove_comments=True, remove_pis=True,
    )


_SCHEMA = etree.XMLSchema(etree.parse(str(Path(__file__).with_name("schemas") / "ipn-development.xsd"), _parser()))


def parse_message(body: bytes, expected_kind: str) -> dict[str, str]:
    """Validate a bounded UTF-8 document and return leaf values under the exact expected root."""
    if expected_kind not in _KINDS:
        raise ValueError("unknown development XML message kind")
    if len(body) > MAX_BODY:
        raise GatewayError(413, "payload_too_large")
    try:
        # Accept only UTF-8 without embedded NULs; no encoding switch via an XML declaration.
        raw = body.decode("utf-8", errors="strict")
        if "\x00" in raw:
            raise GatewayError(400, "invalid_xml")
        root = etree.fromstring(body, parser=_parser())
        doc = root.getroottree().docinfo
        if doc.doctype or (doc.encoding or "").upper() not in {"UTF-8", "UTF8"}:
            raise GatewayError(400, "invalid_xml")
    except (UnicodeDecodeError, etree.XMLSyntaxError, ValueError) as exc:
        raise GatewayError(400, "invalid_xml") from exc
    if root.tag != f"{{{DEVELOPMENT_NS}}}{expected_kind}" or not _SCHEMA.validate(root):
        raise GatewayError(400, "invalid_message")
    result = {etree.QName(node).localname: node.text for node in root}
    if not _REFERENCE_RE.fullmatch(result["EndToEndId"]):
        raise GatewayError(400, "invalid_message")
    if expected_kind == "pacs008" and (
        not _PARTICIPANT_RE.fullmatch(result["ReceiverId"]) or not _AMOUNT_RE.fullmatch(result["Amount"])
    ):
        raise GatewayError(400, "invalid_message")
    return result


@dataclass(frozen=True)
class ParticipantCredential:
    participant_id: str
    public_key: Ed25519PublicKey


# Reserve indices by (participant, nonce); insert atomically and return False if present.
NonceReservation = Callable[[str, str, datetime], bool]


def signing_input(method: str, path: str, nonce: str, timestamp: str, body: bytes) -> bytes:
    """Domain-separated canonical bytes; exact request method/path/body are authenticated."""
    if not (
        _METHOD_RE.fullmatch(method) and _PATH_RE.fullmatch(path)
        and _NONCE_RE.fullmatch(nonce) and _TIMESTAMP_RE.fullmatch(timestamp)
    ):
        raise GatewayError(400, "invalid_envelope")
    if len(body) > MAX_BODY:
        raise GatewayError(413, "payload_too_large")
    return ("ELEPAY-IPN-DEVELOPMENT-v1\n" + "\n".join(
        (method, path, nonce, timestamp, hashlib.sha256(body).hexdigest())
    )).encode("ascii")


def _header(headers: Mapping[str, str], name: str) -> str:
    if hasattr(headers, "get_all"):
        values = headers.get_all(name, [])
    else:
        values = [value for key, value in headers.items() if key.lower() == name.lower()]
    if len(values) != 1 or not isinstance(values[0], str):
        raise GatewayError(401, "invalid_envelope")
    return values[0]


class AuthenticatedGateway:
    """Authenticate a request before trusting its XML or consuming persistent replay state."""
    def __init__(
        self,
        participants: Mapping[str, ParticipantCredential],
        reserve_nonce: NonceReservation,
        *,
        mode: str = "development",
        on_bad_signature: Callable[[str], object] | None = None,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
    ):
        if mode != "development":
            raise ValueError("only development mode is implemented")
        if not participants or not callable(reserve_nonce):
            raise ValueError("registered credentials and durable nonce reservation are required")
        seen: dict[bytes, str] = {}
        for fingerprint, credential in participants.items():
            if not _FINGERPRINT_RE.fullmatch(fingerprint) or not _PARTICIPANT_RE.fullmatch(credential.participant_id):
                raise ValueError("invalid certificate fingerprint or participant ID")
            if not isinstance(credential.public_key, Ed25519PublicKey):
                raise ValueError("an Ed25519 public key is required")
            key = credential.public_key.public_bytes_raw()
            if seen.setdefault(key, credential.participant_id) != credential.participant_id:
                raise ValueError("signing keys must be unique to a participant")
        self._credentials = dict(participants)
        self._reserve_nonce = reserve_nonce
        self._now = now
        self._on_bad_signature = on_bad_signature

    def authenticate(
        self, ssl_socket: ssl.SSLSocket, method: str, path: str, headers: Mapping[str, str], body: bytes,
    ) -> str:
        if len(body) > MAX_BODY:
            raise GatewayError(413, "payload_too_large")
        if not isinstance(ssl_socket, ssl.SSLSocket) or ssl_socket.context.verify_mode != ssl.CERT_REQUIRED \
                or ssl_socket.version() != "TLSv1.3":
            raise GatewayError(401, "mtls_required")
        peer = ssl_socket.getpeercert(binary_form=True)
        if not peer:
            raise GatewayError(401, "mtls_required")
        credential = self._credentials.get(hashlib.sha256(peer).hexdigest())
        if not credential:
            raise GatewayError(401, "unregistered_certificate")
        clock = self._now()
        try:
            cert = x509.load_der_x509_certificate(peer)
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            identities = [uri for uri in san.get_values_for_type(x509.UniformResourceIdentifier)
                          if uri.startswith(PARTICIPANT_URI_PREFIX)]
            if identities != [PARTICIPANT_URI_PREFIX + credential.participant_id] \
                    or not cert.not_valid_before_utc <= clock < cert.not_valid_after_utc:
                raise GatewayError(401, "certificate_identity_mismatch")
        except (ValueError, x509.ExtensionNotFound, x509.DuplicateExtension) as exc:
            raise GatewayError(401, "certificate_identity_mismatch") from exc
        nonce = _header(headers, "X-IPN-Nonce")
        timestamp = _header(headers, "X-IPN-Timestamp")
        signature_text = _header(headers, "X-IPN-Signature")
        if not _SIGNATURE_RE.fullmatch(signature_text):
            self._reject_signature(credential.participant_id)
        canonical = signing_input(method, path, nonce, timestamp, body)
        try:
            signed_at = datetime.fromisoformat(timestamp)
            if abs(clock - signed_at) > WINDOW:
                raise GatewayError(401, "stale_timestamp")
            signature = base64.b64decode(signature_text + "==", altchars=b"-_", validate=True)
            if base64.urlsafe_b64encode(signature).decode("ascii").rstrip("=") != signature_text:
                self._reject_signature(credential.participant_id)
            credential.public_key.verify(signature, canonical)
        except (ValueError, binascii.Error, InvalidSignature):
            self._reject_signature(credential.participant_id)
        # Only a correctly signed request consumes a nonce; keep it for the complete acceptance window.
        if not self._reserve_nonce(credential.participant_id, nonce, signed_at + WINDOW + timedelta(seconds=1)):
            raise GatewayError(409, "replayed_request")
        return credential.participant_id

    def _reject_signature(self, participant: str) -> None:
        if self._on_bad_signature is not None:
            self._on_bad_signature(participant)
        raise GatewayError(401, "invalid_signature") from None
