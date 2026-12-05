from __future__ import annotations

import base64
import hashlib
import socket
import ssl
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from email.message import Message
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import MagicMock

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID

from ipn.gateway import (
    MAX_BODY, PARTICIPANT_URI_PREFIX, DEVELOPMENT_NS, AuthenticatedGateway,
    GatewayError, ParticipantCredential, parse_message, signing_input, server_tls_context,
)

NOW = datetime(2026, 12, 5, 12, 0, 0, tzinfo=UTC)
FORMAT = "%Y-%m-%dT%H:%M:%SZ"
PATH = "/v1/iso20022/pacs008"
VALID = (f'<pacs008 xmlns="{DEVELOPMENT_NS}"><EndToEndId>order-1</EndToEndId>'
         '<ReceiverId>GH-PAYEE</ReceiverId><Amount>100.0010</Amount></pacs008>').encode()


class GatewayTest(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        self.nonce = "fixedTestNonce0001"
        self.reservations = {}
        self.tls = MagicMock(spec=ssl.SSLSocket)
        self.tls.context.verify_mode = ssl.CERT_REQUIRED
        self.tls.version.return_value = "TLSv1.3"
        der = self.cert("GH-PAYER")
        self.tls.getpeercert.return_value = der
        fp = hashlib.sha256(der).hexdigest()
        self.gateway = AuthenticatedGateway(
            {fp: ParticipantCredential("GH-PAYER", self.key.public_key())},
            self.reserve, now=lambda: NOW,
        )

    def cert(self, authenticated_id):
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, authenticated_id)])
        return (
            x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(self.key.public_key()).serial_number(1)
            .not_valid_before(NOW - timedelta(days=1)).not_valid_after(NOW + timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName(
                [x509.UniformResourceIdentifier(PARTICIPANT_URI_PREFIX + authenticated_id)]
            ), critical=False)
            .sign(self.key, algorithm=None).public_bytes(serialization.Encoding.DER)
        )

    def reserve(self, participant, nonce, expires):
        scope = (participant, nonce)
        if scope in self.reservations:
            return False
        self.reservations[scope] = expires
        return True

    def headers(self, *, at=NOW, body=VALID, path=PATH):
        timestamp = at.strftime(FORMAT)
        sig = self.key.sign(signing_input("POST", path, self.nonce, timestamp, body))
        return {
            "X-IPN-Nonce": self.nonce,
            "X-IPN-Timestamp": timestamp,
            "X-IPN-Signature": base64.urlsafe_b64encode(sig).decode().rstrip("="),
        }

    def assert_error(self, status, code, fn, *args):
        with self.assertRaises(GatewayError) as result:
            fn(*args)
        self.assertEqual((result.exception.status, result.exception.code), (status, code))

    def test_registered_certificate_drives_participant_not_a_header(self):
        headers = self.headers()
        headers["X-Participant-ID"] = "UNRELATED"
        self.assertEqual(self.gateway.authenticate(self.tls, "POST", PATH, headers, VALID), "GH-PAYER")
        self.assertEqual(self.reservations[("GH-PAYER", self.nonce)], NOW + timedelta(seconds=31))

    def test_repeated_valid_signed_request_is_rejected(self):
        self.gateway.authenticate(self.tls, "POST", PATH, self.headers(), VALID)
        self.assert_error(409, "replayed_request", self.gateway.authenticate,
                          self.tls, "POST", PATH, self.headers(), VALID)

    def test_requires_verified_tls_and_tls13(self):
        self.assert_error(401, "mtls_required", self.gateway.authenticate,
                          None, "POST", PATH, self.headers(), VALID)
        self.tls.context.verify_mode = ssl.CERT_NONE
        self.assert_error(401, "mtls_required", self.gateway.authenticate,
                          self.tls, "POST", PATH, self.headers(), VALID)
        self.tls.context.verify_mode = ssl.CERT_REQUIRED
        self.tls.version.return_value = "TLSv1.2"
        self.assert_error(401, "mtls_required", self.gateway.authenticate,
                          self.tls, "POST", PATH, self.headers(), VALID)

    def test_certificate_fingerprint_and_identity_must_both_match(self):
        unrelated = self.cert("OTHER")
        self.tls.getpeercert.return_value = unrelated
        self.assert_error(401, "unregistered_certificate", self.gateway.authenticate,
                          self.tls, "POST", PATH, self.headers(), VALID)
        registered = AuthenticatedGateway(
            {hashlib.sha256(unrelated).hexdigest(): ParticipantCredential("GH-PAYER", self.key.public_key())},
            self.reserve, now=lambda: NOW,
        )
        self.assert_error(401, "certificate_identity_mismatch", registered.authenticate,
                          self.tls, "POST", PATH, self.headers(), VALID)

    def test_changed_body_and_request_path_do_not_consume_nonce(self):
        self.assert_error(401, "invalid_signature", self.gateway.authenticate,
                          self.tls, "POST", PATH, self.headers(), VALID + b" ")
        self.assert_error(401, "invalid_signature", self.gateway.authenticate,
                          self.tls, "POST", "/v1/iso20022/pacs028", self.headers(), VALID)
        self.assertFalse(self.reservations)

    def test_timestamp_window_bounded_on_both_sides(self):
        for drift in (-31, 31):
            with self.subTest(drift=drift):
                self.assert_error(401, "stale_timestamp", self.gateway.authenticate,
                                  self.tls, "POST", PATH,
                                  self.headers(at=NOW + timedelta(seconds=drift)), VALID)

    def test_duplicate_signed_headers_are_rejected(self):
        headers = Message()
        for name, value in self.headers().items():
            headers[name] = value
        headers["x-ipn-nonce"] = "anotherNonce0002"
        self.assert_error(401, "invalid_envelope", self.gateway.authenticate,
                          self.tls, "POST", PATH, headers, VALID)

    def test_live_tls13_requires_a_trusted_client_certificate(self):
        # socketpair provides real TLS handshakes without binding a listener.
        ca_key = Ed25519PrivateKey.generate()
        server_key = Ed25519PrivateKey.generate()
        client_key = Ed25519PrivateKey.generate()
        time = datetime.now(UTC)
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "IPN test CA")])

        def builder(name, key, issuer):
            return (
                x509.CertificateBuilder().subject_name(name).issuer_name(issuer)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(time - timedelta(days=1)).not_valid_after(time + timedelta(days=1))
            )

        def leaf(name, key, san, eku):
            dn = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
            return (
                builder(dn, key, ca_name)
                .add_extension(x509.SubjectAlternativeName([san]), critical=False)
                .add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
                .sign(ca_key, algorithm=None)
            )

        ca = (builder(ca_name, ca_key, ca_name)
              .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
              .sign(ca_key, algorithm=None))
        server = leaf("localhost", server_key, x509.DNSName("localhost"), x509.oid.ExtendedKeyUsageOID.SERVER_AUTH)
        client = leaf("GH-PAYER", client_key, x509.UniformResourceIdentifier(PARTICIPANT_URI_PREFIX + "GH-PAYER"),
                      x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH)
        der = client.public_bytes(serialization.Encoding.DER)
        gateway = AuthenticatedGateway(
            {hashlib.sha256(der).hexdigest(): ParticipantCredential("GH-PAYER", self.key.public_key())},
            self.reserve,
        )

        with tempfile.TemporaryDirectory() as tmp:
            def certfile(name, cert):
                p = Path(tmp, name)
                p.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
                return str(p)

            def keyfile(name, key):
                p = Path(tmp, name)
                p.touch(mode=0o600)
                p.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()))
                return str(p)

            ca_path = certfile("ca.pem", ca)
            sctx = server_tls_context(certfile("server.pem", server), keyfile("server-key.pem", server_key), ca_path)
            cctx = ssl.create_default_context(cafile=ca_path)
            authenticated = ssl.create_default_context(cafile=ca_path)
            authenticated.load_cert_chain(certfile("client.pem", client), keyfile("client-key.pem", client_key))

            def verify(socket_):
                with sctx.wrap_socket(socket_, server_side=True) as tls:
                    return gateway.authenticate(tls, "POST", PATH, self.headers(at=time), VALID)

            for context, trusted in ((cctx, False), (authenticated, True)):
                with self.subTest(trusted=trusted), ThreadPoolExecutor(max_workers=1) as executor:
                    a, b = socket.socketpair()
                    with a, b:
                        a.settimeout(3)
                        b.settimeout(3)
                        result = executor.submit(verify, a)
                        try:
                            with context.wrap_socket(b, server_hostname="localhost") as tls:
                                self.assertEqual(tls.version(), "TLSv1.3")
                                if trusted:
                                    self.assertEqual(result.result(timeout=3), "GH-PAYER")
                        except ssl.SSLError:
                            if trusted:
                                raise
                        if not trusted:
                            with self.assertRaises(ssl.SSLError):
                                result.result(timeout=3)

    def test_non_development_mode_rejected_and_participant_keys_unique(self):
        public = self.key.public_key()
        single = {"1" * 64: ParticipantCredential("GH-PAYER", public)}
        with self.assertRaises(ValueError):
            AuthenticatedGateway(single, self.reserve, mode="production")
        with self.assertRaises(ValueError):
            AuthenticatedGateway(single | {"2" * 64: ParticipantCredential("GH-OTHER", public)}, self.reserve)

    def test_schema_validates_kind_and_exact_values(self):
        self.assertEqual(parse_message(VALID, "pacs008"),
                         {"EndToEndId": "order-1", "ReceiverId": "GH-PAYEE", "Amount": "100.0010"})
        self.assert_error(400, "invalid_message", parse_message, VALID, "pacs028")
        self.assert_error(400, "invalid_message", parse_message,
                          VALID.replace(b"100.0010", b"100.00001"), "pacs008")
        self.assert_error(400, "invalid_message", parse_message,
                          VALID.replace(b"GH-PAYEE", b"GH-PAYEE "), "pacs008")

    def test_parser_requires_utf8_and_cap(self):
        self.assert_error(413, "payload_too_large", parse_message, b" " * (MAX_BODY + 1), "pacs028")
        self.assert_error(400, "invalid_xml", parse_message, VALID.decode().encode("utf-16"), "pacs008")
        self.assert_error(400, "invalid_xml", parse_message, b"<!DOCTYPE pacs008>" + VALID, "pacs008")
        self.assert_error(400, "invalid_xml", parse_message, VALID[:-10], "pacs008")


if __name__ == "__main__":
    unittest.main()
