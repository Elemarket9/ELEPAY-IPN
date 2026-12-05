"""Generate disposable local-only development credentials. Never use them with actual institutions."""
import argparse
import base64
from datetime import UTC, datetime, timedelta
import hashlib
import ipaddress
import json
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .gateway import PARTICIPANT_URI_PREFIX


def generate(output: Path):
    output.mkdir(mode=0o700)
    now = datetime.now(UTC)
    ca_key = Ed25519PrivateKey.generate()
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'ELEPAY IPN disposable development CA')])

    def certificate(subject, private):
        return (x509.CertificateBuilder().subject_name(subject).issuer_name(ca_name)
                .public_key(private.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(days=1)))

    def save_cert(name, cert):
        (output / f'{name}.pem').write_bytes(cert.public_bytes(serialization.Encoding.PEM))

    def save_key(name, key):
        path = output / f'{name}.key'
        path.touch(mode=0o600, exist_ok=False)
        path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))

    ca = certificate(ca_name,ca_key).add_extension(x509.BasicConstraints(ca=True,path_length=0),True).sign(ca_key,None)
    save_cert('ca',ca)
    config = []
    for name in ('server','BANK-A','BANK-B','BANK-C'):
        key = Ed25519PrivateKey.generate()
        server = name == 'server'
        alt = ([x509.DNSName('localhost'),x509.IPAddress(ipaddress.ip_address('127.0.0.1'))] if server else
               [x509.UniformResourceIdentifier(PARTICIPANT_URI_PREFIX+name)])
        eku = ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,name)])
        cert = (certificate(subject,key).add_extension(x509.SubjectAlternativeName(alt),False)
                .add_extension(x509.ExtendedKeyUsage([eku]),False).sign(ca_key,None))
        save_cert(name,cert)
        save_key(name,key)
        if not server:
            signing_key = Ed25519PrivateKey.generate()
            save_key(name+'-signing',signing_key)
            config.append({'participant': name,
                'fingerprint': hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest(),
                'signing_public_key': base64.b64encode(signing_key.public_key().public_bytes_raw()).decode()})
    (output/'credentials.json').write_text(json.dumps(config,indent=2)+'\n')


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('output',type=Path)
    generate(p.parse_args().output)
