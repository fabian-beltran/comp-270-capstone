"""Generates a private CA plus server and client certificates for mutual TLS.

Run automatically on first launch. Private keys are written with 0600
permissions and are excluded from git by .gitignore.
"""
import datetime
import ipaddress

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

import config
from crypto_utils import _write_private_file

CA_CERT = config.CERT_DIR / "ca.crt"
CA_KEY = config.CERT_DIR / "ca.key"
SERVER_CERT = config.CERT_DIR / "server.crt"
SERVER_KEY = config.CERT_DIR / "server.key"
CLIENT_CERT = config.CERT_DIR / "client.crt"
CLIENT_KEY = config.CERT_DIR / "client.key"


def _name(common_name: str) -> x509.Name:
    return x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Secure PII Manager"),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])


def _save_key(path, key) -> None:
    _write_private_file(path, key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ))


def _save_cert(path, cert) -> None:
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def _issue(ca_cert, ca_key, common_name, usage, san=None):
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(common_name))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=True, key_cert_sign=False,
            crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                       critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
            ca_key.public_key()), critical=False)
    )
    if san:
        builder = builder.add_extension(x509.SubjectAlternativeName(san), critical=False)
    return key, builder.sign(ca_key, hashes.SHA256())


def ensure_certificates() -> None:
    files = (CA_CERT, SERVER_CERT, SERVER_KEY, CLIENT_CERT, CLIENT_KEY)
    if all(p.exists() for p in files):
        return
    config.CERT_DIR.mkdir(parents=True, exist_ok=True)

    ca_key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(_name("Secure PII Manager Local CA"))
        .issuer_name(_name("Secure PII Manager Local CA"))
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=730))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=True,
            crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
                       critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    server_key, server_cert = _issue(
        ca_cert, ca_key, config.DB_TLS_HOSTNAME, ExtendedKeyUsageOID.SERVER_AUTH,
        san=[x509.DNSName(config.DB_TLS_HOSTNAME),
             x509.IPAddress(ipaddress.ip_address(config.DB_HOST))])
    client_key, client_cert = _issue(
        ca_cert, ca_key, "pii-gui-client", ExtendedKeyUsageOID.CLIENT_AUTH)

    _save_key(CA_KEY, ca_key)
    _save_cert(CA_CERT, ca_cert)
    _save_key(SERVER_KEY, server_key)
    _save_cert(SERVER_CERT, server_cert)
    _save_key(CLIENT_KEY, client_key)
    _save_cert(CLIENT_CERT, client_cert)
