"""Create a short-lived loopback certificate without changing OS trust."""
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path
import os

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def certificate(directory=None):
    directory = directory or Path(__file__).resolve().parents[1] / "data" / "tls"
    directory.mkdir(parents=True, exist_ok=True)
    cert_path, key_path = directory / "localhost.pem", directory / "localhost.key"
    if cert_path.exists() and key_path.exists():
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        if cert.not_valid_after_utc > datetime.now(timezone.utc) + timedelta(days=1):
            return
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SecureCare localhost")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"),
                           x509.IPAddress(ip_address("127.0.0.1"))]), critical=False)
            .sign(key, hashes.SHA256()))
    with open(key_path, "wb", opener=lambda p, f: os.open(p, f, 0o600)) as output:
        output.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def prepare_trusted(directory):
    """Issue one loopback server certificate. Keep the signing key only in memory."""
    directory.mkdir(parents=True, exist_ok=True)
    public_ca = directory / "localhost-ca.cer"
    cert_path = directory / "localhost.pem"
    key_path = directory / "localhost.key"
    if any(p.exists() for p in (public_ca, cert_path, key_path)):
        raise SystemExit("A TLS setup already exists. Follow the README renewal steps before issuing another certificate.")

    now = datetime.now(timezone.utc)
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SecureCare local development issuer")])
    signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def builder(public_key, subject):
        return (x509.CertificateBuilder().issuer_name(issuer).subject_name(subject)
                .public_key(public_key).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=90)))

    ca_id = x509.SubjectKeyIdentifier.from_public_key(signing_key.public_key())
    ca = (builder(signing_key.public_key(), issuer)
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
          .add_extension(ca_id, critical=False)
          .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
          .sign(signing_key, hashes.SHA256()))
    server_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    leaf = (builder(server_key.public_key(), server_name)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(True, False, True, False, False, False, False, False, False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(server_key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_id), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"),
                           x509.IPAddress(ip_address("127.0.0.1"))]), critical=False)
            .sign(signing_key, hashes.SHA256()))
    with open(key_path, "xb", opener=lambda p, f: os.open(p, f, 0o600)) as output:
        output.write(server_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption()))
    cert_path.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    public_ca.write_bytes(ca.public_bytes(serialization.Encoding.DER))
    print("Local public issuer:", public_ca)
    print("Issuer SHA-256:", ca.fingerprint(hashes.SHA256()).hex().upper())
    print("Expires:", ca.not_valid_after_utc.date())


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepare-trusted", action="store_true", help="prepare a Windows current-user TLS setup")
    if parser.parse_args().prepare_trusted:
        prepare_trusted(Path(os.environ["LOCALAPPDATA"]) / "SecureCare" / "tls")
    else:
        certificate()
