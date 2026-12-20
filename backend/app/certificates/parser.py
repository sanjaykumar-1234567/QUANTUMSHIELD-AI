"""X.509 certificate parser and security analyzer (public certificates only; never private keys)."""

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, ed448, rsa
from cryptography.x509.oid import ExtensionOID


@dataclass
class ParsedCertificate:
    cert_id: str
    subject: str
    issuer: str
    serial_number: str
    not_before: str
    not_after: str
    signature_algorithm: str
    public_key_algorithm: str
    public_key_bits: int | None
    key_usage: list[str]
    ext_key_usage: list[str]
    san: list[str]
    is_self_signed: bool
    is_expired: bool
    days_until_expiry: int
    warnings: list[str]
    sha256_fingerprint: str


def _extract_public_key_info(pub_key) -> tuple[str, int | None]:
    if isinstance(pub_key, rsa.RSAPublicKey):
        return "RSA", pub_key.key_size
    if isinstance(pub_key, ec.EllipticCurvePublicKey):
        return f"ECDSA ({pub_key.curve.name})", pub_key.key_size
    if isinstance(pub_key, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(pub_key, ed448.Ed448PublicKey):
        return "Ed448", 448
    if isinstance(pub_key, dsa.DSAPublicKey):
        return "DSA", pub_key.key_size
    return type(pub_key).__name__, None


def parse_x509_bytes(raw: bytes) -> ParsedCertificate:
    """Parse PEM or DER X.509 certificate bytes. Refuses any input containing private key markers."""
    if b"PRIVATE KEY-----" in raw or b"OPENSSH PRIVATE KEY" in raw:
        raise ValueError("Refusing input: private key material detected and excluded.")

    if b"-----BEGIN CERTIFICATE-----" in raw:
        cert = x509.load_pem_x509_certificate(raw)
    else:
        cert = x509.load_der_x509_certificate(raw)

    now = datetime.now(timezone.utc)
    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    days_left = int((not_after - now).total_seconds() // 86400)
    is_expired = now > not_after

    subject = cert.subject.rfc4514_string()
    issuer = cert.issuer.rfc4514_string()
    is_self_signed = subject == issuer

    sig_alg = cert.signature_algorithm_oid._name or cert.signature_algorithm_oid.dotted_string
    pub_alg, pub_bits = _extract_public_key_info(cert.public_key())

    key_usage: list[str] = []
    try:
        ku = cert.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
        for attr in (
            "digital_signature",
            "content_commitment",
            "key_encipherment",
            "data_encipherment",
            "key_agreement",
            "key_cert_sign",
            "crl_sign",
        ):
            if getattr(ku, attr, False):
                key_usage.append(attr)
    except x509.ExtensionNotFound:
        pass

    ext_key_usage: list[str] = []
    try:
        eku = cert.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE).value
        ext_key_usage = [oid._name or oid.dotted_string for oid in eku]
    except x509.ExtensionNotFound:
        pass

    san: list[str] = []
    try:
        san_ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        san = [str(name.value) for name in san_ext]
    except x509.ExtensionNotFound:
        pass

    warnings: list[str] = []
    if is_expired:
        warnings.append("Certificate is expired.")
    elif days_left <= 30:
        warnings.append(f"Certificate expires soon ({days_left} days).")
    if is_self_signed:
        warnings.append("Certificate is self-signed.")
    if any(w in sig_alg.lower() for w in ("sha1", "md5")):
        warnings.append(f"Weak signature algorithm: {sig_alg}.")
    if pub_alg == "RSA" and pub_bits is not None and pub_bits < 2048:
        warnings.append(f"Weak RSA key size ({pub_bits} bits < 2048).")
    if pub_alg.startswith(("RSA", "ECDSA", "Ed25519", "Ed448", "DSA")):
        warnings.append(f"Classical public key ({pub_alg}) is vulnerable to Shor's algorithm.")

    fingerprint = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()

    return ParsedCertificate(
        cert_id=str(uuid.uuid4()),
        subject=subject,
        issuer=issuer,
        serial_number=hex(cert.serial_number),
        not_before=not_before.isoformat(),
        not_after=not_after.isoformat(),
        signature_algorithm=sig_alg,
        public_key_algorithm=pub_alg,
        public_key_bits=pub_bits,
        key_usage=key_usage,
        ext_key_usage=ext_key_usage,
        san=san,
        is_self_signed=is_self_signed,
        is_expired=is_expired,
        days_until_expiry=days_left,
        warnings=warnings,
        sha256_fingerprint=fingerprint,
    )
