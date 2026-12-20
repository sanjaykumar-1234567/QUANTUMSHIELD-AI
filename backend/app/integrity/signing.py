"""Quantum-safe & classical artifact signing, hashing, Merkle proof, and tamper detection.

Security:
- Generates ephemeral demonstration keys in memory only.
- Never persists, logs, or returns private signing keys.
"""

from datetime import datetime, timezone
import hashlib
import time
import uuid

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding as asym_padding, rsa

from app.benchmark.runner import SLH_DSA_OQS_MAP, _try_load_oqs
from app.integrity.merkle import build_merkle_tree


def _flip_first_byte(buf: bytes) -> bytes:
    if not buf:
        return b"\x01"
    return bytes([buf[0] ^ 0x01]) + buf[1:]


def sign_and_verify_artifact(
    filename: str,
    content: bytes,
    algorithm: str = "ML-DSA-65",
    run_tamper_test: bool = True,
) -> dict[str, object]:
    """Hash an artifact (SHA-256 + SHA3-256), build a Merkle tree, sign, verify, and test message & signature tampering."""
    sha256_hex = hashlib.sha256(content).hexdigest()
    sha3_256_hex = hashlib.sha3_256(content).hexdigest()
    merkle = build_merkle_tree(content)

    alg_upper = algorithm.strip().upper()
    tampered_content = _flip_first_byte(content)

    pub_hex = ""
    sig_hex = ""
    verified = False
    modified_message_rejected = False
    modified_signature_rejected = False
    sign_ms = 0.0
    verify_ms = 0.0

    if alg_upper in {"ECDSA-P256", "RSA-2048"}:
        if alg_upper == "ECDSA-P256":
            priv = ec.generate_private_key(ec.SECP256R1())
            pub = priv.public_key()
            pub_bytes = pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            t0 = time.perf_counter_ns()
            sig = priv.sign(content, ec.ECDSA(hashes.SHA256()))
            sign_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 4)

            t1 = time.perf_counter_ns()
            pub.verify(sig, content, ec.ECDSA(hashes.SHA256()))
            verify_ms = round((time.perf_counter_ns() - t1) / 1_000_000.0, 4)
            verified = True

            if run_tamper_test:
                try:
                    pub.verify(sig, tampered_content, ec.ECDSA(hashes.SHA256()))
                except Exception:
                    modified_message_rejected = True
                try:
                    pub.verify(_flip_first_byte(sig), content, ec.ECDSA(hashes.SHA256()))
                except Exception:
                    modified_signature_rejected = True
        else:
            priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            pub = priv.public_key()
            pub_bytes = pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            pss = asym_padding.PSS(mgf=asym_padding.MGF1(hashes.SHA256()), salt_length=asym_padding.PSS.MAX_LENGTH)

            t0 = time.perf_counter_ns()
            sig = priv.sign(content, pss, hashes.SHA256())
            sign_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 4)

            t1 = time.perf_counter_ns()
            pub.verify(sig, content, pss, hashes.SHA256())
            verify_ms = round((time.perf_counter_ns() - t1) / 1_000_000.0, 4)
            verified = True

            if run_tamper_test:
                try:
                    pub.verify(sig, tampered_content, pss, hashes.SHA256())
                except Exception:
                    modified_message_rejected = True
                try:
                    pub.verify(_flip_first_byte(sig), content, pss, hashes.SHA256())
                except Exception:
                    modified_signature_rejected = True

        pub_hex = pub_bytes.hex()
        sig_hex = sig.hex()

    else:
        oqs_mod, oqs_err = _try_load_oqs()
        if oqs_mod is None:
            return {
                "artifact_id": str(uuid.uuid4()),
                "filename": filename,
                "supported": False,
                "signature_algorithm": algorithm,
                "limitation_reason": f"{algorithm} requires liboqs ({oqs_err}). Classical ECDSA-P256 / RSA-2048 remain available.",
                "sha256_hex": sha256_hex,
                "sha3_256_hex": sha3_256_hex,
                "merkle": merkle,
            }

        oqs_alg = SLH_DSA_OQS_MAP.get(alg_upper, algorithm.strip())
        if oqs_alg not in set(oqs_mod.get_enabled_sig_mechanisms()):
            return {
                "artifact_id": str(uuid.uuid4()),
                "filename": filename,
                "supported": False,
                "signature_algorithm": algorithm,
                "limitation_reason": f"Algorithm '{algorithm}' ({oqs_alg}) is not enabled in liboqs.",
                "sha256_hex": sha256_hex,
                "sha3_256_hex": sha3_256_hex,
                "merkle": merkle,
            }

        with oqs_mod.Signature(oqs_alg) as signer:
            pub_bytes = signer.generate_keypair()
            t0 = time.perf_counter_ns()
            sig = signer.sign(content)
            sign_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 4)

            t1 = time.perf_counter_ns()
            verified = bool(signer.verify(content, sig, pub_bytes))
            verify_ms = round((time.perf_counter_ns() - t1) / 1_000_000.0, 4)

            if run_tamper_test:
                modified_message_rejected = not bool(signer.verify(tampered_content, sig, pub_bytes))
                modified_signature_rejected = not bool(signer.verify(content, _flip_first_byte(sig), pub_bytes))
        pub_hex = pub_bytes.hex()
        sig_hex = sig.hex()

    return {
        "artifact_id": str(uuid.uuid4()),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "filename": filename,
        "supported": True,
        "signature_algorithm": algorithm,
        "sha256_hex": sha256_hex,
        "sha3_256_hex": sha3_256_hex,
        "sign_ms": sign_ms,
        "verify_ms": verify_ms,
        "public_key_bytes": len(bytes.fromhex(pub_hex)),
        "signature_bytes": len(bytes.fromhex(sig_hex)),
        "public_key_hex": pub_hex[:128] + ("..." if len(pub_hex) > 128 else ""),
        "signature_hex": sig_hex[:128] + ("..." if len(sig_hex) > 128 else ""),
        "verified": verified,
        "tamper_tested": run_tamper_test,
        "modified_message_rejected": modified_message_rejected,
        "modified_signature_rejected": modified_signature_rejected,
        "tamper_rejected": modified_message_rejected and modified_signature_rejected,
        "merkle": merkle,
        "key_management_notice": (
            "Signed with an ephemeral in-memory demonstration keypair (private key never persisted or exposed). "
            "Not a production HSM/KMS solution."
        ),
    }
