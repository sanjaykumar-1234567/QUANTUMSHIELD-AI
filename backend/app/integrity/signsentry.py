"""SIGNSENTRY: Digital Integrity, Detached Signature Envelopes, Transparency Log & Trust Intelligence.

Security & Research Guarantees:
- Ephemeral in-memory signing keys only; private keys are NEVER persisted, logged, or returned.
- Path traversal and oversized payloads (max 5 MB) are rejected.
- Mathematical signature validity is strictly separated from real-world signer identity / certificate trust.
- Local append-only hash-chained transparency log is NOT RFC 6962/9162 and is not tamper-proof against an attacker with full DB + checkpoint write access.
"""

from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import PurePosixPath
import platform
import sqlite3
import statistics
import time
import tracemalloc
import uuid

import cryptography
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding as asym_padding, rsa

from app.benchmark.runner import SLH_DSA_OQS_MAP, _try_load_oqs
from app.enterprise.inventory import sync_inventory_from_existing_tables

MAX_ARTIFACT_BYTES = 5 * 1024 * 1024  # 5 MB safety limit
ENVELOPE_SCHEMA_VERSION = "signsentry.envelope.v1"

SIGNATURE_CATALOG: list[dict[str, object]] = [
    {"algorithm": "ML-DSA-44", "kind": "pqc", "standard_ref": "NIST FIPS 204", "nist_category": 2, "quantum_status": "quantum_safe", "requires_oqs": True, "oqs_name": "ML-DSA-44"},
    {"algorithm": "ML-DSA-65", "kind": "pqc", "standard_ref": "NIST FIPS 204", "nist_category": 3, "quantum_status": "quantum_safe", "requires_oqs": True, "oqs_name": "ML-DSA-65"},
    {"algorithm": "ML-DSA-87", "kind": "pqc", "standard_ref": "NIST FIPS 204", "nist_category": 5, "quantum_status": "quantum_safe", "requires_oqs": True, "oqs_name": "ML-DSA-87"},
    {"algorithm": "SLH-DSA-SHA2-128s", "kind": "pqc", "standard_ref": "NIST FIPS 205", "nist_category": 1, "quantum_status": "quantum_safe", "requires_oqs": True, "oqs_name": SLH_DSA_OQS_MAP.get("SLH-DSA-SHA2-128S", "SLH_DSA_PURE_SHA2_128S")},
    {"algorithm": "SLH-DSA-SHA2-128f", "kind": "pqc", "standard_ref": "NIST FIPS 205", "nist_category": 1, "quantum_status": "quantum_safe", "requires_oqs": True, "oqs_name": SLH_DSA_OQS_MAP.get("SLH-DSA-SHA2-128F", "SLH_DSA_PURE_SHA2_128F")},
    {"algorithm": "SLH-DSA-SHA2-192s", "kind": "pqc", "standard_ref": "NIST FIPS 205", "nist_category": 3, "quantum_status": "quantum_safe", "requires_oqs": True, "oqs_name": SLH_DSA_OQS_MAP.get("SLH-DSA-SHA2-192S", "SLH_DSA_PURE_SHA2_192S")},
    {"algorithm": "SLH-DSA-SHA2-192f", "kind": "pqc", "standard_ref": "NIST FIPS 205", "nist_category": 3, "quantum_status": "quantum_safe", "requires_oqs": True, "oqs_name": SLH_DSA_OQS_MAP.get("SLH-DSA-SHA2-192F", "SLH_DSA_PURE_SHA2_192F")},
    {"algorithm": "SLH-DSA-SHA2-256s", "kind": "pqc", "standard_ref": "NIST FIPS 205", "nist_category": 5, "quantum_status": "quantum_safe", "requires_oqs": True, "oqs_name": SLH_DSA_OQS_MAP.get("SLH-DSA-SHA2-256S", "SLH_DSA_PURE_SHA2_256S")},
    {"algorithm": "SLH-DSA-SHA2-256f", "kind": "pqc", "standard_ref": "NIST FIPS 205", "nist_category": 5, "quantum_status": "quantum_safe", "requires_oqs": True, "oqs_name": SLH_DSA_OQS_MAP.get("SLH-DSA-SHA2-256F", "SLH_DSA_PURE_SHA2_256F")},
    {"algorithm": "ECDSA-P256", "kind": "classical", "standard_ref": "FIPS 186-5 (secp256r1)", "nist_category": None, "quantum_status": "vulnerable", "requires_oqs": False},
    {"algorithm": "RSA-2048", "kind": "classical", "standard_ref": "PKCS#1 v2.2 / PSS", "nist_category": None, "quantum_status": "vulnerable", "requires_oqs": False},
    {"algorithm": "RSA-3072", "kind": "classical", "standard_ref": "PKCS#1 v2.2 / PSS", "nist_category": None, "quantum_status": "vulnerable", "requires_oqs": False},
]

SIG_CATALOG_MAP = {item["algorithm"]: item for item in SIGNATURE_CATALOG}


def validate_safe_filename(filename: str) -> str:
    clean = (filename or "").strip()
    if not clean or ".." in clean or "/" in clean or "\\" in clean or "\x00" in clean:
        raise ValueError(f"Unsafe or invalid filename '{filename}'. Path traversal characters are forbidden.")
    return PurePosixPath(clean).name


def validate_content_bytes(content: bytes) -> None:
    if len(content) > MAX_ARTIFACT_BYTES:
        raise ValueError(f"Artifact exceeds maximum allowed size ({MAX_ARTIFACT_BYTES} bytes).")


def compute_artifact_hashes(content: bytes) -> dict[str, object]:
    validate_content_bytes(content)
    return {
        "size_bytes": len(content),
        "sha256_hex": hashlib.sha256(content).hexdigest(),
        "sha3_256_hex": hashlib.sha3_256(content).hexdigest(),
        "provenance": "actual_hash_computation",
    }


def _canonical_signing_payload(
    *,
    artifact_digest: str,
    hash_algorithm: str,
    artifact_size: int,
    signature_algorithm: str,
) -> bytes:
    """Canonical representation bound by the cryptographic signature."""
    return json.dumps(
        {
            "schema": ENVELOPE_SCHEMA_VERSION,
            "artifact_digest": artifact_digest,
            "hash_algorithm": hash_algorithm,
            "artifact_size": artifact_size,
            "signature_algorithm": signature_algorithm,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def get_signature_capabilities() -> dict[str, object]:
    oqs_mod, oqs_err = _try_load_oqs()
    enabled_sigs = set(oqs_mod.get_enabled_sig_mechanisms()) if oqs_mod is not None else set()
    oqs_version = getattr(oqs_mod, "oqs_version", lambda: None)() if oqs_mod is not None else None

    items = []
    for spec in SIGNATURE_CATALOG:
        req_oqs = bool(spec["requires_oqs"])
        oqs_name = str(spec.get("oqs_name") or "")
        supported = True if not req_oqs else (oqs_mod is not None and oqs_name in enabled_sigs)
        items.append(
            {
                "algorithm": spec["algorithm"],
                "kind": spec["kind"],
                "standard_ref": spec["standard_ref"],
                "nist_category": spec["nist_category"],
                "quantum_status": spec["quantum_status"],
                "supported": supported,
                "unavailable_reason": None if supported else f"Requires liboqs ({oqs_err or 'mechanism disabled'})",
            }
        )
    return {
        "liboqs_available": oqs_mod is not None,
        "liboqs_version": oqs_version,
        "cryptography_version": cryptography.__version__,
        "envelope_schema": ENVELOPE_SCHEMA_VERSION,
        "key_policy": "Ephemeral in-memory signing keys only; private keys are never stored or returned.",
        "algorithms": items,
    }


def _sign_raw(algorithm: str, payload: bytes) -> tuple[bytes, bytes, float]:
    """Generate ephemeral keypair and sign `payload`. Returns (public_key_bytes, signature_bytes, sign_ms)."""
    spec = SIG_CATALOG_MAP[algorithm]
    if algorithm == "ECDSA-P256":
        priv = ec.generate_private_key(ec.SECP256R1())
        pub_bytes = priv.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        t0 = time.perf_counter_ns()
        sig = priv.sign(payload, ec.ECDSA(hashes.SHA256()))
        return pub_bytes, sig, round((time.perf_counter_ns() - t0) / 1e6, 4)

    if algorithm in {"RSA-2048", "RSA-3072"}:
        bits = 2048 if algorithm == "RSA-2048" else 3072
        priv = rsa.generate_private_key(public_exponent=65537, key_size=bits)
        pub_bytes = priv.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        pss = asym_padding.PSS(mgf=asym_padding.MGF1(hashes.SHA256()), salt_length=asym_padding.PSS.MAX_LENGTH)
        t0 = time.perf_counter_ns()
        sig = priv.sign(payload, pss, hashes.SHA256())
        return pub_bytes, sig, round((time.perf_counter_ns() - t0) / 1e6, 4)

    oqs_mod, oqs_err = _try_load_oqs()
    if oqs_mod is None:
        raise RuntimeError(f"{algorithm} requires liboqs ({oqs_err}).")
    oqs_name = str(spec["oqs_name"])
    with oqs_mod.Signature(oqs_name) as signer:
        pub_bytes = signer.generate_keypair()
        t0 = time.perf_counter_ns()
        sig = signer.sign(payload)
        return pub_bytes, sig, round((time.perf_counter_ns() - t0) / 1e6, 4)


def _verify_raw(algorithm: str, payload: bytes, sig: bytes, pub_bytes: bytes) -> tuple[bool, float]:
    """Verify `sig` over `payload` with `pub_bytes`. Returns (valid, verify_ms)."""
    spec = SIG_CATALOG_MAP[algorithm]
    t0 = time.perf_counter_ns()
    try:
        if algorithm == "ECDSA-P256":
            pub = serialization.load_der_public_key(pub_bytes)
            pub.verify(sig, payload, ec.ECDSA(hashes.SHA256()))  # type: ignore[union-attr]
            return True, round((time.perf_counter_ns() - t0) / 1e6, 4)
        if algorithm in {"RSA-2048", "RSA-3072"}:
            pub = serialization.load_der_public_key(pub_bytes)
            pss = asym_padding.PSS(mgf=asym_padding.MGF1(hashes.SHA256()), salt_length=asym_padding.PSS.MAX_LENGTH)
            pub.verify(sig, payload, pss, hashes.SHA256())  # type: ignore[union-attr]
            return True, round((time.perf_counter_ns() - t0) / 1e6, 4)

        oqs_mod, _ = _try_load_oqs()
        if oqs_mod is None:
            return False, round((time.perf_counter_ns() - t0) / 1e6, 4)
        oqs_name = str(spec["oqs_name"])
        with oqs_mod.Signature(oqs_name) as verifier:
            ok = bool(verifier.verify(payload, sig, pub_bytes))
            return ok, round((time.perf_counter_ns() - t0) / 1e6, 4)
    except Exception:
        return False, round((time.perf_counter_ns() - t0) / 1e6, 4)


def sign_detached_envelope(
    db: sqlite3.Connection,
    *,
    filename: str,
    content: bytes,
    algorithm: str = "ML-DSA-65",
    hash_algorithm: str = "SHA-256",
) -> dict[str, object]:
    """Create and persist a canonical detached signature envelope using an ephemeral key."""
    safe_name = validate_safe_filename(filename)
    validate_content_bytes(content)
    if algorithm not in SIG_CATALOG_MAP:
        raise ValueError(f"Unsupported signature algorithm '{algorithm}'.")
    if hash_algorithm.upper() not in {"SHA-256", "SHA3-256"}:
        raise ValueError(f"Unsupported hash_algorithm '{hash_algorithm}'.")

    digest = (
        hashlib.sha256(content).hexdigest()
        if hash_algorithm.upper() == "SHA-256"
        else hashlib.sha3_256(content).hexdigest()
    )
    canonical = _canonical_signing_payload(
        artifact_digest=digest,
        hash_algorithm=hash_algorithm.upper(),
        artifact_size=len(content),
        signature_algorithm=algorithm,
    )

    try:
        pub_bytes, sig_bytes, sign_ms = _sign_raw(algorithm, canonical)
    except RuntimeError as exc:
        return {
            "supported": False,
            "signature_algorithm": algorithm,
            "filename": safe_name,
            "limitation_reason": str(exc),
        }

    verified, verify_ms = _verify_raw(algorithm, canonical, sig_bytes, pub_bytes)
    pub_fp = hashlib.sha256(pub_bytes).hexdigest()
    envelope_id = str(uuid.uuid4())
    artifact_id = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()

    envelope = {
        "schema": ENVELOPE_SCHEMA_VERSION,
        "envelope_id": envelope_id,
        "artifact_id": artifact_id,
        "artifact_filename": safe_name,
        "artifact_size": len(content),
        "artifact_digest": digest,
        "hash_algorithm": hash_algorithm.upper(),
        "signature_algorithm": algorithm,
        "standard_ref": SIG_CATALOG_MAP[algorithm]["standard_ref"],
        "public_key_hex": pub_bytes.hex(),
        "public_key_fingerprint": pub_fp,
        "signature_hex": sig_bytes.hex(),
        "provenance": "actual_crypto_ephemeral_key",
        "key_notice": "Generated with an ephemeral in-memory key; signature proves key possession only, not real-world identity.",
        "created_at": now_iso,
    }

    db.execute(
        """
        INSERT INTO signsentry_envelopes (
            envelope_id, artifact_id, filename, artifact_size, artifact_digest,
            hash_algorithm, signature_algorithm, public_key_hex, public_key_fingerprint,
            signature_hex, envelope_json, verified, provenance, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            envelope_id,
            artifact_id,
            safe_name,
            len(content),
            digest,
            hash_algorithm.upper(),
            algorithm,
            pub_bytes.hex(),
            pub_fp,
            sig_bytes.hex(),
            json.dumps(envelope),
            1 if verified else 0,
            "actual_crypto_ephemeral_key",
            now_iso,
        ),
    )
    db.commit()
    return {
        "supported": True,
        "verified": verified,
        "sign_ms": sign_ms,
        "verify_ms": verify_ms,
        "public_key_bytes": len(pub_bytes),
        "signature_bytes": len(sig_bytes),
        "envelope": envelope,
    }


def verify_detached_envelope(
    *,
    content: bytes,
    envelope: dict[str, object],
) -> dict[str, object]:
    """Independently verify a detached signature envelope against supplied artifact bytes."""
    validate_content_bytes(content)
    alg = str(envelope.get("signature_algorithm") or "")
    hash_alg = str(envelope.get("hash_algorithm") or "SHA-256").upper()
    if alg not in SIG_CATALOG_MAP:
        raise ValueError(f"Unsupported signature algorithm '{alg}' in envelope.")

    expected_digest = str(envelope.get("artifact_digest") or "")
    actual_digest = (
        hashlib.sha256(content).hexdigest()
        if hash_alg == "SHA-256"
        else hashlib.sha3_256(content).hexdigest()
    )
    digest_matches = actual_digest == expected_digest and len(content) == int(envelope.get("artifact_size") or -1)

    try:
        pub_bytes = bytes.fromhex(str(envelope.get("public_key_hex") or ""))
        sig_bytes = bytes.fromhex(str(envelope.get("signature_hex") or ""))
    except ValueError:
        return {
            "valid": False,
            "digest_matches": digest_matches,
            "signature_valid": False,
            "reason": "Malformed hex encoding in public_key_hex or signature_hex.",
        }

    if not pub_bytes or not sig_bytes:
        return {
            "valid": False,
            "digest_matches": digest_matches,
            "signature_valid": False,
            "reason": "Missing public key or signature bytes.",
        }

    canonical = _canonical_signing_payload(
        artifact_digest=expected_digest,
        hash_algorithm=hash_alg,
        artifact_size=int(envelope.get("artifact_size") or 0),
        signature_algorithm=alg,
    )
    sig_valid, verify_ms = _verify_raw(alg, canonical, sig_bytes, pub_bytes)
    valid = digest_matches and sig_valid
    reason = (
        "Verified: artifact digest matches and cryptographic signature is valid."
        if valid
        else ("Artifact digest or size mismatch." if not digest_matches else "Cryptographic signature verification failed.")
    )
    return {
        "valid": valid,
        "digest_matches": digest_matches,
        "signature_valid": sig_valid,
        "verify_ms": verify_ms,
        "public_key_fingerprint": hashlib.sha256(pub_bytes).hexdigest(),
        "reason": reason,
        "trust_notice": "Cryptographic validity confirms integrity under the supplied public key only; check signer certificate for identity.",
    }


def batch_sign_artifacts(
    db: sqlite3.Connection,
    *,
    items: list[dict[str, str]],
    algorithm: str = "ML-DSA-65",
    hash_algorithm: str = "SHA-256",
) -> dict[str, object]:
    """Sign multiple artifacts and persist batch report."""
    t0 = time.perf_counter_ns()
    results = []
    valid = invalid = unsupported = failed = 0
    for item in items:
        try:
            res = sign_detached_envelope(
                db,
                filename=item.get("filename", "artifact.txt"),
                content=item.get("content_text", "").encode("utf-8"),
                algorithm=algorithm,
                hash_algorithm=hash_algorithm,
            )
            if not res.get("supported"):
                unsupported += 1
            elif res.get("verified"):
                valid += 1
            else:
                invalid += 1
            results.append(res)
        except Exception as exc:
            failed += 1
            results.append({"filename": item.get("filename"), "supported": False, "error": str(exc)})

    elapsed_ms = round((time.perf_counter_ns() - t0) / 1e6, 4)
    batch_id = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()
    db.execute(
        """
        INSERT INTO signsentry_batches (
            batch_id, operation, total_artifacts, valid_count, invalid_count,
            missing_count, unsupported_count, failed_count, processing_ms, results_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (batch_id, "batch_sign", len(items), valid, invalid, 0, unsupported, failed, elapsed_ms, json.dumps(results), now_iso),
    )
    db.commit()
    return {
        "batch_id": batch_id,
        "operation": "batch_sign",
        "total_artifacts": len(items),
        "valid_count": valid,
        "invalid_count": invalid,
        "missing_count": 0,
        "unsupported_count": unsupported,
        "failed_count": failed,
        "processing_ms": elapsed_ms,
        "results": results,
        "created_at": now_iso,
    }


def batch_verify_envelopes(
    db: sqlite3.Connection,
    *,
    items: list[dict[str, object]],
) -> dict[str, object]:
    """Verify multiple {filename, content_text?, envelope} pairs; report missing/invalid items explicitly."""
    t0 = time.perf_counter_ns()
    results = []
    valid = invalid = missing = failed = 0
    for item in items:
        if item.get("content_text") is None or item.get("envelope") is None:
            missing += 1
            results.append({"filename": item.get("filename"), "valid": False, "reason": "Missing artifact content or envelope."})
            continue
        try:
            ver = verify_detached_envelope(
                content=str(item["content_text"]).encode("utf-8"),
                envelope=item["envelope"],  # type: ignore[arg-type]
            )
            if ver["valid"]:
                valid += 1
            else:
                invalid += 1
            results.append({"filename": item.get("filename"), **ver})
        except Exception as exc:
            failed += 1
            results.append({"filename": item.get("filename"), "valid": False, "reason": str(exc)})

    elapsed_ms = round((time.perf_counter_ns() - t0) / 1e6, 4)
    batch_id = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()
    db.execute(
        """
        INSERT INTO signsentry_batches (
            batch_id, operation, total_artifacts, valid_count, invalid_count,
            missing_count, unsupported_count, failed_count, processing_ms, results_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (batch_id, "batch_verify", len(items), valid, invalid, missing, 0, failed, elapsed_ms, json.dumps(results), now_iso),
    )
    db.commit()
    return {
        "batch_id": batch_id,
        "operation": "batch_verify",
        "total_artifacts": len(items),
        "valid_count": valid,
        "invalid_count": invalid,
        "missing_count": missing,
        "unsupported_count": 0,
        "failed_count": failed,
        "processing_ms": elapsed_ms,
        "results": results,
        "created_at": now_iso,
    }


def append_transparency_entry(
    db: sqlite3.Connection,
    *,
    artifact_digest: str,
    envelope_digest: str,
    public_key_fingerprint: str,
    algorithm: str,
    merkle_root_ref: str | None = None,
) -> dict[str, object]:
    """Append an entry to the local hash-chained transparency log and emit a checkpoint."""
    last = db.execute(
        "SELECT record_hash FROM signsentry_transparency_log ORDER BY seq_id DESC LIMIT 1"
    ).fetchone()
    prev_hash = last["record_hash"] if last is not None else ("0" * 64)
    record_id = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()
    material = f"{prev_hash}|{record_id}|{artifact_digest}|{envelope_digest}|{public_key_fingerprint}|{algorithm}|{merkle_root_ref or ''}|{now_iso}"
    record_hash = hashlib.sha256(material.encode("utf-8")).hexdigest()

    db.execute(
        """
        INSERT INTO signsentry_transparency_log (
            record_id, artifact_digest, envelope_digest, public_key_fingerprint,
            algorithm, merkle_root_ref, prev_hash, record_hash, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (record_id, artifact_digest, envelope_digest, public_key_fingerprint, algorithm, merkle_root_ref, prev_hash, record_hash, now_iso),
    )
    log_len = db.execute("SELECT COUNT(*) FROM signsentry_transparency_log").fetchone()[0]
    ckpt_id = str(uuid.uuid4())
    db.execute(
        "INSERT INTO signsentry_checkpoints (checkpoint_id, log_length, tip_hash, created_at) VALUES (?, ?, ?, ?)",
        (ckpt_id, log_len, record_hash, now_iso),
    )
    db.commit()
    return {
        "record_id": record_id,
        "prev_hash": prev_hash,
        "record_hash": record_hash,
        "checkpoint_id": ckpt_id,
        "log_length": log_len,
        "limitations": "Local SQLite hash-chain only (not RFC 6962/9162); detects DB modification relative to external checkpoints.",
        "created_at": now_iso,
    }


def verify_transparency_log(db: sqlite3.Connection) -> dict[str, object]:
    """Verify hash-chain continuity and consistency against the latest checkpoint."""
    rows = db.execute("SELECT * FROM signsentry_transparency_log ORDER BY seq_id ASC").fetchall()
    ckpt = db.execute("SELECT * FROM signsentry_checkpoints ORDER BY created_at DESC LIMIT 1").fetchone()

    expected_prev = "0" * 64
    tampered_records: list[str] = []
    for r in rows:
        material = f"{r['prev_hash']}|{r['record_id']}|{r['artifact_digest']}|{r['envelope_digest']}|{r['public_key_fingerprint']}|{r['algorithm']}|{r['merkle_root_ref'] or ''}|{r['created_at']}"
        recomputed = hashlib.sha256(material.encode("utf-8")).hexdigest()
        if r["prev_hash"] != expected_prev or recomputed != r["record_hash"]:
            tampered_records.append(r["record_id"])
        expected_prev = r["record_hash"]

    ckpt_consistent = True
    if ckpt is not None:
        if len(rows) < int(ckpt["log_length"]) or (rows and rows[-1]["record_hash"] != ckpt["tip_hash"] and len(rows) == int(ckpt["log_length"])):
            ckpt_consistent = False

    return {
        "entry_count": len(rows),
        "chain_valid": len(tampered_records) == 0 and ckpt_consistent,
        "tampered_records": tampered_records,
        "checkpoint_consistent": ckpt_consistent,
        "latest_checkpoint": dict(ckpt) if ckpt is not None else None,
        "limitations": "Detects record edits/deletions against stored checkpoints; not tamper-proof if an attacker rewrites both DB and checkpoints.",
    }


def assess_signer_certificate_trust(
    db: sqlite3.Connection,
    *,
    public_key_fingerprint: str,
    signature_valid: bool = True,
) -> dict[str, object]:
    """Associate a signing public-key fingerprint with persisted certificates without inferring trust from self-signed certs."""
    certs = db.execute("SELECT * FROM certificates").fetchall()
    matched = None
    for c in certs:
        if c["sha256_fingerprint"].lower().startswith(public_key_fingerprint[:12].lower()):
            matched = dict(c)
            break

    if matched is None:
        return {
            "signature_valid": signature_valid,
            "public_key_matches_cert": False,
            "cert_valid_now": False,
            "cert_chain_validated": False,
            "signer_trusted_under_policy": False,
            "reason": "No persisted X.509 certificate matched this public-key fingerprint; signature proves key possession only.",
        }

    is_expired = bool(matched["is_expired"])
    is_self_signed = bool(matched["is_self_signed"])
    return {
        "signature_valid": signature_valid,
        "public_key_matches_cert": True,
        "cert_valid_now": not is_expired,
        "cert_chain_validated": False,
        "signer_trusted_under_policy": False if (is_expired or is_self_signed) else True,
        "certificate_summary": {
            "subject": matched["subject"],
            "issuer": matched["issuer"],
            "is_self_signed": is_self_signed,
            "is_expired": is_expired,
            "days_until_expiry": matched["days_until_expiry"],
        },
        "reason": "Self-signed or missing trust-anchor chain cannot establish trusted real-world identity.",
    }


def benchmark_signature_algorithm(
    db: sqlite3.Connection,
    *,
    algorithm: str,
    repetitions: int = 20,
    warmup: int = 3,
    message_bytes: int = 1024,
) -> dict[str, object]:
    """Measure keygen, sign, and verify separately and persist to signsentry_benchmarks."""
    if algorithm not in SIG_CATALOG_MAP:
        raise ValueError(f"Unsupported signature algorithm '{algorithm}'.")

    spec = SIG_CATALOG_MAP[algorithm]
    oqs_mod, oqs_err = _try_load_oqs()
    oqs_version = getattr(oqs_mod, "oqs_version", lambda: None)() if oqs_mod is not None else None
    now_iso = datetime.now(timezone.utc).isoformat()
    env_meta = {
        "python": platform.python_version(),
        "os": platform.platform(),
        "cryptography": cryptography.__version__,
        "liboqs": oqs_version,
        "provenance": "measured_local_cpu",
    }

    if spec["requires_oqs"] and oqs_mod is None:
        return {"algorithm": algorithm, "supported": False, "limitation_reason": f"{algorithm} requires liboqs ({oqs_err}).", "operations": []}

    msg = b"Q" * message_bytes
    for _ in range(warmup):
        pub_b, sig_b, _ = _sign_raw(algorithm, msg)
        _verify_raw(algorithm, msg, sig_b, pub_b)

    op_samples: dict[str, list[float]] = {"keygen": [], "sign": [], "verify": []}
    pub_len = sig_len = 0
    verified_all = True

    tracemalloc.start()
    for _ in range(repetitions):
        t_kg0 = time.perf_counter_ns()
        pub_b, sig_b, sign_ms = _sign_raw(algorithm, msg)
        total_kg_sign = (time.perf_counter_ns() - t_kg0) / 1e6
        keygen_ms = max(0.001, total_kg_sign - sign_ms)
        ok, verify_ms = _verify_raw(algorithm, msg, sig_b, pub_b)
        pub_len = len(pub_b)
        sig_len = len(sig_b)
        verified_all = verified_all and ok
        op_samples["keygen"].append(round(keygen_ms, 4))
        op_samples["sign"].append(sign_ms)
        op_samples["verify"].append(verify_ms)
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    peak_kb = round(peak_bytes / 1024.0, 2)

    ops_out = []
    for op, samples in op_samples.items():
        s = sorted(samples)
        mean_ms = round(statistics.mean(s), 4)
        med_ms = round(statistics.median(s), 4)
        std_ms = round(statistics.pstdev(s), 4) if len(s) > 1 else 0.0
        p95 = round(s[min(len(s) - 1, math.ceil(0.95 * len(s)) - 1)], 4) if len(s) >= 20 else None
        p99 = round(s[min(len(s) - 1, math.ceil(0.99 * len(s)) - 1)], 4) if len(s) >= 20 else None
        ops_sec = round(1000.0 / mean_ms, 2) if mean_ms > 0 else None
        bid = str(uuid.uuid4())
        db.execute(
            """
            INSERT INTO signsentry_benchmarks (
                bench_id, algorithm, operation, repetitions, warmup,
                median_ms, mean_ms, std_ms, p95_ms, p99_ms, ops_per_sec, peak_memory_kb,
                public_key_bytes, signature_bytes, verified, supported, environment_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (bid, algorithm, op, repetitions, warmup, med_ms, mean_ms, std_ms, p95, p99, ops_sec, peak_kb, pub_len, sig_len, 1 if verified_all else 0, 1, json.dumps(env_meta), now_iso),
        )
        ops_out.append({"bench_id": bid, "operation": op, "median_ms": med_ms, "mean_ms": mean_ms, "std_ms": std_ms, "p95_ms": p95, "p99_ms": p99, "ops_per_sec": ops_sec, "peak_memory_kb": peak_kb})
    db.commit()
    return {
        "algorithm": algorithm,
        "supported": True,
        "repetitions": repetitions,
        "warmup": warmup,
        "public_key_bytes": pub_len,
        "signature_bytes": sig_len,
        "verified": verified_all,
        "environment": env_meta,
        "operations": ops_out,
        "created_at": now_iso,
    }


def recommend_signature_algorithm(db: sqlite3.Connection, *, weights: dict[str, float] | None = None) -> dict[str, object]:
    """Pareto-front signature recommendation grounded strictly in measured signsentry_benchmarks."""
    rows = db.execute(
        """
        SELECT algorithm, SUM(mean_ms) as total_ms, MAX(signature_bytes) as sig_b, MAX(public_key_bytes) as pk_b
        FROM (
            SELECT algorithm, operation, mean_ms, signature_bytes, public_key_bytes
            FROM signsentry_benchmarks
            WHERE supported = 1 AND mean_ms IS NOT NULL
            GROUP BY algorithm, operation
            HAVING MAX(created_at)
        )
        GROUP BY algorithm
        """
    ).fetchall()
    if len(rows) < 2:
        return {
            "status": "insufficient_evidence",
            "recommended_algorithm": None,
            "candidates": [],
            "limitations": "At least 2 measured algorithms in signsentry_benchmarks are required before recommending.",
        }

    raw_w = {"latency": 0.35, "signature_size": 0.25, "quantum_safety": 0.40, **(weights or {})}
    tot = sum(max(0.0, float(v)) for v in raw_w.values()) or 1.0
    w = {k: round(max(0.0, float(v)) / tot, 4) for k, v in raw_w.items()}

    cands = []
    for r in rows:
        alg = r["algorithm"]
        spec = SIG_CATALOG_MAP.get(alg, {})
        q_score = 100.0 if spec.get("kind") == "pqc" else 10.0
        cands.append({
            "algorithm": alg,
            "standard_ref": spec.get("standard_ref", ""),
            "latency_ms": round(float(r["total_ms"]), 4),
            "signature_bytes": int(r["sig_b"] or 0),
            "public_key_bytes": int(r["pk_b"] or 0),
            "quantum_score": q_score,
            "evidence_origin": "measured_signsentry_benchmark",
        })

    def _dom(a: dict[str, object], b: dict[str, object]) -> bool:
        return (
            float(b["latency_ms"]) <= float(a["latency_ms"])
            and int(b["signature_bytes"]) <= int(a["signature_bytes"])
            and float(b["quantum_score"]) >= float(a["quantum_score"])
            and (
                float(b["latency_ms"]) < float(a["latency_ms"])
                or int(b["signature_bytes"]) < int(a["signature_bytes"])
                or float(b["quantum_score"]) > float(a["quantum_score"])
            )
        )

    lats = [c["latency_ms"] for c in cands]
    sigs = [c["signature_bytes"] for c in cands]
    for i, c in enumerate(cands):
        c["is_pareto_optimal"] = not any(i != j and _dom(c, cands[j]) for j in range(len(cands)))
        n_lat = 1.0 if max(lats) == min(lats) else 1.0 - (c["latency_ms"] - min(lats)) / (max(lats) - min(lats))
        n_sig = 1.0 if max(sigs) == min(sigs) else 1.0 - (c["signature_bytes"] - min(sigs)) / (max(sigs) - min(sigs))
        c["weighted_score"] = round((w["latency"] * n_lat + w["signature_size"] * n_sig + w["quantum_safety"] * (c["quantum_score"] / 100.0)) * 100.0, 2)

    cands.sort(key=lambda x: float(x["weighted_score"]), reverse=True)
    return {
        "status": "recommended",
        "recommended_algorithm": cands[0]["algorithm"],
        "weights": w,
        "pareto_front": [c for c in cands if c["is_pareto_optimal"]],
        "candidates": cands,
        "limitations": "Faster or smaller signatures are not automatically more secure; NIST FIPS 204/205 govern quantum safety.",
    }


def integrate_enterprise_integrity(
    db: sqlite3.Connection,
    *,
    asset_id: str | None = None,
    envelope_id: str | None = None,
    notes: str = "",
) -> dict[str, object]:
    sync_inventory_from_existing_tables(db)
    if asset_id and envelope_id:
        if db.execute("SELECT 1 FROM enterprise_assets WHERE asset_id = ?", (asset_id,)).fetchone() is None:
            raise ValueError(f"Enterprise asset '{asset_id}' not found.")
        db.execute(
            "INSERT INTO signsentry_enterprise_links (link_id, asset_id, envelope_id, notes, created_at) VALUES (?, ?, ?, ?, ?)",
            (str(uuid.uuid4()), asset_id, envelope_id, notes, datetime.now(timezone.utc).isoformat()),
        )
        db.commit()

    assets = db.execute(
        "SELECT asset_id, asset_name, asset_category, algorithm, algorithm_family FROM enterprise_assets WHERE algorithm_family IN ('RSA', 'ECC', 'ML-DSA', 'SLH-DSA') OR asset_category = 'certificate' LIMIT 100"
    ).fetchall()
    links = db.execute("SELECT * FROM signsentry_enterprise_links ORDER BY created_at DESC LIMIT 50").fetchall()
    return {
        "signing_assets_count": len(assets),
        "signing_assets": [dict(a) for a in assets],
        "links_count": len(links),
        "links": [dict(l) for l in links],
    }
