"""PROTOGUARD Cryptographic Key-Establishment Laboratory & Operation Benchmarking.

Distinguishes strictly between:
1. Actual cryptographic operations (X25519, ECDH-P256, ML-KEM via liboqs, HKDF-SHA256).
2. Domain-separated local hybrid key combination (not an IETF wire-level TLS 1.3 group).
3. Unsupported capabilities when liboqs is unavailable.
"""

from datetime import datetime, timezone
import json
import math
import platform
import sqlite3
import statistics
import time
import tracemalloc
import uuid

import cryptography
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.benchmark.runner import _try_load_oqs

PROTOGUARD_KDF_LABEL = b"QUANTUMSHIELD-PROTOGUARD-HYBRID-v1"

PROTOCOL_CATALOG: list[dict[str, object]] = [
    {
        "algorithm": "X25519",
        "kind": "classical",
        "standard_ref": "RFC 7748",
        "quantum_status": "vulnerable",
        "nist_category": None,
        "public_key_bytes": 32,
        "ciphertext_bytes": 32,
        "requires_oqs": False,
    },
    {
        "algorithm": "ECDH-P256",
        "kind": "classical",
        "standard_ref": "NIST SP 800-56A (secp256r1)",
        "quantum_status": "vulnerable",
        "nist_category": None,
        "public_key_bytes": 65,
        "ciphertext_bytes": 65,
        "requires_oqs": False,
    },
    {
        "algorithm": "ML-KEM-512",
        "kind": "pqc",
        "standard_ref": "NIST FIPS 203",
        "quantum_status": "quantum_safe",
        "nist_category": 1,
        "public_key_bytes": 800,
        "ciphertext_bytes": 768,
        "requires_oqs": True,
        "oqs_name": "ML-KEM-512",
    },
    {
        "algorithm": "ML-KEM-768",
        "kind": "pqc",
        "standard_ref": "NIST FIPS 203",
        "quantum_status": "quantum_safe",
        "nist_category": 3,
        "public_key_bytes": 1184,
        "ciphertext_bytes": 1088,
        "requires_oqs": True,
        "oqs_name": "ML-KEM-768",
    },
    {
        "algorithm": "ML-KEM-1024",
        "kind": "pqc",
        "standard_ref": "NIST FIPS 203",
        "quantum_status": "quantum_safe",
        "nist_category": 5,
        "public_key_bytes": 1568,
        "ciphertext_bytes": 1568,
        "requires_oqs": True,
        "oqs_name": "ML-KEM-1024",
    },
    {
        "algorithm": "X25519+ML-KEM-512",
        "kind": "hybrid",
        "standard_ref": "Custom HKDF Combiner (RFC 7748 + FIPS 203)",
        "quantum_status": "hybrid_pqc",
        "nist_category": 1,
        "public_key_bytes": 832,
        "ciphertext_bytes": 800,
        "requires_oqs": True,
        "oqs_name": "ML-KEM-512",
    },
    {
        "algorithm": "X25519+ML-KEM-768",
        "kind": "hybrid",
        "standard_ref": "Custom HKDF Combiner (RFC 7748 + FIPS 203)",
        "quantum_status": "hybrid_pqc",
        "nist_category": 3,
        "public_key_bytes": 1216,
        "ciphertext_bytes": 1120,
        "requires_oqs": True,
        "oqs_name": "ML-KEM-768",
    },
    {
        "algorithm": "X25519+ML-KEM-1024",
        "kind": "hybrid",
        "standard_ref": "Custom HKDF Combiner (RFC 7748 + FIPS 203)",
        "quantum_status": "hybrid_pqc",
        "nist_category": 5,
        "public_key_bytes": 1600,
        "ciphertext_bytes": 1600,
        "requires_oqs": True,
        "oqs_name": "ML-KEM-1024",
    },
]

CATALOG_BY_NAME = {item["algorithm"]: item for item in PROTOCOL_CATALOG}


def _hkdf_derive(ikm: bytes, transcript: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=PROTOGUARD_KDF_LABEL + transcript,
    ).derive(ikm)


def get_protocol_capabilities() -> dict[str, object]:
    """Return algorithm capability matrix distinguishing supported vs unavailable operations."""
    oqs_mod, oqs_err = _try_load_oqs()
    enabled_kems = set(oqs_mod.get_enabled_kem_mechanisms()) if oqs_mod is not None else set()
    oqs_version = getattr(oqs_mod, "oqs_version", lambda: None)() if oqs_mod is not None else None

    matrix = []
    for item in PROTOCOL_CATALOG:
        requires_oqs = bool(item["requires_oqs"])
        oqs_name = item.get("oqs_name")
        supported = True if not requires_oqs else (oqs_mod is not None and oqs_name in enabled_kems)
        matrix.append(
            {
                "algorithm": item["algorithm"],
                "kind": item["kind"],
                "standard_ref": item["standard_ref"],
                "quantum_status": item["quantum_status"],
                "nist_category": item["nist_category"],
                "public_key_bytes": item["public_key_bytes"],
                "ciphertext_bytes": item["ciphertext_bytes"],
                "supported": supported,
                "operations": (
                    ["keygen", "exchange", "kdf_derive", "tamper_check"]
                    if item["kind"] == "classical"
                    else ["keygen", "encaps", "decaps", "kdf_derive", "tamper_check"]
                ),
                "unavailable_reason": None if supported else f"Requires liboqs ({oqs_err or 'mechanism disabled'})",
            }
        )

    return {
        "liboqs_available": oqs_mod is not None,
        "liboqs_version": oqs_version,
        "cryptography_version": cryptography.__version__,
        "kdf_construction": PROTOGUARD_KDF_LABEL.decode("ascii"),
        "standards_disclaimer": (
            "Custom HKDF-SHA256 hybrid combiners are local research constructions, not IETF-standardized TLS 1.3 wire groups."
        ),
        "algorithms": matrix,
    }


def _run_single_kex(algorithm: str, oqs_mod: object | None) -> dict[str, object]:
    """Execute one full key-establishment cycle with component timing and tamper/malformed checks."""
    spec = CATALOG_BY_NAME[algorithm]
    timings_ms: dict[str, float] = {}

    if algorithm == "X25519":
        t0 = time.perf_counter_ns()
        c_priv = x25519.X25519PrivateKey.generate()
        s_priv = x25519.X25519PrivateKey.generate()
        c_pub = c_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        s_pub = s_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        timings_ms["keygen"] = (time.perf_counter_ns() - t0) / 1e6

        t1 = time.perf_counter_ns()
        raw_c = c_priv.exchange(s_priv.public_key())
        raw_s = s_priv.exchange(c_priv.public_key())
        timings_ms["exchange"] = (time.perf_counter_ns() - t1) / 1e6

        t2 = time.perf_counter_ns()
        ss_c = _hkdf_derive(raw_c, c_pub + s_pub)
        ss_s = _hkdf_derive(raw_s, c_pub + s_pub)
        timings_ms["kdf_derive"] = (time.perf_counter_ns() - t2) / 1e6

        verified = ss_c == ss_s
        tampered = bytearray(s_pub)
        tampered[0] ^= 0x01
        bad_ss = _hkdf_derive(
            c_priv.exchange(x25519.X25519PublicKey.from_public_bytes(bytes(tampered))),
            c_pub + bytes(tampered),
        )
        tamper_rejected = bad_ss != ss_c
        try:
            x25519.X25519PublicKey.from_public_bytes(b"short-invalid-key")
            malformed_rejected = False
        except Exception:
            malformed_rejected = True

        return {
            "public_key_bytes": len(c_pub),
            "ciphertext_bytes": len(s_pub),
            "timings_ms": {k: round(v, 4) for k, v in timings_ms.items()},
            "verified": verified,
            "tamper_rejected": tamper_rejected,
            "malformed_rejected": malformed_rejected,
        }

    if algorithm == "ECDH-P256":
        t0 = time.perf_counter_ns()
        c_priv = ec.generate_private_key(ec.SECP256R1())
        s_priv = ec.generate_private_key(ec.SECP256R1())
        c_pub = c_priv.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        s_pub = s_priv.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        timings_ms["keygen"] = (time.perf_counter_ns() - t0) / 1e6

        t1 = time.perf_counter_ns()
        raw_c = c_priv.exchange(ec.ECDH(), s_priv.public_key())
        raw_s = s_priv.exchange(ec.ECDH(), c_priv.public_key())
        timings_ms["exchange"] = (time.perf_counter_ns() - t1) / 1e6

        t2 = time.perf_counter_ns()
        ss_c = _hkdf_derive(raw_c, c_pub + s_pub)
        ss_s = _hkdf_derive(raw_s, c_pub + s_pub)
        timings_ms["kdf_derive"] = (time.perf_counter_ns() - t2) / 1e6

        verified = ss_c == ss_s
        tampered = bytearray(s_pub)
        tampered[-1] ^= 0x01
        try:
            bad_peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), bytes(tampered))
            bad_ss = _hkdf_derive(c_priv.exchange(ec.ECDH(), bad_peer), c_pub + bytes(tampered))
            tamper_rejected = bad_ss != ss_c
        except Exception:
            tamper_rejected = True

        try:
            ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04short")
            malformed_rejected = False
        except Exception:
            malformed_rejected = True

        return {
            "public_key_bytes": len(c_pub),
            "ciphertext_bytes": len(s_pub),
            "timings_ms": {k: round(v, 4) for k, v in timings_ms.items()},
            "verified": verified,
            "tamper_rejected": tamper_rejected,
            "malformed_rejected": malformed_rejected,
        }

    if spec["kind"] == "pqc":
        oqs_name = str(spec["oqs_name"])
        with oqs_mod.KeyEncapsulation(oqs_name) as ck, oqs_mod.KeyEncapsulation(oqs_name) as sk:  # type: ignore[union-attr]
            t0 = time.perf_counter_ns()
            c_pub = ck.generate_keypair()
            timings_ms["keygen"] = (time.perf_counter_ns() - t0) / 1e6

            t1 = time.perf_counter_ns()
            ct, ss_s_raw = sk.encap_secret(c_pub)
            timings_ms["encaps"] = (time.perf_counter_ns() - t1) / 1e6

            t2 = time.perf_counter_ns()
            ss_c_raw = ck.decap_secret(ct)
            timings_ms["decaps"] = (time.perf_counter_ns() - t2) / 1e6

            t3 = time.perf_counter_ns()
            ss_c = _hkdf_derive(ss_c_raw, c_pub + ct)
            ss_s = _hkdf_derive(ss_s_raw, c_pub + ct)
            timings_ms["kdf_derive"] = (time.perf_counter_ns() - t3) / 1e6

            verified = ss_c == ss_s
            tampered_ct = bytearray(ct)
            tampered_ct[0] ^= 0x01
            bad_raw = ck.decap_secret(bytes(tampered_ct))
            bad_ss = _hkdf_derive(bad_raw, c_pub + bytes(tampered_ct))
            tamper_rejected = bad_ss != ss_c
            try:
                ck.decap_secret(b"malformed")
                malformed_rejected = False
            except Exception:
                malformed_rejected = True

        return {
            "public_key_bytes": len(c_pub),
            "ciphertext_bytes": len(ct),
            "timings_ms": {k: round(v, 4) for k, v in timings_ms.items()},
            "verified": verified,
            "tamper_rejected": tamper_rejected,
            "malformed_rejected": malformed_rejected,
        }

    # Hybrid: X25519 + ML-KEM-*
    oqs_name = str(spec["oqs_name"])
    with oqs_mod.KeyEncapsulation(oqs_name) as ck, oqs_mod.KeyEncapsulation(oqs_name) as sk:  # type: ignore[union-attr]
        t0 = time.perf_counter_ns()
        c_x_priv = x25519.X25519PrivateKey.generate()
        s_x_priv = x25519.X25519PrivateKey.generate()
        c_x_pub = c_x_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        s_x_pub = s_x_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        c_pq_pub = ck.generate_keypair()
        timings_ms["keygen"] = (time.perf_counter_ns() - t0) / 1e6

        t1 = time.perf_counter_ns()
        pq_ct, pq_ss_s = sk.encap_secret(c_pq_pub)
        timings_ms["encaps"] = (time.perf_counter_ns() - t1) / 1e6

        t2 = time.perf_counter_ns()
        pq_ss_c = ck.decap_secret(pq_ct)
        x_ss_c = c_x_priv.exchange(s_x_priv.public_key())
        x_ss_s = s_x_priv.exchange(c_x_priv.public_key())
        timings_ms["decaps"] = (time.perf_counter_ns() - t2) / 1e6

        transcript = c_x_pub + c_pq_pub + s_x_pub + pq_ct
        t3 = time.perf_counter_ns()
        ss_c = _hkdf_derive(x_ss_c + pq_ss_c, transcript)
        ss_s = _hkdf_derive(x_ss_s + pq_ss_s, transcript)
        timings_ms["kdf_derive"] = (time.perf_counter_ns() - t3) / 1e6

        verified = (x_ss_c == x_ss_s) and (pq_ss_c == pq_ss_s) and (ss_c == ss_s)
        tampered_ct = bytearray(pq_ct)
        tampered_ct[0] ^= 0x01
        bad_pq = ck.decap_secret(bytes(tampered_ct))
        bad_ss = _hkdf_derive(x_ss_c + bad_pq, c_x_pub + c_pq_pub + s_x_pub + bytes(tampered_ct))
        tamper_rejected = bad_ss != ss_c
        try:
            ck.decap_secret(b"malformed")
            malformed_rejected = False
        except Exception:
            malformed_rejected = True

    return {
        "public_key_bytes": len(c_x_pub) + len(c_pq_pub),
        "ciphertext_bytes": len(s_x_pub) + len(pq_ct),
        "timings_ms": {k: round(v, 4) for k, v in timings_ms.items()},
        "verified": verified,
        "tamper_rejected": tamper_rejected,
        "malformed_rejected": malformed_rejected,
    }


def execute_protocol_kex(db: sqlite3.Connection, algorithm: str) -> dict[str, object]:
    """Execute live key-establishment verification and persist summary in protocol_experiments."""
    if algorithm not in CATALOG_BY_NAME:
        raise ValueError(f"Unsupported algorithm '{algorithm}'.")

    spec = CATALOG_BY_NAME[algorithm]
    oqs_mod, oqs_err = _try_load_oqs()
    oqs_version = getattr(oqs_mod, "oqs_version", lambda: None)() if oqs_mod is not None else None
    exp_id = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()

    if spec["requires_oqs"] and oqs_mod is None:
        return {
            "experiment_id": exp_id,
            "algorithm": algorithm,
            "kind": spec["kind"],
            "supported": False,
            "provenance": "unavailable_dependency",
            "limitation_reason": f"{algorithm} requires liboqs ({oqs_err}).",
            "created_at": now_iso,
        }

    run = _run_single_kex(algorithm, oqs_mod)
    total_crypto_ms = round(sum(run["timings_ms"].values()), 4)  # type: ignore[arg-type]
    res = {
        "experiment_id": exp_id,
        "algorithm": algorithm,
        "kind": spec["kind"],
        "standard_ref": spec["standard_ref"],
        "supported": True,
        "provenance": "actual_crypto_operation",
        "kdf_label": PROTOGUARD_KDF_LABEL.decode("ascii"),
        "library_versions": {
            "cryptography": cryptography.__version__,
            "liboqs": oqs_version,
        },
        "public_key_bytes": run["public_key_bytes"],
        "ciphertext_bytes": run["ciphertext_bytes"],
        "timings_ms": run["timings_ms"],
        "crypto_latency_ms": total_crypto_ms,
        "shared_secret_verified": run["verified"],
        "tamper_rejected": run["tamper_rejected"],
        "malformed_rejected": run["malformed_rejected"],
        "standards_notice": "Local cryptographic execution + HKDF-SHA256 derivation; not a wire-level TLS 1.3 handshake.",
        "created_at": now_iso,
    }

    db.execute(
        """
        INSERT INTO protocol_experiments (
            experiment_id, mode, kdf_label, shared_secret_verified, tamper_rejected,
            public_key_bytes, ciphertext_bytes, handshake_total_bytes,
            crypto_latency_ms, simulated_rtt_ms, simulated_total_ms, details_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            exp_id,
            algorithm,
            PROTOGUARD_KDF_LABEL.decode("ascii"),
            1 if run["verified"] else 0,
            1 if run["tamper_rejected"] else 0,
            run["public_key_bytes"],
            run["ciphertext_bytes"],
            int(run["public_key_bytes"]) + int(run["ciphertext_bytes"]),
            total_crypto_ms,
            0.0,
            total_crypto_ms,
            json.dumps(res),
            now_iso,
        ),
    )
    db.commit()
    return res


def benchmark_protocol_algorithm(
    db: sqlite3.Connection,
    *,
    algorithm: str,
    repetitions: int = 20,
    warmup: int = 3,
) -> dict[str, object]:
    """Measure operation-level timings independently and persist to protocol_benchmarks."""
    if algorithm not in CATALOG_BY_NAME:
        raise ValueError(f"Unsupported algorithm '{algorithm}'.")

    spec = CATALOG_BY_NAME[algorithm]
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
        return {
            "algorithm": algorithm,
            "supported": False,
            "limitation_reason": f"{algorithm} requires liboqs ({oqs_err}).",
            "environment": env_meta,
            "operations": [],
        }

    for _ in range(warmup):
        _run_single_kex(algorithm, oqs_mod)

    op_samples: dict[str, list[float]] = {}
    verified_all = True
    pub_bytes = 0
    ct_bytes = 0

    tracemalloc.start()
    for _ in range(repetitions):
        single = _run_single_kex(algorithm, oqs_mod)
        pub_bytes = int(single["public_key_bytes"])
        ct_bytes = int(single["ciphertext_bytes"])
        verified_all = verified_all and bool(single["verified"])
        for op, ms in single["timings_ms"].items():  # type: ignore[union-attr]
            op_samples.setdefault(op, []).append(float(ms))
    _, peak_mem_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    peak_mem_kb = round(peak_mem_bytes / 1024.0, 2)

    op_rows = []
    for op, samples in op_samples.items():
        sorted_s = sorted(samples)
        mean_ms = round(statistics.mean(sorted_s), 4)
        median_ms = round(statistics.median(sorted_s), 4)
        std_ms = round(statistics.pstdev(sorted_s), 4) if len(sorted_s) > 1 else 0.0
        p95_ms = round(sorted_s[min(len(sorted_s) - 1, math.ceil(0.95 * len(sorted_s)) - 1)], 4) if len(sorted_s) >= 20 else None
        p99_ms = round(sorted_s[min(len(sorted_s) - 1, math.ceil(0.99 * len(sorted_s)) - 1)], 4) if len(sorted_s) >= 20 else None
        ops_sec = round(1000.0 / mean_ms, 2) if mean_ms > 0 else None
        bench_id = str(uuid.uuid4())

        db.execute(
            """
            INSERT INTO protocol_benchmarks (
                bench_id, algorithm, operation, repetitions, warmup,
                median_ms, mean_ms, std_ms, p95_ms, p99_ms, ops_per_sec, peak_memory_kb,
                public_key_bytes, ciphertext_bytes, signature_bytes, verified, supported,
                environment_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                bench_id,
                algorithm,
                op,
                repetitions,
                warmup,
                median_ms,
                mean_ms,
                std_ms,
                p95_ms,
                p99_ms,
                ops_sec,
                peak_mem_kb,
                pub_bytes,
                ct_bytes,
                None,
                1 if verified_all else 0,
                1,
                json.dumps(env_meta),
                now_iso,
            ),
        )
        op_rows.append(
            {
                "bench_id": bench_id,
                "operation": op,
                "median_ms": median_ms,
                "mean_ms": mean_ms,
                "std_ms": std_ms,
                "p95_ms": p95_ms,
                "p99_ms": p99_ms,
                "ops_per_sec": ops_sec,
                "peak_memory_kb": peak_mem_kb,
                "verified": verified_all,
            }
        )
    db.commit()
    return {
        "algorithm": algorithm,
        "supported": True,
        "repetitions": repetitions,
        "warmup": warmup,
        "public_key_bytes": pub_bytes,
        "ciphertext_bytes": ct_bytes,
        "verified": verified_all,
        "environment": env_meta,
        "operations": op_rows,
        "created_at": now_iso,
    }
