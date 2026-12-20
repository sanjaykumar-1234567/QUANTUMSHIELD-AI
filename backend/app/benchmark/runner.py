"""Reproducible cryptographic benchmark runner for classical and liboqs PQC primitives."""

from datetime import datetime, timezone
import os
import platform
import uuid

import cryptography
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding as asym_padding, rsa, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.benchmark.metrics import measure_operation
from app.benchmark.schemas import BenchmarkMeasurementResult, BenchmarkRunResponse


def _has_oqs_shared_lib() -> bool:
    """Check if liboqs shared library is present before importing oqs (avoids auto-clone/SystemExit)."""
    import ctypes.util
    from pathlib import Path

    if ctypes.util.find_library("oqs") or ctypes.util.find_library("liboqs"):
        return True
    oqs_dir = Path(os.environ.get("OQS_INSTALL_PATH", str(Path.home() / "_oqs")))
    for sub in ("bin/oqs.dll", "bin/liboqs.dll", "lib/liboqs.so", "lib64/liboqs.so", "lib/liboqs.dylib"):
        if (oqs_dir / sub).exists():
            return True
    return False


_OQS_CACHE: tuple[object | None, str | None] | None = None


def _try_load_oqs():
    """Safely attempt to import liboqs-python without crashing if C library is absent or blocked."""
    global _OQS_CACHE
    if _OQS_CACHE is not None:
        return _OQS_CACHE

    if not _has_oqs_shared_lib():
        _OQS_CACHE = (None, "oqs shared library (oqs.dll / liboqs.so) not found on host.")
        return _OQS_CACHE

    try:
        import oqs  # type: ignore

        _OQS_CACHE = (oqs, None)
    except (Exception, SystemExit) as exc:
        _OQS_CACHE = (None, f"{type(exc).__name__}: {exc}")
    return _OQS_CACHE


def get_pqc_capabilities() -> dict[str, object]:
    """Return live liboqs availability and enabled NIST PQC mechanisms."""
    oqs, err = _try_load_oqs()
    if oqs is None:
        return {
            "available": False,
            "liboqs_version": None,
            "error": err,
            "ml_kem": [],
            "ml_dsa": [],
            "slh_dsa": [],
        }

    kems = [k for k in oqs.get_enabled_kem_mechanisms() if k.startswith("ML-KEM")]
    sigs = list(oqs.get_enabled_sig_mechanisms())
    ml_dsa = [s for s in sigs if s.startswith("ML-DSA")]
    slh_dsa = [s for s in sigs if s.startswith("SLH_DSA") or s.startswith("SLH-DSA")]
    return {
        "available": True,
        "liboqs_version": str(oqs.oqs_version()),
        "error": None,
        "ml_kem": kems,
        "ml_dsa": ml_dsa,
        "slh_dsa": slh_dsa,
    }


def _runtime_environment(liboqs_version: str | None) -> dict[str, str]:
    env = {
        "python_version": platform.python_version(),
        "os": f"{platform.system()} {platform.release()}",
        "machine": platform.machine(),
        "cryptography_version": cryptography.__version__,
    }
    if liboqs_version:
        env["liboqs_version"] = liboqs_version
    return env


def _unsupported_pqc(
    algorithm: str,
    primitive_type: str,
    ops: list[str],
    reason: str,
) -> list[BenchmarkMeasurementResult]:
    return [
        BenchmarkMeasurementResult(
            algorithm=algorithm,
            primitive_type=primitive_type,  # type: ignore[arg-type]
            quantum_status="quantum_safe",
            operation=op,  # type: ignore[arg-type]
            supported=False,
            limitation_reason=reason,
        )
        for op in ops
    ]


def _benchmark_oqs_kem(
    oqs_mod,
    algorithm: str,
    repetitions: int,
    warmup_iterations: int,
) -> list[BenchmarkMeasurementResult]:
    enabled = set(oqs_mod.get_enabled_kem_mechanisms())
    if algorithm not in enabled:
        return _unsupported_pqc(
            algorithm,
            "kem_or_kex",
            ["keygen", "encaps", "decaps"],
            f"{algorithm} is not enabled in installed liboqs ({oqs_mod.oqs_version()}).",
        )

    def _keygen_once():
        with oqs_mod.KeyEncapsulation(algorithm) as kem:
            return kem.generate_keypair()

    keygen_stats = measure_operation(_keygen_once, repetitions, warmup_iterations)

    with oqs_mod.KeyEncapsulation(algorithm) as kem:
        pub = kem.generate_keypair()
        priv = kem.export_secret_key()
        ct, ss_enc = kem.encap_secret(pub)
        ss_dec = kem.decap_secret(ct)
        verified = ss_enc == ss_dec

        enc_stats = measure_operation(lambda: kem.encap_secret(pub), repetitions, warmup_iterations)
        dec_stats = measure_operation(lambda: kem.decap_secret(ct), repetitions, warmup_iterations)

    results: list[BenchmarkMeasurementResult] = []
    for op, st, ct_len, is_ver in [
        ("keygen", keygen_stats, None, None),
        ("encaps", enc_stats, len(ct), None),
        ("decaps", dec_stats, len(ct), verified),
    ]:
        results.append(
            BenchmarkMeasurementResult(
                algorithm=algorithm,
                primitive_type="kem_or_kex",
                quantum_status="quantum_safe",
                operation=op,  # type: ignore[arg-type]
                supported=True,
                mean_ms=st.mean_ms,
                median_ms=st.median_ms,
                std_ms=st.std_ms,
                min_ms=st.min_ms,
                max_ms=st.max_ms,
                ops_per_sec=st.ops_per_sec,
                peak_memory_kb=st.peak_memory_kb,
                process_rss_kb=st.process_rss_kb,
                verified=is_ver,
                public_key_bytes=len(pub),
                private_key_bytes=len(priv),
                ciphertext_bytes=ct_len,
            )
        )
    return results


SLH_DSA_OQS_MAP: dict[str, str] = {
    "SLH-DSA-SHA2-128S": "SLH_DSA_PURE_SHA2_128S",
    "SLH-DSA-SHA2-128F": "SLH_DSA_PURE_SHA2_128F",
    "SLH-DSA-SHA2-192S": "SLH_DSA_PURE_SHA2_192S",
    "SLH-DSA-SHA2-192F": "SLH_DSA_PURE_SHA2_192F",
    "SLH-DSA-SHA2-256S": "SLH_DSA_PURE_SHA2_256S",
    "SLH-DSA-SHA2-256F": "SLH_DSA_PURE_SHA2_256F",
    "SLH-DSA-SHAKE-128S": "SLH_DSA_PURE_SHAKE_128S",
    "SLH-DSA-SHAKE-128F": "SLH_DSA_PURE_SHAKE_128F",
    "SLH-DSA-SHAKE-192S": "SLH_DSA_PURE_SHAKE_192S",
    "SLH-DSA-SHAKE-192F": "SLH_DSA_PURE_SHAKE_192F",
    "SLH-DSA-SHAKE-256S": "SLH_DSA_PURE_SHAKE_256S",
    "SLH-DSA-SHAKE-256F": "SLH_DSA_PURE_SHAKE_256F",
}


def _benchmark_oqs_sig(
    oqs_mod,
    algorithm: str,
    repetitions: int,
    warmup_iterations: int,
    payload: bytes,
) -> list[BenchmarkMeasurementResult]:
    oqs_alg = SLH_DSA_OQS_MAP.get(algorithm.upper(), algorithm)
    enabled = set(oqs_mod.get_enabled_sig_mechanisms())
    if oqs_alg not in enabled:
        return _unsupported_pqc(
            algorithm,
            "signature",
            ["keygen", "sign", "verify"],
            f"{algorithm} is not enabled in installed liboqs ({oqs_mod.oqs_version()}).",
        )

    def _keygen_once():
        with oqs_mod.Signature(oqs_alg) as sig:
            return sig.generate_keypair()

    keygen_stats = measure_operation(_keygen_once, repetitions, warmup_iterations)

    with oqs_mod.Signature(oqs_alg) as sig:
        pub = sig.generate_keypair()
        priv = sig.export_secret_key()
        signature = sig.sign(payload)
        verified = bool(sig.verify(payload, signature, pub))

        sign_stats = measure_operation(lambda: sig.sign(payload), repetitions, warmup_iterations)
        verify_stats = measure_operation(
            lambda: sig.verify(payload, signature, pub),
            repetitions,
            warmup_iterations,
        )

    results: list[BenchmarkMeasurementResult] = []
    for op, st, sig_len, is_ver in [
        ("keygen", keygen_stats, None, None),
        ("sign", sign_stats, len(signature), None),
        ("verify", verify_stats, len(signature), verified),
    ]:
        results.append(
            BenchmarkMeasurementResult(
                algorithm=algorithm,
                primitive_type="signature",
                quantum_status="quantum_safe",
                operation=op,  # type: ignore[arg-type]
                supported=True,
                mean_ms=st.mean_ms,
                median_ms=st.median_ms,
                std_ms=st.std_ms,
                min_ms=st.min_ms,
                max_ms=st.max_ms,
                ops_per_sec=st.ops_per_sec,
                peak_memory_kb=st.peak_memory_kb,
                process_rss_kb=st.process_rss_kb,
                verified=is_ver,
                public_key_bytes=len(pub),
                private_key_bytes=len(priv),
                signature_bytes=sig_len,
            )
        )
    return results


def _benchmark_rsa(
    bits: int,
    repetitions: int,
    warmup_iterations: int,
    payload: bytes,
) -> list[BenchmarkMeasurementResult]:
    algo = f"RSA-{bits}"
    results: list[BenchmarkMeasurementResult] = []

    keygen_stats = measure_operation(
        lambda: rsa.generate_private_key(public_exponent=65537, key_size=bits),
        repetitions=max(3, min(repetitions, 15)) if bits >= 4096 else repetitions,
        warmup_iterations=min(warmup_iterations, 1),
    )
    priv = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    pub = priv.public_key()
    pub_bytes = len(
        pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
    priv_bytes = len(
        priv.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )

    pss = asym_padding.PSS(mgf=asym_padding.MGF1(hashes.SHA256()), salt_length=asym_padding.PSS.MAX_LENGTH)
    sig_sample = priv.sign(payload, pss, hashes.SHA256())

    sign_stats = measure_operation(
        lambda: priv.sign(payload, pss, hashes.SHA256()),
        repetitions,
        warmup_iterations,
    )
    verify_stats = measure_operation(
        lambda: pub.verify(sig_sample, payload, pss, hashes.SHA256()),
        repetitions,
        warmup_iterations,
    )

    for op, st, sig_len, is_ver in [
        ("keygen", keygen_stats, None, None),
        ("sign", sign_stats, len(sig_sample), None),
        ("verify", verify_stats, len(sig_sample), True),
    ]:
        results.append(
            BenchmarkMeasurementResult(
                algorithm=algo,
                primitive_type="signature",
                quantum_status="vulnerable",
                operation=op,  # type: ignore[arg-type]
                supported=True,
                mean_ms=st.mean_ms,
                median_ms=st.median_ms,
                std_ms=st.std_ms,
                min_ms=st.min_ms,
                max_ms=st.max_ms,
                ops_per_sec=st.ops_per_sec,
                peak_memory_kb=st.peak_memory_kb,
                process_rss_kb=st.process_rss_kb,
                verified=is_ver,
                public_key_bytes=pub_bytes,
                private_key_bytes=priv_bytes,
                signature_bytes=sig_len,
            )
        )
    return results


def _benchmark_ecdsa_p256(
    repetitions: int,
    warmup_iterations: int,
    payload: bytes,
) -> list[BenchmarkMeasurementResult]:
    algo = "ECDSA-P256"
    keygen_stats = measure_operation(
        lambda: ec.generate_private_key(ec.SECP256R1()),
        repetitions,
        warmup_iterations,
    )
    priv = ec.generate_private_key(ec.SECP256R1())
    pub = priv.public_key()
    pub_bytes = len(
        pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
    priv_bytes = len(
        priv.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    sig_sample = priv.sign(payload, ec.ECDSA(hashes.SHA256()))
    sign_stats = measure_operation(
        lambda: priv.sign(payload, ec.ECDSA(hashes.SHA256())),
        repetitions,
        warmup_iterations,
    )
    verify_stats = measure_operation(
        lambda: pub.verify(sig_sample, payload, ec.ECDSA(hashes.SHA256())),
        repetitions,
        warmup_iterations,
    )

    results: list[BenchmarkMeasurementResult] = []
    for op, st, sig_len, is_ver in [
        ("keygen", keygen_stats, None, None),
        ("sign", sign_stats, len(sig_sample), None),
        ("verify", verify_stats, len(sig_sample), True),
    ]:
        results.append(
            BenchmarkMeasurementResult(
                algorithm=algo,
                primitive_type="signature",
                quantum_status="vulnerable",
                operation=op,  # type: ignore[arg-type]
                supported=True,
                mean_ms=st.mean_ms,
                median_ms=st.median_ms,
                std_ms=st.std_ms,
                min_ms=st.min_ms,
                max_ms=st.max_ms,
                ops_per_sec=st.ops_per_sec,
                peak_memory_kb=st.peak_memory_kb,
                process_rss_kb=st.process_rss_kb,
                verified=is_ver,
                public_key_bytes=pub_bytes,
                private_key_bytes=priv_bytes,
                signature_bytes=sig_len,
            )
        )
    return results


def _benchmark_x25519(repetitions: int, warmup_iterations: int) -> list[BenchmarkMeasurementResult]:
    algo = "X25519"
    keygen_stats = measure_operation(
        lambda: x25519.X25519PrivateKey.generate(),
        repetitions,
        warmup_iterations,
    )
    priv_a = x25519.X25519PrivateKey.generate()
    priv_b = x25519.X25519PrivateKey.generate()
    pub_b = priv_b.public_key()
    pub_bytes = len(pub_b.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
    priv_bytes = len(
        priv_a.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
    )
    verified = priv_a.exchange(pub_b) == priv_b.exchange(priv_a.public_key())
    exchange_stats = measure_operation(lambda: priv_a.exchange(pub_b), repetitions, warmup_iterations)

    return [
        BenchmarkMeasurementResult(
            algorithm=algo,
            primitive_type="kem_or_kex",
            quantum_status="vulnerable",
            operation="keygen",
            supported=True,
            mean_ms=keygen_stats.mean_ms,
            median_ms=keygen_stats.median_ms,
            std_ms=keygen_stats.std_ms,
            min_ms=keygen_stats.min_ms,
            max_ms=keygen_stats.max_ms,
            ops_per_sec=keygen_stats.ops_per_sec,
            peak_memory_kb=keygen_stats.peak_memory_kb,
            process_rss_kb=keygen_stats.process_rss_kb,
            public_key_bytes=pub_bytes,
            private_key_bytes=priv_bytes,
        ),
        BenchmarkMeasurementResult(
            algorithm=algo,
            primitive_type="kem_or_kex",
            quantum_status="vulnerable",
            operation="shared_secret",
            supported=True,
            mean_ms=exchange_stats.mean_ms,
            median_ms=exchange_stats.median_ms,
            std_ms=exchange_stats.std_ms,
            min_ms=exchange_stats.min_ms,
            max_ms=exchange_stats.max_ms,
            ops_per_sec=exchange_stats.ops_per_sec,
            peak_memory_kb=exchange_stats.peak_memory_kb,
            process_rss_kb=exchange_stats.process_rss_kb,
            verified=verified,
            public_key_bytes=pub_bytes,
            private_key_bytes=priv_bytes,
        ),
    ]


def _benchmark_aes_gcm(
    key_bits: int,
    repetitions: int,
    warmup_iterations: int,
    payload: bytes,
) -> list[BenchmarkMeasurementResult]:
    algo = f"AES-{key_bits}-GCM"
    key = AESGCM.generate_key(bit_length=key_bits)
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    ct = aesgcm.encrypt(nonce, payload, None)
    verified = aesgcm.decrypt(nonce, ct, None) == payload

    enc_stats = measure_operation(
        lambda: aesgcm.encrypt(nonce, payload, None),
        repetitions,
        warmup_iterations,
    )
    dec_stats = measure_operation(
        lambda: aesgcm.decrypt(nonce, ct, None),
        repetitions,
        warmup_iterations,
    )
    q_status = "quantum_safe" if key_bits >= 256 else "grover_reduced"

    return [
        BenchmarkMeasurementResult(
            algorithm=algo,
            primitive_type="symmetric_aead",
            quantum_status=q_status,  # type: ignore[arg-type]
            operation="encrypt",
            supported=True,
            mean_ms=enc_stats.mean_ms,
            median_ms=enc_stats.median_ms,
            std_ms=enc_stats.std_ms,
            min_ms=enc_stats.min_ms,
            max_ms=enc_stats.max_ms,
            ops_per_sec=enc_stats.ops_per_sec,
            peak_memory_kb=enc_stats.peak_memory_kb,
            process_rss_kb=enc_stats.process_rss_kb,
            private_key_bytes=key_bits // 8,
            ciphertext_bytes=len(ct),
        ),
        BenchmarkMeasurementResult(
            algorithm=algo,
            primitive_type="symmetric_aead",
            quantum_status=q_status,  # type: ignore[arg-type]
            operation="decrypt",
            supported=True,
            mean_ms=dec_stats.mean_ms,
            median_ms=dec_stats.median_ms,
            std_ms=dec_stats.std_ms,
            min_ms=dec_stats.min_ms,
            max_ms=dec_stats.max_ms,
            ops_per_sec=dec_stats.ops_per_sec,
            peak_memory_kb=dec_stats.peak_memory_kb,
            process_rss_kb=dec_stats.process_rss_kb,
            verified=verified,
            private_key_bytes=key_bits // 8,
            ciphertext_bytes=len(ct),
        ),
    ]


def run_benchmark_suite(
    algorithms: list[str],
    repetitions: int = 10,
    warmup_iterations: int = 2,
    payload_bytes: int = 1024,
    notes: str | None = None,
) -> BenchmarkRunResponse:
    """Run real cryptographic benchmarks for classical and liboqs PQC algorithms."""
    payload = os.urandom(payload_bytes)
    oqs_mod, oqs_err = _try_load_oqs()
    liboqs_ver = str(oqs_mod.oqs_version()) if oqs_mod is not None else None
    measurements: list[BenchmarkMeasurementResult] = []

    for algo in algorithms:
        raw = algo.strip()
        key = raw.upper()
        if key == "RSA-2048":
            measurements.extend(_benchmark_rsa(2048, repetitions, warmup_iterations, payload))
        elif key == "RSA-3072":
            measurements.extend(_benchmark_rsa(3072, repetitions, warmup_iterations, payload))
        elif key == "RSA-4096":
            measurements.extend(_benchmark_rsa(4096, repetitions, warmup_iterations, payload))
        elif key == "ECDSA-P256":
            measurements.extend(_benchmark_ecdsa_p256(repetitions, warmup_iterations, payload))
        elif key == "X25519":
            measurements.extend(_benchmark_x25519(repetitions, warmup_iterations))
        elif key == "AES-128-GCM":
            measurements.extend(_benchmark_aes_gcm(128, repetitions, warmup_iterations, payload))
        elif key == "AES-256-GCM":
            measurements.extend(_benchmark_aes_gcm(256, repetitions, warmup_iterations, payload))
        elif key.startswith("ML-KEM"):
            if oqs_mod is None:
                measurements.extend(
                    _unsupported_pqc(
                        raw,
                        "kem_or_kex",
                        ["keygen", "encaps", "decaps"],
                        f"{raw} is not natively supported and liboqs is unavailable ({oqs_err}). Classical benchmarks remain operational.",
                    )
                )
            else:
                measurements.extend(_benchmark_oqs_kem(oqs_mod, raw, repetitions, warmup_iterations))
        elif key.startswith("ML-DSA") or key.startswith("SLH-DSA") or key.startswith("SLH_DSA"):
            if oqs_mod is None:
                measurements.extend(
                    _unsupported_pqc(
                        raw,
                        "signature",
                        ["keygen", "sign", "verify"],
                        f"{raw} is not natively supported and liboqs is unavailable ({oqs_err}). Classical benchmarks remain operational.",
                    )
                )
            else:
                measurements.extend(_benchmark_oqs_sig(oqs_mod, raw, repetitions, warmup_iterations, payload))
        else:
            measurements.append(
                BenchmarkMeasurementResult(
                    algorithm=raw,
                    primitive_type="pke",
                    quantum_status="vulnerable",
                    operation="keygen",
                    supported=False,
                    limitation_reason=f"Algorithm '{raw}' is not registered in the benchmark runner.",
                )
            )

    return BenchmarkRunResponse(
        run_id=str(uuid.uuid4()),
        created_at=datetime.now(timezone.utc),
        repetitions=repetitions,
        warmup_iterations=warmup_iterations,
        data_origin="measured",
        liboqs_version=liboqs_ver,
        environment=_runtime_environment(liboqs_ver),
        notes=notes,
        measurements=measurements,
    )
