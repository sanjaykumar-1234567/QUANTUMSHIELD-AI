"""Hybrid Key Exchange & Protocol Simulation Lab.

Strictly distinguishes:
1. Actual cryptographic operations (X25519, ML-KEM-768 via liboqs, HKDF-SHA256).
2. Local hybrid KDF composition (not a wire-level standards-compliant TLS 1.3 handshake).
3. Protocol-level latency & MTU fragmentation simulation.
"""

from datetime import datetime, timezone
import hashlib
import math
import time
import uuid

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.benchmark.runner import _try_load_oqs

HKDF_INFO_LABEL = b"QUANTUMSHIELD-HYBRID-KEX-v1"


def _hkdf_combine(ikm: bytes, context: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=HKDF_INFO_LABEL + context,
    ).derive(ikm)


def run_hybrid_protocol_experiment(
    mode: str,
    simulated_rtt_ms: float = 25.0,
    cert_chain_bytes: int = 3200,
) -> dict[str, object]:
    """Execute key-exchange crypto + local HKDF composition + protocol overhead simulation."""
    if mode not in {"classical_x25519", "pqc_mlkem768", "hybrid_x25519_mlkem768"}:
        raise ValueError(f"Unsupported mode '{mode}'.")

    oqs_mod, oqs_err = _try_load_oqs()
    if mode in {"pqc_mlkem768", "hybrid_x25519_mlkem768"} and oqs_mod is None:
        return {
            "experiment_id": str(uuid.uuid4()),
            "mode": mode,
            "supported": False,
            "limitation_reason": f"ML-KEM-768 requires liboqs ({oqs_err}). Classical X25519 mode remains available.",
            "standards_notice": "Local hybrid key-combination experiment; not a wire-level TLS 1.3 handshake.",
            "stages": [],
        }

    t0 = time.perf_counter_ns()
    stages: list[dict[str, object]] = []
    pub_bytes = 0
    ct_bytes = 0
    shared_secret_verified = False
    tamper_rejected = False

    if mode == "classical_x25519":
        c_priv = x25519.X25519PrivateKey.generate()
        s_priv = x25519.X25519PrivateKey.generate()
        c_pub = c_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        s_pub = s_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        pub_bytes = len(c_pub)
        ct_bytes = len(s_pub)

        ss_client = _hkdf_combine(c_priv.exchange(s_priv.public_key()), c_pub + s_pub)
        ss_server = _hkdf_combine(s_priv.exchange(c_priv.public_key()), c_pub + s_pub)
        shared_secret_verified = ss_client == ss_server

        # Tamper test: flip 1 bit in peer public key
        tampered_pub = bytearray(s_pub)
        tampered_pub[0] ^= 0x01
        try:
            bad_ss = _hkdf_combine(
                c_priv.exchange(x25519.X25519PublicKey.from_public_bytes(bytes(tampered_pub))),
                c_pub + bytes(tampered_pub),
            )
            tamper_rejected = bad_ss != ss_client
        except Exception:
            tamper_rejected = True

        stages = [
            {"stage": "1. ClientKeyGen (X25519)", "origin": "actual_crypto", "output_bytes": len(c_pub), "status": "ok"},
            {"stage": "2. ServerKeyGen + ECDH", "origin": "actual_crypto", "output_bytes": len(s_pub), "status": "ok"},
            {"stage": "3. HKDF-SHA256 Derivation", "origin": "actual_crypto", "output_bytes": 32, "status": "verified" if shared_secret_verified else "failed"},
            {"stage": "4. Tamper Rejection Check", "origin": "actual_crypto", "output_bytes": 32, "status": "rejected" if tamper_rejected else "failed"},
        ]

    elif mode == "pqc_mlkem768":
        with oqs_mod.KeyEncapsulation("ML-KEM-768") as client_kem, oqs_mod.KeyEncapsulation("ML-KEM-768") as server_kem:  # type: ignore[union-attr]
            c_pub = client_kem.generate_keypair()
            ct, ss_server_raw = server_kem.encap_secret(c_pub)
            ss_client_raw = client_kem.decap_secret(ct)
            pub_bytes = len(c_pub)
            ct_bytes = len(ct)

            ss_client = _hkdf_combine(ss_client_raw, c_pub + ct)
            ss_server = _hkdf_combine(ss_server_raw, c_pub + ct)
            shared_secret_verified = ss_client == ss_server

            tampered_ct = bytearray(ct)
            tampered_ct[0] ^= 0x01
            bad_raw = client_kem.decap_secret(bytes(tampered_ct))
            bad_ss = _hkdf_combine(bad_raw, c_pub + bytes(tampered_ct))
            tamper_rejected = bad_ss != ss_client

        stages = [
            {"stage": "1. ClientKeyGen (ML-KEM-768)", "origin": "actual_crypto", "output_bytes": pub_bytes, "status": "ok"},
            {"stage": "2. ServerEncaps (ML-KEM-768)", "origin": "actual_crypto", "output_bytes": ct_bytes, "status": "ok"},
            {"stage": "3. ClientDecaps + HKDF-SHA256", "origin": "actual_crypto", "output_bytes": 32, "status": "verified" if shared_secret_verified else "failed"},
            {"stage": "4. Implicit Rejection Check", "origin": "actual_crypto", "output_bytes": 32, "status": "rejected" if tamper_rejected else "failed"},
        ]

    else:  # hybrid_x25519_mlkem768
        c_x_priv = x25519.X25519PrivateKey.generate()
        s_x_priv = x25519.X25519PrivateKey.generate()
        c_x_pub = c_x_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        s_x_pub = s_x_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

        with oqs_mod.KeyEncapsulation("ML-KEM-768") as client_kem, oqs_mod.KeyEncapsulation("ML-KEM-768") as server_kem:  # type: ignore[union-attr]
            c_pq_pub = client_kem.generate_keypair()
            pq_ct, pq_ss_server = server_kem.encap_secret(c_pq_pub)
            pq_ss_client = client_kem.decap_secret(pq_ct)

            pub_bytes = len(c_x_pub) + len(c_pq_pub)
            ct_bytes = len(s_x_pub) + len(pq_ct)

            x_ss_client = c_x_priv.exchange(s_x_priv.public_key())
            x_ss_server = s_x_priv.exchange(c_x_priv.public_key())

            transcript = c_x_pub + c_pq_pub + s_x_pub + pq_ct
            ss_client = _hkdf_combine(x_ss_client + pq_ss_client, transcript)
            ss_server = _hkdf_combine(x_ss_server + pq_ss_server, transcript)
            shared_secret_verified = ss_client == ss_server

            tampered_ct = bytearray(pq_ct)
            tampered_ct[0] ^= 0x01
            bad_pq_ss = client_kem.decap_secret(bytes(tampered_ct))
            bad_ss = _hkdf_combine(x_ss_client + bad_pq_ss, c_x_pub + c_pq_pub + s_x_pub + bytes(tampered_ct))
            tamper_rejected = bad_ss != ss_client

        stages = [
            {"stage": "1. Hybrid ClientKeyShare (X25519 + ML-KEM-768)", "origin": "actual_crypto", "output_bytes": pub_bytes, "status": "ok"},
            {"stage": "2. Hybrid ServerShare + Encaps", "origin": "actual_crypto", "output_bytes": ct_bytes, "status": "ok"},
            {"stage": "3. Domain-Separated HKDF-SHA256 Combiner", "origin": "hybrid_kdf_experiment", "output_bytes": 32, "status": "verified" if shared_secret_verified else "failed"},
            {"stage": "4. Ciphertext Tamper Rejection", "origin": "actual_crypto", "output_bytes": 32, "status": "rejected" if tamper_rejected else "failed"},
        ]

    crypto_latency_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 4)

    # Protocol-level simulation (explicitly labelled simulated)
    handshake_total_bytes = pub_bytes + ct_bytes + cert_chain_bytes + 256  # record/extension framing estimate
    tcp_segments = math.ceil(handshake_total_bytes / 1460)
    simulated_total_ms = round(crypto_latency_ms + simulated_rtt_ms + max(0, tcp_segments - 1) * 0.25, 4)

    stages.append(
        {
            "stage": f"5. Simulated TLS 1.3 Framing ({tcp_segments} TCP segments @ MTU 1500)",
            "origin": "protocol_simulation",
            "output_bytes": handshake_total_bytes,
            "status": f"~{simulated_total_ms} ms total",
        }
    )

    return {
        "experiment_id": str(uuid.uuid4()),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "mode": mode,
        "supported": True,
        "kdf_label": HKDF_INFO_LABEL.decode("ascii"),
        "shared_secret_verified": shared_secret_verified,
        "tamper_rejected": tamper_rejected,
        "shared_secret_sha256_prefix": hashlib.sha256(ss_client).hexdigest()[:16],
        "public_key_bytes": pub_bytes,
        "ciphertext_bytes": ct_bytes,
        "handshake_total_bytes": handshake_total_bytes,
        "tcp_segments_estimated": tcp_segments,
        "crypto_latency_ms": crypto_latency_ms,
        "simulated_rtt_ms": simulated_rtt_ms,
        "simulated_total_ms": simulated_total_ms,
        "standards_notice": (
            "Actual X25519/ML-KEM/HKDF crypto executed locally; hybrid combiner & RTT framing are "
            "experimental simulations and NOT a production TLS 1.3 wire-protocol handshake."
        ),
        "stages": stages,
    }


def compare_protocol_tradeoffs(
    *,
    mtu_bytes: int = 1500,
    simulated_rtt_ms: float = 25.0,
    cert_chain_bytes: int = 3200,
) -> dict[str, object]:
    """Compare classical, ML-KEM parameter sets, and hybrid KEX under configurable MTU & RTT."""
    mss = max(256, mtu_bytes - 40)
    oqs_mod, oqs_err = _try_load_oqs()
    profiles = [
        ("classical_x25519", "X25519", "classical"),
        ("pqc_mlkem512", "ML-KEM-512", "pqc"),
        ("pqc_mlkem768", "ML-KEM-768", "pqc"),
        ("pqc_mlkem1024", "ML-KEM-1024", "pqc"),
        ("hybrid_x25519_mlkem768", "X25519 + ML-KEM-768", "hybrid"),
    ]
    rows: list[dict[str, object]] = []

    for mode_id, label, kind in profiles:
        if mode_id in {"classical_x25519", "pqc_mlkem768", "hybrid_x25519_mlkem768"}:
            res = run_hybrid_protocol_experiment(
                mode=mode_id,
                simulated_rtt_ms=simulated_rtt_ms,
                cert_chain_bytes=cert_chain_bytes,
            )
            if res.get("supported"):
                total_b = int(res["handshake_total_bytes"])
                segs = math.ceil(total_b / mss)
                rows.append(
                    {
                        "mode": mode_id,
                        "label": label,
                        "kind": kind,
                        "supported": True,
                        "public_key_bytes": res["public_key_bytes"],
                        "ciphertext_bytes": res["ciphertext_bytes"],
                        "handshake_total_bytes": total_b,
                        "tcp_segments": segs,
                        "fragmented": segs > 1,
                        "crypto_latency_ms": res["crypto_latency_ms"],
                        "simulated_total_ms": round(float(res["crypto_latency_ms"]) + simulated_rtt_ms + max(0, segs - 1) * 0.25, 4),
                        "shared_secret_verified": res["shared_secret_verified"],
                    }
                )
            else:
                rows.append({"mode": mode_id, "label": label, "kind": kind, "supported": False, "limitation_reason": res.get("limitation_reason")})
        else:
            kem_name = label
            if oqs_mod is None:
                rows.append({"mode": mode_id, "label": label, "kind": kind, "supported": False, "limitation_reason": f"liboqs unavailable ({oqs_err})."})
                continue
            t0 = time.perf_counter_ns()
            with oqs_mod.KeyEncapsulation(kem_name) as c_kem, oqs_mod.KeyEncapsulation(kem_name) as s_kem:  # type: ignore[union-attr]
                pub = c_kem.generate_keypair()
                ct, ss_s = s_kem.encap_secret(pub)
                ss_c = c_kem.decap_secret(ct)
            lat_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 4)
            total_b = len(pub) + len(ct) + cert_chain_bytes + 256
            segs = math.ceil(total_b / mss)
            rows.append(
                {
                    "mode": mode_id,
                    "label": label,
                    "kind": kind,
                    "supported": True,
                    "public_key_bytes": len(pub),
                    "ciphertext_bytes": len(ct),
                    "handshake_total_bytes": total_b,
                    "tcp_segments": segs,
                    "fragmented": segs > 1,
                    "crypto_latency_ms": lat_ms,
                    "simulated_total_ms": round(lat_ms + simulated_rtt_ms + max(0, segs - 1) * 0.25, 4),
                    "shared_secret_verified": ss_c == ss_s,
                }
            )

    return {
        "mtu_bytes": mtu_bytes,
        "mss_bytes": mss,
        "simulated_rtt_ms": simulated_rtt_ms,
        "cert_chain_bytes": cert_chain_bytes,
        "simulation_notice": "Crypto timings & byte sizes are measured; RTT and TCP segment framing are simulated.",
        "comparisons": rows,
    }
