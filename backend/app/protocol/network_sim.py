"""PROTOGUARD Handshake Simulation & Configurable Network Scenario Engine.

Every network profile and latency estimate is explicitly labelled `configurable_scenario` / `simulated`.
Mathematical payload sizes and non-double-counted wire framing overhead are separated cleanly.
"""

from datetime import datetime, timezone
import json
import math
import sqlite3
import uuid

from app.protocol.protoguard import CATALOG_BY_NAME, _run_single_kex
from app.benchmark.runner import _try_load_oqs

NETWORK_PROFILES: dict[str, dict[str, object]] = {
    "low_latency_dc": {
        "label": "Low-Latency Data Center",
        "rtt_ms": 1.0,
        "bandwidth_mbps": 10000.0,
        "mtu_bytes": 1500,
        "loss_rate": 0.0001,
        "provenance": "configurable_scenario",
    },
    "enterprise_lan": {
        "label": "Enterprise LAN",
        "rtt_ms": 5.0,
        "bandwidth_mbps": 1000.0,
        "mtu_bytes": 1500,
        "loss_rate": 0.0005,
        "provenance": "configurable_scenario",
    },
    "regional_network": {
        "label": "Regional Network",
        "rtt_ms": 25.0,
        "bandwidth_mbps": 200.0,
        "mtu_bytes": 1500,
        "loss_rate": 0.002,
        "provenance": "configurable_scenario",
    },
    "high_latency_wan": {
        "label": "High-Latency WAN",
        "rtt_ms": 120.0,
        "bandwidth_mbps": 50.0,
        "mtu_bytes": 1500,
        "loss_rate": 0.01,
        "provenance": "configurable_scenario",
    },
    "constrained_network": {
        "label": "Constrained Network (IoT/Edge)",
        "rtt_ms": 80.0,
        "bandwidth_mbps": 2.0,
        "mtu_bytes": 576,
        "loss_rate": 0.03,
        "provenance": "configurable_scenario",
    },
    "mobile_network": {
        "label": "Mobile Network (4G/5G)",
        "rtt_ms": 55.0,
        "bandwidth_mbps": 25.0,
        "mtu_bytes": 1380,
        "loss_rate": 0.015,
        "provenance": "configurable_scenario",
    },
}


def _lookup_crypto_ms(db: sqlite3.Connection, algorithm: str) -> tuple[float, str]:
    rows = db.execute(
        """
        SELECT SUM(mean_ms) as total_ms
        FROM (
            SELECT operation, mean_ms
            FROM protocol_benchmarks
            WHERE algorithm = ? AND supported = 1 AND mean_ms IS NOT NULL
            GROUP BY operation
            HAVING MAX(created_at)
        )
        """,
        (algorithm,),
    ).fetchone()
    if rows is not None and rows["total_ms"] is not None:
        return round(float(rows["total_ms"]), 4), "measured_protocol_benchmark"

    oqs_mod, _ = _try_load_oqs()
    spec = CATALOG_BY_NAME[algorithm]
    if not spec["requires_oqs"] or oqs_mod is not None:
        single = _run_single_kex(algorithm, oqs_mod)
        return round(sum(single["timings_ms"].values()), 4), "measured_live_execution"  # type: ignore[arg-type]
    return 0.0, "unavailable_crypto_backend"


def simulate_handshake(
    db: sqlite3.Connection,
    *,
    algorithm: str,
    profile_name: str = "regional_network",
    rtt_ms: float | None = None,
    bandwidth_mbps: float | None = None,
    mtu_bytes: int | None = None,
    loss_rate: float | None = None,
    cert_chain_bytes: int = 3200,
    signature_bytes: int = 0,
    exchanges: int = 1,
    persist: bool = True,
) -> dict[str, object]:
    """Calculate exact cryptographic payload bytes and model wire framing, fragmentation, and latency."""
    if algorithm not in CATALOG_BY_NAME:
        raise ValueError(f"Unsupported algorithm '{algorithm}'.")
    if profile_name not in NETWORK_PROFILES:
        raise ValueError(f"Unsupported network profile '{profile_name}'.")

    spec = CATALOG_BY_NAME[algorithm]
    prof = NETWORK_PROFILES[profile_name]
    eff_rtt = float(rtt_ms if rtt_ms is not None else prof["rtt_ms"])
    eff_bw = max(0.1, float(bandwidth_mbps if bandwidth_mbps is not None else prof["bandwidth_mbps"]))
    eff_mtu = max(300, int(mtu_bytes if mtu_bytes is not None else prof["mtu_bytes"]))
    eff_loss = min(0.5, max(0.0, float(loss_rate if loss_rate is not None else prof["loss_rate"])))

    pk_bytes = int(spec["public_key_bytes"])
    ct_bytes = int(spec["ciphertext_bytes"])
    crypto_payload_bytes = pk_bytes + ct_bytes + cert_chain_bytes + signature_bytes
    mss_bytes = max(256, eff_mtu - 40)
    packet_count = math.ceil(crypto_payload_bytes / mss_bytes)
    framing_overhead_bytes = packet_count * 45  # 40B IP/TCP + 5B TLS record header per segment
    wire_bytes = crypto_payload_bytes + framing_overhead_bytes
    fragmentation_count = max(0, packet_count - 1)

    crypto_ms, crypto_origin = _lookup_crypto_ms(db, algorithm)
    serialization_ms = round((wire_bytes * 8.0) / (eff_bw * 1_000_000.0) * 1000.0, 4)
    rtt_contribution_ms = round(eff_rtt * exchanges, 4)
    retransmission_ms = round(eff_loss * eff_rtt * packet_count, 4)
    total_modelled_ms = round(crypto_ms + rtt_contribution_ms + serialization_ms + retransmission_ms, 4)

    sim_id = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()
    params = {
        "profile_name": profile_name,
        "rtt_ms": eff_rtt,
        "bandwidth_mbps": eff_bw,
        "mtu_bytes": eff_mtu,
        "loss_rate": eff_loss,
        "cert_chain_bytes": cert_chain_bytes,
        "signature_bytes": signature_bytes,
        "exchanges": exchanges,
    }
    res = {
        "sim_id": sim_id,
        "algorithm": algorithm,
        "kind": spec["kind"],
        "profile_label": prof["label"],
        "provenance": {
            "payload_sizes": "mathematically_calculated",
            "crypto_latency": crypto_origin,
            "network_model": "simulated_configurable_scenario",
        },
        "sizes": {
            "public_key_bytes": pk_bytes,
            "ciphertext_bytes": ct_bytes,
            "cert_chain_bytes": cert_chain_bytes,
            "signature_bytes": signature_bytes,
            "crypto_payload_bytes": crypto_payload_bytes,
            "framing_overhead_bytes": framing_overhead_bytes,
            "wire_bytes": wire_bytes,
        },
        "transport_model": {
            "mss_bytes": mss_bytes,
            "packet_count": packet_count,
            "fragmentation_count": fragmentation_count,
        },
        "latency_breakdown_ms": {
            "crypto_latency_ms": crypto_ms,
            "rtt_contribution_ms": rtt_contribution_ms,
            "serialization_ms": serialization_ms,
            "retransmission_ms": retransmission_ms,
            "total_modelled_ms": total_modelled_ms,
        },
        "formulas": {
            "wire_bytes": "crypto_payload_bytes + (packet_count * 45)",
            "packet_count": "ceil(crypto_payload_bytes / max(256, mtu_bytes - 40))",
            "total_modelled_ms": "crypto_ms + (rtt_ms * exchanges) + serialization_ms + (loss_rate * rtt_ms * packet_count)",
        },
        "params": params,
        "disclaimer": "Packet counts and transmission times are mathematical network models, not packet captures.",
        "created_at": now_iso,
    }

    if persist:
        db.execute(
            """
            INSERT INTO protocol_simulations (
                sim_id, algorithm, profile_name, payload_bytes, wire_bytes,
                packet_count, fragmentation_count, crypto_latency_ms, simulated_total_ms,
                params_json, result_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                sim_id,
                algorithm,
                profile_name,
                crypto_payload_bytes,
                wire_bytes,
                packet_count,
                fragmentation_count,
                crypto_ms,
                total_modelled_ms,
                json.dumps(params),
                json.dumps(res),
                now_iso,
            ),
        )
        db.commit()
    return res


def compare_network_scenarios(
    db: sqlite3.Connection,
    *,
    profile_name: str = "regional_network",
    algorithms: list[str] | None = None,
    rtt_ms: float | None = None,
    bandwidth_mbps: float | None = None,
    mtu_bytes: int | None = None,
    loss_rate: float | None = None,
) -> dict[str, object]:
    """Compare Classical vs PQC vs Hybrid configurations under identical network conditions."""
    targets = algorithms or ["X25519", "ECDH-P256", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "X25519+ML-KEM-768"]
    results = [
        simulate_handshake(
            db,
            algorithm=alg,
            profile_name=profile_name,
            rtt_ms=rtt_ms,
            bandwidth_mbps=bandwidth_mbps,
            mtu_bytes=mtu_bytes,
            loss_rate=loss_rate,
            persist=False,
        )
        for alg in targets
    ]
    return {
        "profile_name": profile_name,
        "profile_label": NETWORK_PROFILES[profile_name]["label"],
        "comparisons": results,
    }
