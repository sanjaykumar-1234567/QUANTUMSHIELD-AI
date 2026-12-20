"""PROTOGUARD Compatibility, AI Protocol Recommendation & Enterprise Integration."""

from datetime import datetime, timezone
import json
import sqlite3
import uuid

from app.enterprise.inventory import sync_inventory_from_existing_tables
from app.protocol.protoguard import CATALOG_BY_NAME, get_protocol_capabilities


def _is_protocol_dominated(cand: dict[str, object], other: dict[str, object]) -> bool:
    """True if `other` is <= on latency/size, >= on quantum/compatibility, and strictly better on >= 1."""
    le_all = (
        float(other["latency_ms"]) <= float(cand["latency_ms"])
        and int(other["message_bytes"]) <= int(cand["message_bytes"])
        and float(other["quantum_score"]) >= float(cand["quantum_score"])
        and float(other["compatibility_score"]) >= float(cand["compatibility_score"])
    )
    strict = (
        float(other["latency_ms"]) < float(cand["latency_ms"])
        or int(other["message_bytes"]) < int(cand["message_bytes"])
        or float(other["quantum_score"]) > float(cand["quantum_score"])
        or float(other["compatibility_score"]) > float(cand["compatibility_score"])
    )
    return le_all and strict


def assess_protocol_compatibility(
    db: sqlite3.Connection,
    *,
    algorithm: str,
    mtu_bytes: int = 1500,
    cert_algorithm: str = "ML-DSA-65",
    target_tls_stack: str = "openssl_3_x",
) -> dict[str, object]:
    """Evidence-based compatibility assessment; never claims real TLS interoperability without tests."""
    if algorithm not in CATALOG_BY_NAME:
        raise ValueError(f"Unsupported algorithm '{algorithm}'.")

    caps = get_protocol_capabilities()
    alg_cap = next(a for a in caps["algorithms"] if a["algorithm"] == algorithm)  # type: ignore[union-attr]
    spec = CATALOG_BY_NAME[algorithm]
    compat_id = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()

    blocking: list[str] = []
    warnings: list[str] = []
    prerequisites: list[str] = []

    if not alg_cap["supported"]:
        blocking.append(f"Backend lacks cryptographic support for {algorithm}: {alg_cap['unavailable_reason']}")

    if spec["kind"] == "classical":
        warnings.append(f"{algorithm} is quantum-vulnerable under Shor's algorithm; plan hybrid or PQC transition.")
    elif spec["kind"] == "hybrid":
        warnings.append(
            "Custom HKDF-SHA256 hybrid combiner is a research construction; verify peer IETF draft/RFC group alignment."
        )
        prerequisites.append("Ensure both client and server endpoints advertise matching hybrid key-share group.")

    pk_bytes = int(spec["public_key_bytes"])
    ct_bytes = int(spec["ciphertext_bytes"])
    if pk_bytes + ct_bytes > (mtu_bytes - 40):
        warnings.append(
            f"Key-exchange payload ({pk_bytes + ct_bytes}B) exceeds single-MTU MSS ({mtu_bytes - 40}B); fragmentation expected."
        )
    if "ML-DSA" in cert_algorithm or "SLH-DSA" in cert_algorithm:
        prerequisites.append(f"Verify trust store and X.509 parser support for {cert_algorithm} certificates.")

    status = "blocked" if blocking else ("warning" if warnings else "compatible")
    res = {
        "compat_id": compat_id,
        "algorithm": algorithm,
        "mtu_bytes": mtu_bytes,
        "cert_algorithm": cert_algorithm,
        "target_tls_stack": target_tls_stack,
        "status": status,
        "blocking_issues": blocking,
        "warnings": warnings,
        "prerequisites": prerequisites,
        "remediation": (
            blocking[0]
            if blocking
            else ("Deploy in hybrid mode with MTU >= 1500 and verified PQC certificate chain." if warnings else "Ready for controlled staging.")
        ),
        "confidence": "medium" if alg_cap["supported"] else "low",
        "disclaimer": "Compatibility assessment is rule- and capability-based; it is NOT a live wire-level TLS interoperability test.",
        "created_at": now_iso,
    }

    db.execute(
        """
        INSERT INTO protocol_compatibility (
            compat_id, algorithm, mtu_bytes, cert_algorithm, status, result_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (compat_id, algorithm, mtu_bytes, cert_algorithm, status, json.dumps(res), now_iso),
    )
    db.commit()
    return res


def recommend_protocol(
    db: sqlite3.Connection,
    *,
    weights: dict[str, float] | None = None,
) -> dict[str, object]:
    """Explainable multi-objective protocol recommendation from measured protocol benchmarks."""
    default_w = {"latency": 0.30, "message_size": 0.25, "quantum_safety": 0.35, "compatibility": 0.10}
    raw_w = {**default_w, **(weights or {})}
    total_w = sum(max(0.0, float(v)) for v in raw_w.values()) or 1.0
    norm_w = {k: round(max(0.0, float(v)) / total_w, 4) for k, v in raw_w.items()}

    bench_rows = db.execute(
        """
        SELECT algorithm, SUM(mean_ms) as total_ms, MAX(public_key_bytes) as pk, MAX(ciphertext_bytes) as ct
        FROM (
            SELECT algorithm, operation, mean_ms, public_key_bytes, ciphertext_bytes
            FROM protocol_benchmarks
            WHERE supported = 1 AND mean_ms IS NOT NULL
            GROUP BY algorithm, operation
            HAVING MAX(created_at)
        )
        GROUP BY algorithm
        """
    ).fetchall()

    rec_id = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()

    if len(bench_rows) < 2:
        res = {
            "rec_id": rec_id,
            "status": "insufficient_evidence",
            "recommended_algorithm": None,
            "weights": norm_w,
            "pareto_front": [],
            "candidates": [],
            "limitations": "At least 2 measured algorithms in protocol_benchmarks are required for Pareto comparison.",
            "created_at": now_iso,
        }
        db.execute(
            """
            INSERT INTO protocol_recommendations (rec_id, recommended_algorithm, weights_json, result_json, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (rec_id, None, json.dumps(norm_w), json.dumps(res), now_iso),
        )
        db.commit()
        return res

    candidates = []
    for r in bench_rows:
        alg = r["algorithm"]
        spec = CATALOG_BY_NAME.get(alg, {})
        kind = spec.get("kind", "classical")
        q_score = 100.0 if kind == "pqc" else (90.0 if kind == "hybrid" else 10.0)
        compat_score = 95.0 if kind == "classical" else (85.0 if kind == "hybrid" else 75.0)
        candidates.append(
            {
                "algorithm": alg,
                "kind": kind,
                "latency_ms": round(float(r["total_ms"]), 4),
                "message_bytes": int(r["pk"] or 0) + int(r["ct"] or 0),
                "quantum_score": q_score,
                "compatibility_score": compat_score,
                "evidence_origin": "measured_protocol_benchmark",
            }
        )

    for i, c in enumerate(candidates):
        c["is_pareto_optimal"] = not any(
            i != j and _is_protocol_dominated(c, candidates[j]) for j in range(len(candidates))
        )

    lat_vals = [c["latency_ms"] for c in candidates]
    sz_vals = [c["message_bytes"] for c in candidates]

    def _norm_min(val: float, vals: list[float]) -> float:
        lo, hi = min(vals), max(vals)
        return 1.0 if hi == lo else 1.0 - (val - lo) / (hi - lo)

    for c in candidates:
        score = (
            norm_w["latency"] * _norm_min(c["latency_ms"], lat_vals)
            + norm_w["message_size"] * _norm_min(float(c["message_bytes"]), sz_vals)
            + norm_w["quantum_safety"] * (c["quantum_score"] / 100.0)
            + norm_w["compatibility"] * (c["compatibility_score"] / 100.0)
        )
        c["weighted_score"] = round(score * 100.0, 2)

    candidates.sort(key=lambda x: float(x["weighted_score"]), reverse=True)
    winner = candidates[0]
    res = {
        "rec_id": rec_id,
        "status": "recommended",
        "recommended_algorithm": winner["algorithm"],
        "winner": winner,
        "weights": norm_w,
        "pareto_front": [c for c in candidates if c["is_pareto_optimal"]],
        "candidates": candidates,
        "limitations": "Weighted Pareto ranking uses measured local CPU benchmarks and static compatibility priors; not a production network guarantee.",
        "created_at": now_iso,
    }
    db.execute(
        """
        INSERT INTO protocol_recommendations (rec_id, recommended_algorithm, weights_json, result_json, created_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (rec_id, winner["algorithm"], json.dumps(norm_w), json.dumps(res), now_iso),
    )
    db.commit()
    return res


def integrate_enterprise_protocol(
    db: sqlite3.Connection,
    *,
    asset_id: str | None = None,
    protocol_ref_id: str | None = None,
    ref_type: str = "protocol_experiment",
    notes: str = "",
) -> dict[str, object]:
    """Identify protocol-relevant enterprise assets and optionally link a protocol experiment."""
    sync_inventory_from_existing_tables(db)
    now_iso = datetime.now(timezone.utc).isoformat()

    if asset_id and protocol_ref_id:
        asset_row = db.execute("SELECT asset_id FROM enterprise_assets WHERE asset_id = ?", (asset_id,)).fetchone()
        if asset_row is None:
            raise ValueError(f"Enterprise asset '{asset_id}' not found.")
        link_id = str(uuid.uuid4())
        db.execute(
            """
            INSERT INTO enterprise_protocol_links (link_id, asset_id, protocol_ref_id, ref_type, notes, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (link_id, asset_id, protocol_ref_id, ref_type, notes, now_iso),
        )
        db.commit()

    relevant = db.execute(
        """
        SELECT asset_id, asset_name, asset_category, algorithm, algorithm_family, evidence_provenance
        FROM enterprise_assets
        WHERE algorithm_family IN ('TLS', 'X25519', 'RSA', 'ECC')
           OR asset_category IN ('tls_config', 'protocol', 'certificate')
        ORDER BY discovered_at DESC LIMIT 100
        """
    ).fetchall()

    links = db.execute(
        "SELECT * FROM enterprise_protocol_links ORDER BY created_at DESC LIMIT 50"
    ).fetchall()

    return {
        "affected_assets_count": len(relevant),
        "affected_assets": [dict(r) for r in relevant],
        "links_count": len(links),
        "links": [dict(l) for l in links],
        "transition_guidance": (
            "Assets using X25519, TLS, RSA, or ECC key establishment should evaluate Hybrid X25519+ML-KEM-768 "
            "or ML-KEM-768 (FIPS 203) alongside ML-DSA (FIPS 204) certificate readiness."
        ),
    }
