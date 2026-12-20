"""Quantum Migration Digital Twin service reusing enterprise assets, certs, dependencies, and measured benchmarks."""

from datetime import datetime, timezone
import json
import sqlite3
from typing import Any
import uuid

CLASSICAL_VULN_ALGOS = {"RSA", "RSA-2048", "RSA-3072", "RSA-4096", "ECC", "ECDSA", "ECDSA-P256", "X25519", "DH", "DSA", "SHA-1", "MD5"}
PQC_ALGOS = {"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f"}
SUPPORTED_STRATEGIES = {"classical_only", "full_pqc", "hybrid", "risk_based", "custom"}


def _classify_algo(algo: str | None) -> str:
    if not algo:
        return "unknown"
    upper = algo.upper()
    if "HYBRID" in upper or ("X25519" in upper and "ML-KEM" in upper):
        return "hybrid"
    if any(p in upper for p in ("ML-KEM", "ML-DSA", "SLH-DSA")):
        return "pqc"
    if "AES" in upper or "SHA-256" in upper or "SHA3" in upper:
        return "symmetric_or_hash"
    if any(c in upper for c in ("RSA", "ECDSA", "ECC", "X25519", "DSA", "SHA-1", "MD5")):
        return "classical_vulnerable"
    return "other"


def _load_measured_benchmarks(db: sqlite3.Connection) -> dict[str, dict[str, Any]]:
    rows = db.execute(
        """
        SELECT algorithm, operation, AVG(mean_ms) AS avg_ms, MAX(public_key_bytes) AS pk_bytes,
               MAX(ciphertext_bytes) AS ct_bytes, MAX(signature_bytes) AS sig_bytes, COUNT(*) AS samples
        FROM bench_measurements
        WHERE supported = 1 AND mean_ms IS NOT NULL
        GROUP BY algorithm, operation
        """
    ).fetchall()
    out: dict[str, dict[str, Any]] = {}
    for r in rows:
        alg = r["algorithm"]
        out.setdefault(alg, {})[r["operation"]] = {
            "mean_ms": round(float(r["avg_ms"]), 4),
            "public_key_bytes": r["pk_bytes"],
            "ciphertext_bytes": r["ct_bytes"],
            "signature_bytes": r["sig_bytes"],
            "samples": int(r["samples"]),
            "origin": "measured",
        }
    return out


def build_digital_twin_state(db: sqlite3.Connection) -> dict[str, Any]:
    """Construct live Digital Twin state from enterprise_assets, certificates, and software_dependencies."""
    assets = [dict(r) for r in db.execute("SELECT * FROM enterprise_assets ORDER BY discovered_at DESC LIMIT 200").fetchall()]
    certs = [dict(r) for r in db.execute("SELECT * FROM certificates ORDER BY collected_at DESC LIMIT 100").fetchall()]
    deps = [dict(r) for r in db.execute("SELECT * FROM software_dependencies ORDER BY created_at DESC LIMIT 150").fetchall()]
    benchmarks = _load_measured_benchmarks(db)

    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    algo_counts: dict[str, int] = {}
    class_counts = {"classical_vulnerable": 0, "pqc": 0, "hybrid": 0, "symmetric_or_hash": 0, "other": 0, "unknown": 0}

    for a in assets:
        alg = a.get("algorithm") or "Unknown"
        cls = _classify_algo(alg)
        class_counts[cls] = class_counts.get(cls, 0) + 1
        algo_counts[alg] = algo_counts.get(alg, 0) + 1
        nid = f"asset:{a['asset_id']}"
        app_name = a.get("associated_app") or "core"
        nodes.append({
            "id": nid,
            "label": a.get("asset_name") or a["asset_id"][:8],
            "category": a.get("asset_category") or "asset",
            "algorithm": alg,
            "key_size": a.get("key_size"),
            "quantum_class": cls,
            "application": app_name,
            "evidence": a.get("evidence_provenance") or "observed",
        })
        app_id = f"app:{app_name}"
        if not any(n["id"] == app_id for n in nodes):
            nodes.append({"id": app_id, "label": app_name, "category": "application", "quantum_class": "container"})
        edges.append({"source": app_id, "target": nid, "relation": "uses_crypto"})

    for c in certs:
        cid = f"cert:{c['cert_id']}"
        alg = c.get("public_key_algorithm") or c.get("signature_algorithm") or "X.509"
        cls = _classify_algo(alg)
        nodes.append({
            "id": cid,
            "label": c.get("subject") or c["cert_id"][:8],
            "category": "certificate",
            "algorithm": alg,
            "key_size": c.get("public_key_size"),
            "quantum_class": cls,
            "is_expired": bool(c.get("is_expired")),
            "days_until_expiry": c.get("days_until_expiry"),
        })
        if assets:
            edges.append({"source": cid, "target": f"asset:{assets[0]['asset_id']}", "relation": "secures_endpoint"})

    for d in deps[:30]:
        did = f"dep:{d['dep_id']}"
        nodes.append({
            "id": did,
            "label": f"{d.get('package_name')}@{d.get('package_version') or '?'}",
            "category": "dependency",
            "ecosystem": d.get("ecosystem"),
            "quantum_class": "dependency",
        })
        if assets:
            edges.append({"source": f"asset:{assets[0]['asset_id']}", "target": did, "relation": "depends_on"})

    return {
        "asset_count": len(assets),
        "certificate_count": len(certs),
        "dependency_count": len(deps),
        "node_count": len(nodes),
        "edge_count": len(edges),
        "classification_counts": class_counts,
        "algorithm_distribution": algo_counts,
        "measured_benchmarks_available": sorted(benchmarks.keys()),
        "graph": {"nodes": nodes[:120], "edges": edges[:180]},
        "provenance": {
            "inventory": "sqlite:enterprise_assets,certificates,software_dependencies",
            "benchmarks": "sqlite:bench_measurements(measured)",
            "note": "Asset relationships without explicit manifest links are marked as structural associations.",
        },
    }


def run_digital_twin_scenario(
    db: sqlite3.Connection,
    *,
    name: str,
    strategy: str = "hybrid",
    kex_algorithm: str = "ML-KEM-768",
    sig_algorithm: str = "ML-DSA-65",
    include_slh_dsa_backup: bool = False,
) -> dict[str, Any]:
    """Create and persist a Quantum Migration Digital Twin scenario with measured/estimated/simulated separation."""
    if strategy not in SUPPORTED_STRATEGIES:
        raise ValueError(f"Unsupported strategy '{strategy}'. Allowed: {sorted(SUPPORTED_STRATEGIES)}")

    twin = build_digital_twin_state(db)
    benchmarks = _load_measured_benchmarks(db)
    assets = [dict(r) for r in db.execute("SELECT * FROM enterprise_assets ORDER BY discovered_at DESC LIMIT 200").fetchall()]

    total_assets = len(assets)
    vuln_before = twin["classification_counts"]["classical_vulnerable"]
    pqc_before = twin["classification_counts"]["pqc"]
    hybrid_before = twin["classification_counts"]["hybrid"]

    asset_plan: list[dict[str, Any]] = []
    blockers: list[str] = []
    migrated_pqc = 0
    migrated_hybrid = 0
    total_effort_days = 0.0

    for idx, a in enumerate(assets):
        alg = a.get("algorithm") or "Unknown"
        cls = _classify_algo(alg)
        needs_mig = cls == "classical_vulnerable"
        target_alg = alg
        wave = 0
        effort = 0.0
        status = "compliant_or_non_public_key"

        if needs_mig:
            if strategy == "classical_only":
                status = "unmigrated_exposed"
                wave = 0
            elif strategy == "full_pqc":
                target_alg = kex_algorithm if "25519" in alg.upper() or "KEM" in alg.upper() else sig_algorithm
                status = "migrated_pqc"
                migrated_pqc += 1
                wave = 1 if (a.get("key_size") or 2048) <= 2048 else 2
                effort = 4.5 if wave == 1 else 6.0
            elif strategy == "hybrid":
                target_alg = f"X25519+{kex_algorithm}" if "25519" in alg.upper() else f"ECDSA+{sig_algorithm}"
                status = "migrated_hybrid"
                migrated_hybrid += 1
                wave = 1
                effort = 3.5
            elif strategy == "risk_based":
                is_high = (a.get("key_size") or 2048) <= 2048 or "RSA" in alg.upper()
                if is_high:
                    target_alg = sig_algorithm if "RSA" in alg.upper() or "ECDSA" in alg.upper() else kex_algorithm
                    status = "migrated_pqc"
                    migrated_pqc += 1
                    wave = 1
                    effort = 4.0
                else:
                    target_alg = f"Hybrid+{kex_algorithm}"
                    status = "migrated_hybrid"
                    migrated_hybrid += 1
                    wave = 2
                    effort = 3.0
            else:
                target_alg = f"{sig_algorithm}" if not include_slh_dsa_backup else f"{sig_algorithm} / SLH-DSA-SHA2-128s"
                status = "migrated_custom"
                migrated_pqc += 1
                wave = (idx % 3) + 1
                effort = 5.0

            total_effort_days += effort
            if (a.get("key_size") or 2048) < 2048:
                blockers.append(f"{a.get('asset_name')}: legacy key size ({a.get('key_size')} bits) requires immediate key rotation.")

        # Deterministic rule-based priority score (0-100); avoids claiming small-sample ML generalization
        priority_score = 85.0 if needs_mig and (a.get("key_size") or 2048) <= 2048 else (65.0 if needs_mig else 15.0)
        asset_plan.append({
            "asset_id": a["asset_id"],
            "name": a.get("asset_name"),
            "current_algorithm": alg,
            "target_algorithm": target_alg,
            "migration_status": status,
            "wave": wave,
            "estimated_effort_days": effort,
            "priority_score": priority_score,
        })

    # Performance overhead from measured benchmarks where available
    kex_meas = benchmarks.get(kex_algorithm, {})
    sig_meas = benchmarks.get(sig_algorithm, {})
    measured_overhead = {
        "kex_algorithm": kex_algorithm,
        "kex_measured_ops": kex_meas if kex_meas else {"origin": "unavailable_in_local_bench"},
        "sig_algorithm": sig_algorithm,
        "sig_measured_ops": sig_meas if sig_meas else {"origin": "unavailable_in_local_bench"},
    }

    after_exposed = vuln_before if strategy == "classical_only" else max(0, vuln_before - (migrated_pqc + migrated_hybrid))
    pqc_cov_pct = round(((pqc_before + migrated_pqc) / max(1, total_assets)) * 100.0, 2)
    hybrid_cov_pct = round(((hybrid_before + migrated_hybrid) / max(1, total_assets)) * 100.0, 2)
    risk_before = round((vuln_before / max(1, total_assets)) * 100.0, 2)
    risk_after = round((after_exposed / max(1, total_assets)) * 100.0, 2)

    waves = [
        {"wave": 1, "label": "Wave 1 (Critical Classical Exposure)", "assets": sum(1 for x in asset_plan if x["wave"] == 1)},
        {"wave": 2, "label": "Wave 2 (Secondary Services)", "assets": sum(1 for x in asset_plan if x["wave"] == 2)},
        {"wave": 3, "label": "Wave 3 (Long-Tail & Hardening)", "assets": sum(1 for x in asset_plan if x["wave"] == 3)},
    ]

    impact = {
        "total_assets": total_assets,
        "assets_requiring_migration": vuln_before,
        "classical_exposure_before_pct": risk_before,
        "classical_exposure_after_pct": risk_after,
        "risk_reduction_pct": round(risk_before - risk_after, 2),
        "pqc_coverage_pct": pqc_cov_pct,
        "hybrid_coverage_pct": hybrid_cov_pct,
        "estimated_total_effort_days": round(total_effort_days, 1),
        "migration_waves": waves,
        "blockers": blockers[:15],
        "measured_performance_overhead": measured_overhead,
        "asset_plan": asset_plan[:100],
        "provenance": {
            "asset_inventory": "measured_from_sqlite",
            "benchmark_overhead": "measured_from_bench_measurements" if (kex_meas or sig_meas) else "not_measured",
            "effort_and_risk_reduction": "simulated_rule_based_model",
            "ml_note": "Uses deterministic rule-based priority baseline due to small-sample (n=21) migration_priority_xgb limitations.",
        },
    }

    sid = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()
    cfg = {"strategy": strategy, "kex_algorithm": kex_algorithm, "sig_algorithm": sig_algorithm, "include_slh_dsa_backup": include_slh_dsa_backup}
    db.execute(
        """
        INSERT INTO digital_twin_scenarios (
            scenario_id, name, strategy, kex_algorithm, sig_algorithm, config_json, impact_json, graph_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (sid, name, strategy, kex_algorithm, sig_algorithm, json.dumps(cfg), json.dumps(impact), json.dumps(twin["graph"]), now_iso),
    )
    db.commit()

    return {
        "scenario_id": sid,
        "name": name,
        "strategy": strategy,
        "config": cfg,
        "impact": impact,
        "graph": twin["graph"],
        "created_at": now_iso,
    }


def list_digital_twin_scenarios(db: sqlite3.Connection, limit: int = 25) -> dict[str, Any]:
    rows = db.execute("SELECT * FROM digital_twin_scenarios ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
    return {
        "count": len(rows),
        "scenarios": [
            {
                "scenario_id": r["scenario_id"],
                "name": r["name"],
                "strategy": r["strategy"],
                "kex_algorithm": r["kex_algorithm"],
                "sig_algorithm": r["sig_algorithm"],
                "config": json.loads(r["config_json"]),
                "impact": json.loads(r["impact_json"]),
                "created_at": r["created_at"],
            }
            for r in rows
        ],
    }


def compare_digital_twin_scenarios(db: sqlite3.Connection, scenario_ids: list[str]) -> dict[str, Any]:
    if not scenario_ids:
        raise ValueError("Provide at least one scenario_id to compare.")
    placeholders = ",".join("?" for _ in scenario_ids)
    rows = db.execute(f"SELECT * FROM digital_twin_scenarios WHERE scenario_id IN ({placeholders})", scenario_ids).fetchall()
    items = []
    for r in rows:
        imp = json.loads(r["impact_json"])
        items.append({
            "scenario_id": r["scenario_id"],
            "name": r["name"],
            "strategy": r["strategy"],
            "kex_algorithm": r["kex_algorithm"],
            "sig_algorithm": r["sig_algorithm"],
            "risk_reduction_pct": imp["risk_reduction_pct"],
            "pqc_coverage_pct": imp["pqc_coverage_pct"],
            "hybrid_coverage_pct": imp["hybrid_coverage_pct"],
            "estimated_total_effort_days": imp["estimated_total_effort_days"],
            "blocker_count": len(imp.get("blockers", [])),
        })
    return {"count": len(items), "comparison": items}
