"""Enterprise Crypto-Agility Assessment Engine connected to discovery, certs, graph, and benchmarks."""

from datetime import datetime, timezone
import json
import sqlite3
import uuid

from app.enterprise.inventory import sync_inventory_from_existing_tables
from app.enterprise.policy import evaluate_policy
from app.graph.engine import build_trust_graph


def assess_crypto_agility(db: sqlite3.Connection) -> dict[str, object]:
    """Compute an explainable crypto-agility assessment from actual SQLite inventory records."""
    sync_inventory_from_existing_tables(db)
    ent_assets = db.execute("SELECT * FROM enterprise_assets").fetchall()
    assets = db.execute("SELECT * FROM crypto_assets").fetchall()
    certs = db.execute("SELECT * FROM certificates").fetchall()
    deps = db.execute("SELECT * FROM software_dependencies").fetchall()
    vulns = db.execute("SELECT * FROM vulnerability_findings").fetchall()
    bench_runs = db.execute("SELECT COUNT(*) FROM bench_runs").fetchone()[0]
    mig_sims = db.execute("SELECT COUNT(*) FROM migration_scenarios").fetchone()[0]

    total_inventory = max(len(ent_assets), len(assets) + len(certs) + len(deps))
    assessment_id = str(uuid.uuid4())
    created_at = datetime.now(timezone.utc).isoformat()

    if total_inventory == 0:
        result = {
            "assessment_id": assessment_id,
            "inventory_coverage": 0,
            "readiness_score": None,
            "confidence_level": "insufficient_data",
            "dimensions": {
                "inventory_coverage": 0.0,
                "inventory_completeness": 0.0,
                "pqc_adoption_readiness": None,
                "pqc_readiness": None,
                "algorithm_agility": None,
                "dependency_complexity": None,
                "certificate_health": None,
                "migration_progress": min(100.0, (bench_runs > 0) * 50.0 + (mig_sims > 0) * 50.0),
                "migration_preparedness": min(100.0, (bench_runs > 0) * 50.0 + (mig_sims > 0) * 50.0),
                "policy_compliance": None,
            },
            "findings_summary": {
                "quantum_vulnerable_assets": 0,
                "outdated_weak_configs": 0,
                "expiring_or_expired_certs": 0,
                "supply_chain_vulns": len(vulns),
                "policy_violations": 0,
                "bottlenecks": [],
            },
            "remediations": [
                "Run Asset Discovery (/api/v1/enterprise/scan) or import X.509 certificates (/api/v1/enterprise/import-certs) to populate inventory before scoring readiness."
            ],
            "methodology": "Empty inventory returns readiness_score=null; discovered assets are never equated with full enterprise coverage.",
            "limitations": "Readiness score is omitted (null) when enterprise inventory is empty to avoid misleading scores.",
            "created_at": created_at,
        }
        db.execute(
            """
            INSERT INTO agility_assessments (
                assessment_id, inventory_coverage, readiness_score, confidence_level, result_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (assessment_id, 0, None, "insufficient_data", json.dumps(result), created_at),
        )
        db.commit()
        return result

    graph_res = build_trust_graph(db)
    metrics = graph_res["metrics"]  # type: ignore[assignment]
    bottlenecks = metrics.get("migration_bottlenecks", [])
    policy_eval = evaluate_policy(db)
    policy_score = float(policy_eval["compliance_ratio"]) if policy_eval["compliance_ratio"] is not None else 50.0

    q_vuln_assets = sum(
        1 for a in ent_assets if a["algorithm_family"] in {"RSA", "ECC", "X25519"}
    )
    weak_assets = sum(1 for a in ent_assets if a["algorithm_family"] == "Weak-Legacy")
    expiring_certs = sum(1 for c in certs if bool(c["is_expired"]) or int(c["days_until_expiry"]) <= 30)

    pqc_ready_ratio = (
        1.0 - (q_vuln_assets / max(1, len(ent_assets))) if ent_assets else (0.2 if certs else 0.5)
    )
    cert_health_score = (
        round((1.0 - expiring_certs / len(certs)) * 100.0, 1) if certs else 50.0
    )
    agility_score = round(max(10.0, 100.0 - weak_assets * 15.0 - len(bottlenecks) * 10.0), 1)
    dep_complexity_score = round(max(10.0, 100.0 - len(vulns) * 2.0 - len(bottlenecks) * 8.0), 1)
    mig_progress_score = min(100.0, (bench_runs > 0) * 40.0 + (mig_sims > 0) * 40.0 + (len(certs) > 0) * 20.0)
    cov_score = round(min(100.0, total_inventory * 5.0), 1)

    readiness = round(
        0.15 * cov_score
        + 0.25 * (pqc_ready_ratio * 100.0)
        + 0.15 * agility_score
        + 0.15 * cert_health_score
        + 0.10 * dep_complexity_score
        + 0.10 * mig_progress_score
        + 0.10 * policy_score,
        2,
    )
    confidence = "high" if total_inventory >= 20 else ("medium" if total_inventory >= 5 else "low")

    remediations: list[str] = []
    if weak_assets > 0:
        remediations.append(f"Immediately remediate {weak_assets} weak/legacy cryptographic configurations (MD5/SHA-1/Legacy TLS).")
    if expiring_certs > 0:
        remediations.append(f"Renew or rotate {expiring_certs} expired/expiring X.509 certificates.")
    if q_vuln_assets > 0:
        remediations.append(f"Plan ML-KEM / ML-DSA migration for {q_vuln_assets} quantum-vulnerable classical assets.")
    if bottlenecks:
        remediations.append(f"Address {len(bottlenecks)} high-in-degree migration bottlenecks identified by NetworkX centrality.")
    if policy_eval["violation_count"]:
        remediations.append(f"Resolve {policy_eval['violation_count']} active crypto-agility policy findings under '{policy_eval['policy_name']}'.")

    result = {
        "assessment_id": assessment_id,
        "inventory_coverage": total_inventory,
        "readiness_score": readiness,
        "confidence_level": confidence,
        "dimensions": {
            "inventory_coverage": cov_score,
            "inventory_completeness": cov_score,
            "pqc_adoption_readiness": round(pqc_ready_ratio * 100.0, 1),
            "pqc_readiness": round(pqc_ready_ratio * 100.0, 1),
            "algorithm_agility": agility_score,
            "dependency_complexity": dep_complexity_score,
            "certificate_health": cert_health_score,
            "migration_progress": round(mig_progress_score, 1),
            "migration_preparedness": round(mig_progress_score, 1),
            "policy_compliance": round(policy_score, 1),
        },
        "findings_summary": {
            "quantum_vulnerable_assets": q_vuln_assets,
            "outdated_weak_configs": weak_assets,
            "expiring_or_expired_certs": expiring_certs,
            "supply_chain_vulns": len(vulns),
            "policy_violations": policy_eval["violation_count"],
            "bottlenecks": bottlenecks,
        },
        "remediations": remediations,
        "methodology": "Weighted composite across 7 observed dimensions (15% completeness, 25% PQC readiness, 15% agility, 15% cert health, 10% dependency complexity, 10% migration preparedness, 10% policy compliance).",
        "limitations": "Readiness score reflects discovered SQLite inventory only; coverage outside scanned or imported targets is unknown.",
        "created_at": created_at,
    }

    db.execute(
        """
        INSERT INTO agility_assessments (
            assessment_id, inventory_coverage, readiness_score, confidence_level, result_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?)
        """,
        (assessment_id, total_inventory, readiness, confidence, json.dumps(result), created_at),
    )
    db.commit()
    return result
