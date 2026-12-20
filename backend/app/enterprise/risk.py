"""Unified Enterprise Command Center & Cross-Module Risk Correlation Engine.

Guarantees:
- Aggregates strictly from persisted SQLite tables; never fabricates enterprise statistics.
- Never classifies statistical anomalies as confirmed security incidents.
- Never equates quantum exposure scores with actual cryptographic compromise.
"""

from datetime import datetime, timezone
import json
import sqlite3
import uuid

from app.enterprise.inventory import sync_inventory_from_existing_tables


def get_unified_enterprise_command_center(db: sqlite3.Connection) -> dict[str, object]:
    """Aggregate real persisted metrics across all QUANTUMSHIELD modules."""
    sync_inventory_from_existing_tables(db)
    assets = db.execute("SELECT * FROM enterprise_assets").fetchall()
    certs = db.execute("SELECT * FROM certificates").fetchall()
    vulns = db.execute("SELECT * FROM vulnerability_findings").fetchall()
    agility = db.execute("SELECT * FROM agility_assessments ORDER BY created_at DESC LIMIT 1").fetchone()
    pol_eval = db.execute("SELECT * FROM policy_evaluations ORDER BY created_at DESC LIMIT 1").fetchone()
    compat_rows = db.execute("SELECT status FROM protocol_compatibility").fetchall()
    envelopes = db.execute("SELECT verified FROM signsentry_envelopes").fetchall()
    bench_runs = db.execute("SELECT COUNT(*) FROM bench_runs").fetchone()[0]
    sca_ds = db.execute("SELECT COUNT(*) FROM side_channel_datasets").fetchone()[0]
    projects = db.execute("SELECT COUNT(*) FROM research_projects").fetchone()[0]

    fam_dist: dict[str, int] = {}
    classical_count = 0
    pqc_count = 0
    for a in assets:
        fam = str(a["algorithm_family"] or "Unknown")
        fam_dist[fam] = fam_dist.get(fam, 0) + 1
        if fam in {"RSA", "ECC", "X25519", "Weak-Legacy"}:
            classical_count += 1
        elif fam in {"ML-KEM", "ML-DSA", "SLH-DSA"}:
            pqc_count += 1

    expired_certs = sum(1 for c in certs if bool(c["is_expired"]) or int(c["days_until_expiry"]) <= 30)
    agility_data = json.loads(agility["result_json"]) if agility else None

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "evidence_status": "populated" if len(assets) > 0 else "insufficient_evidence",
        "inventory": {
            "total_assets": len(assets),
            "classical_or_weak_assets": classical_count,
            "pqc_assets": pqc_count,
            "algorithm_distribution": fam_dist,
        },
        "certificates": {
            "total": len(certs),
            "expired_or_expiring_30d": expired_certs,
        },
        "supply_chain": {
            "vulnerability_findings": len(vulns),
        },
        "policy_compliance": {
            "latest_policy": pol_eval["policy_name"] if pol_eval else None,
            "compliance_ratio": pol_eval["compliance_ratio"] if pol_eval else None,
            "violation_count": pol_eval["violation_count"] if pol_eval else 0,
        },
        "migration_readiness": {
            "readiness_score": agility_data["readiness_score"] if agility_data else None,
            "confidence_level": agility_data["confidence_level"] if agility_data else "insufficient_data",
            "remediations": agility_data.get("remediations", []) if agility_data else [],
        },
        "protocol_intelligence": {
            "compatibility_checks": len(compat_rows),
            "blocked_count": sum(1 for r in compat_rows if r["status"] == "blocked"),
            "warning_count": sum(1 for r in compat_rows if r["status"] == "warning"),
        },
        "digital_integrity": {
            "envelopes_total": len(envelopes),
            "envelopes_verified": sum(1 for e in envelopes if bool(e["verified"])),
        },
        "research_evidence": {
            "benchmark_runs": bench_runs,
            "side_channel_datasets": sca_ds,
            "research_projects": projects,
        },
    }


def correlate_enterprise_risks(db: sqlite3.Connection) -> dict[str, object]:
    """Correlate inventory, certificates, dependencies, policies, and protocol compatibility into explainable findings."""
    sync_inventory_from_existing_tables(db)
    assets = db.execute("SELECT * FROM enterprise_assets").fetchall()
    vulns = db.execute(
        """
        SELECT vf.*, sd.package_name, sd.ecosystem, sd.manifest_path
        FROM vulnerability_findings vf
        JOIN software_dependencies sd ON vf.dep_id = sd.dep_id
        LIMIT 50
        """
    ).fetchall()
    compat_blocked = db.execute(
        "SELECT compat_id, algorithm, status, created_at FROM protocol_compatibility WHERE status IN ('blocked', 'warning') ORDER BY created_at DESC LIMIT 10"
    ).fetchall()

    findings: list[dict[str, object]] = []

    for a in assets:
        fam = a["algorithm_family"]
        if fam == "Weak-Legacy":
            findings.append({
                "finding_id": str(uuid.uuid4()),
                "affected_asset": a["asset_name"],
                "evidence_sources": [a["evidence_provenance"], "crypto_standards"],
                "risk_category": "classical_deprecated_primitive",
                "severity": "critical",
                "confidence": "high",
                "reasoning": f"Legacy/broken primitive '{a['algorithm']}' observed in {a['discovery_source']}.",
                "recommended_remediation": "Replace immediately with SHA-256/SHA3-256, AES-256-GCM, or TLS 1.3.",
                "linked_ref": a["asset_id"],
                "status": "open",
            })
        elif fam in {"RSA", "ECC", "X25519"}:
            findings.append({
                "finding_id": str(uuid.uuid4()),
                "affected_asset": a["asset_name"],
                "evidence_sources": [a["evidence_provenance"], "nist_pqc_standards"],
                "risk_category": "quantum_exposure_public_key",
                "severity": "high" if bool(a["is_expired"]) else "medium",
                "confidence": "high",
                "reasoning": f"Quantum-susceptible public-key family '{fam}' ({a['algorithm']}); this is a migration exposure, not an active exploit.",
                "recommended_remediation": "Plan phased/hybrid transition to ML-KEM (FIPS 203) or ML-DSA (FIPS 204).",
                "linked_ref": a["asset_id"],
                "status": "open",
            })

    for v in vulns:
        findings.append({
            "finding_id": str(uuid.uuid4()),
            "affected_asset": f"{v['ecosystem']}:{v['package_name']}",
            "evidence_sources": [f"supply_chain:{v['source']}", v["manifest_path"]],
            "risk_category": "software_supply_chain_vulnerability",
            "severity": (v["severity"] or "medium").lower(),
            "confidence": "high",
            "reasoning": f"{v['vuln_id']}: {v['summary'][:120]}",
            "recommended_remediation": f"Upgrade {v['package_name']} to fixed version ({v['fixed_versions'] or 'see advisory'}).",
            "linked_ref": v["finding_id"],
            "status": "open",
        })

    for c in compat_blocked:
        findings.append({
            "finding_id": str(uuid.uuid4()),
            "affected_asset": f"protocol:{c['algorithm']}",
            "evidence_sources": ["protoguard_compatibility"],
            "risk_category": "protocol_deployment_gap",
            "severity": "high" if c["status"] == "blocked" else "low",
            "confidence": "medium",
            "reasoning": f"PROTOGUARD compatibility check returned '{c['status']}' for {c['algorithm']}.",
            "recommended_remediation": "Review MTU fragmentation and endpoint hybrid group support.",
            "linked_ref": c["compat_id"],
            "status": "open",
        })

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_findings": len(findings),
        "findings": findings[:150],
        "disclaimer": "Correlated findings distinguish quantum migration exposure from active security compromises; statistical anomalies are never labelled as confirmed incidents.",
    }
