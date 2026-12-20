"""Crypto-Agility Policy Engine reusing crypto_policies and policy_evaluations tables."""

from datetime import datetime, timezone
import json
import sqlite3
from typing import Any
import uuid

DEFAULT_POLICY_TEMPLATES: list[dict[str, Any]] = [
    {
        "template_id": "nist_pqc_transition",
        "name": "NIST FIPS 203/204/205 Transition Baseline",
        "environment": "enterprise_production",
        "rules": {
            "prohibited_algorithms": ["MD5", "SHA-1", "DES", "3DES", "RC4", "RSA-1024"],
            "min_rsa_bits": 2048,
            "permitted_pqc_algorithms": ["ML-KEM-768", "ML-KEM-1024", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s"],
            "require_hybrid_kex": True,
            "max_cert_days_until_expiry": 365,
            "disallow_expired_certs": True,
        },
    },
    {
        "template_id": "strict_quantum_ready",
        "name": "Strict Quantum-Ready Governance",
        "environment": "regulated_high_assurance",
        "rules": {
            "prohibited_algorithms": ["MD5", "SHA-1", "DES", "3DES", "RC4", "RSA-1024", "RSA-2048"],
            "min_rsa_bits": 3072,
            "permitted_pqc_algorithms": ["ML-KEM-768", "ML-KEM-1024", "ML-DSA-65", "ML-DSA-87"],
            "require_hybrid_kex": True,
            "max_cert_days_until_expiry": 180,
            "disallow_expired_certs": True,
        },
    },
]


def _evaluate_rules_against_inventory(db: sqlite3.Connection, rules: dict[str, Any]) -> dict[str, Any]:
    assets = [dict(r) for r in db.execute("SELECT * FROM enterprise_assets ORDER BY discovered_at DESC LIMIT 300").fetchall()]
    certs = [dict(r) for r in db.execute("SELECT * FROM certificates ORDER BY collected_at DESC LIMIT 150").fetchall()]
    deps = [dict(r) for r in db.execute("SELECT * FROM software_dependencies ORDER BY created_at DESC LIMIT 150").fetchall()]

    prohibited = {a.upper() for a in rules.get("prohibited_algorithms", [])}
    min_rsa = int(rules.get("min_rsa_bits", 2048))
    require_hybrid = bool(rules.get("require_hybrid_kex", False))
    disallow_expired = bool(rules.get("disallow_expired_certs", True))
    deprecated_libs = {lib.lower() for lib in rules.get("deprecated_libraries", ["openssl-1.0", "pycrypto"])}

    violations: list[dict[str, Any]] = []
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}

    def add_violation(target_type: str, target_id: str, target_name: str, rule_id: str, severity: str, evidence: str, remediation: str):
        sev = severity if severity in severity_counts else "medium"
        severity_counts[sev] += 1
        violations.append({
            "target_type": target_type,
            "target_id": target_id,
            "target_name": target_name,
            "rule": rule_id,
            "severity": sev,
            "evidence": evidence,
            "recommended_remediation": remediation,
            "priority_score": 95 if sev == "critical" else (75 if sev == "high" else 45),
        })

    for a in assets:
        alg = (a.get("algorithm") or "").upper()
        ks = a.get("key_size")
        name = a.get("asset_name") or a["asset_id"]
        if any(p in alg for p in prohibited):
            add_violation("asset", a["asset_id"], name, "prohibited_algorithm", "critical", f"Detected algorithm '{a.get('algorithm')}'", "Replace with ML-KEM/ML-DSA or AES-256-GCM / SHA-256.")
        elif "RSA" in alg and ks and int(ks) < min_rsa:
            add_violation("asset", a["asset_id"], name, "min_key_strength", "high", f"RSA key size {ks} < minimum {min_rsa}", f"Upgrade RSA >= {min_rsa} or migrate to ML-DSA-65.")
        elif require_hybrid and any(k in alg for k in ("X25519", "ECDH")) and "ML-KEM" not in alg:
            add_violation("asset", a["asset_id"], name, "require_hybrid_kex", "medium", f"Classical key agreement '{a.get('algorithm')}' lacks hybrid ML-KEM", "Adopt X25519 + ML-KEM-768 hybrid transition.")

    for c in certs:
        cname = c.get("subject") or c["cert_id"]
        if disallow_expired and c.get("is_expired"):
            add_violation("certificate", c["cert_id"], cname, "expired_certificate", "high", f"Certificate expired (not_after={c.get('not_after')})", "Renew certificate with PQC/hybrid-capable profile.")

    for d in deps:
        pname = (d.get("package_name") or "").lower()
        if any(dl in pname for dl in deprecated_libs):
            add_violation("dependency", d["dep_id"], d.get("package_name") or d["dep_id"], "deprecated_library", "high", f"Deprecated cryptographic dependency '{d.get('package_name')}'", "Upgrade to maintained PQC-capable cryptographic library.")

    total_evaluated = len(assets) + len(certs) + len(deps)
    compliant = max(0, total_evaluated - len(violations))
    ratio = round(compliant / max(1, total_evaluated), 4)
    return {
        "total_evaluated": total_evaluated,
        "violation_count": len(violations),
        "compliance_ratio": ratio,
        "compliance_pct": round(ratio * 100.0, 2),
        "severity_distribution": severity_counts,
        "violations": violations[:200],
        "enforcement_scope": "Local policy evaluation and governance simulation only; does not enforce changes on external infrastructure.",
    }


def list_policies(db: sqlite3.Connection) -> dict[str, Any]:
    rows = db.execute("SELECT * FROM crypto_policies ORDER BY created_at DESC LIMIT 50").fetchall()
    return {
        "count": len(rows),
        "policies": [
            {
                "policy_id": r["policy_id"],
                "name": r["name"],
                "environment": r["environment"],
                "rules": json.loads(r["rules_json"]),
                "is_active": bool(r["is_active"]),
                "version": r["version"] if "version" in r.keys() and r["version"] is not None else 1,
                "created_at": r["created_at"],
                "updated_at": r["updated_at"] if "updated_at" in r.keys() else None,
            }
            for r in rows
        ],
    }


def create_policy(db: sqlite3.Connection, *, name: str, environment: str, rules: dict[str, Any], is_active: bool = True) -> dict[str, Any]:
    pid = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()
    db.execute(
        """
        INSERT INTO crypto_policies (policy_id, name, environment, rules_json, is_active, version, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, 1, ?, ?)
        """,
        (pid, name, environment, json.dumps(rules), 1 if is_active else 0, now_iso, now_iso),
    )
    db.commit()
    return {"policy_id": pid, "name": name, "environment": environment, "rules": rules, "is_active": is_active, "version": 1, "created_at": now_iso}


def update_policy(db: sqlite3.Connection, policy_id: str, *, rules: dict[str, Any] | None = None, is_active: bool | None = None, name: str | None = None) -> dict[str, Any]:
    row = db.execute("SELECT * FROM crypto_policies WHERE policy_id = ?", (policy_id,)).fetchone()
    if row is None:
        raise ValueError(f"Policy '{policy_id}' not found.")
    new_name = name if name is not None else row["name"]
    new_rules = rules if rules is not None else json.loads(row["rules_json"])
    new_active = (1 if is_active else 0) if is_active is not None else row["is_active"]
    cur_ver = row["version"] if "version" in row.keys() and row["version"] is not None else 1
    new_ver = cur_ver + 1 if rules is not None else cur_ver
    now_iso = datetime.now(timezone.utc).isoformat()
    db.execute(
        "UPDATE crypto_policies SET name = ?, rules_json = ?, is_active = ?, version = ?, updated_at = ? WHERE policy_id = ?",
        (new_name, json.dumps(new_rules), new_active, new_ver, now_iso, policy_id),
    )
    db.commit()
    return {"policy_id": policy_id, "name": new_name, "environment": row["environment"], "rules": new_rules, "is_active": bool(new_active), "version": new_ver, "updated_at": now_iso}


def evaluate_policy(db: sqlite3.Connection, policy_id: str) -> dict[str, Any]:
    row = db.execute("SELECT * FROM crypto_policies WHERE policy_id = ?", (policy_id,)).fetchone()
    if row is None:
        raise ValueError(f"Policy '{policy_id}' not found.")
    rules = json.loads(row["rules_json"])
    res = _evaluate_rules_against_inventory(db, rules)
    eid = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()
    db.execute(
        """
        INSERT INTO policy_evaluations (eval_id, policy_id, policy_name, total_evaluated, violation_count, compliance_ratio, violations_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (eid, policy_id, row["name"], res["total_evaluated"], res["violation_count"], res["compliance_ratio"], json.dumps(res["violations"]), now_iso),
    )
    db.commit()
    return {"eval_id": eid, "policy_id": policy_id, "policy_name": row["name"], "created_at": now_iso, **res}


def simulate_what_if_policy(db: sqlite3.Connection, *, name: str, proposed_rules: dict[str, Any], base_policy_id: str | None = None) -> dict[str, Any]:
    if base_policy_id:
        row = db.execute("SELECT * FROM crypto_policies WHERE policy_id = ?", (base_policy_id,)).fetchone()
        if row is None:
            raise ValueError(f"Base policy '{base_policy_id}' not found.")
        base_rules = json.loads(row["rules_json"])
        base_name = row["name"]
    else:
        base_rules = DEFAULT_POLICY_TEMPLATES[0]["rules"]
        base_name = "Default Baseline"

    baseline = _evaluate_rules_against_inventory(db, base_rules)
    proposed = _evaluate_rules_against_inventory(db, proposed_rules)

    base_keys = {(v["target_id"], v["rule"]) for v in baseline["violations"]}
    new_violations = [v for v in proposed["violations"] if (v["target_id"], v["rule"]) not in base_keys]
    resolved_count = sum(1 for k in base_keys if k not in {(v["target_id"], v["rule"]) for v in proposed["violations"]})

    comparison = {
        "base_policy_name": base_name,
        "baseline_compliance_pct": baseline["compliance_pct"],
        "proposed_compliance_pct": proposed["compliance_pct"],
        "compliance_delta_pct": round(proposed["compliance_pct"] - baseline["compliance_pct"], 2),
        "baseline_violations": baseline["violation_count"],
        "proposed_violations": proposed["violation_count"],
        "newly_detected_violations_count": len(new_violations),
        "resolved_violations_count": resolved_count,
        "newly_detected_violations": new_violations[:50],
        "proposed_severity_distribution": proposed["severity_distribution"],
    }

    sim_id = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()
    db.execute(
        """
        INSERT INTO policy_simulations (sim_id, name, base_policy_id, proposed_rules_json, comparison_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (sim_id, name, base_policy_id, json.dumps(proposed_rules), json.dumps(comparison), now_iso),
    )
    db.commit()
    return {"sim_id": sim_id, "name": name, "proposed_rules": proposed_rules, "comparison": comparison, "created_at": now_iso}


def list_policy_simulations(db: sqlite3.Connection, limit: int = 20) -> dict[str, Any]:
    rows = db.execute("SELECT * FROM policy_simulations ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
    return {
        "count": len(rows),
        "simulations": [
            {
                "sim_id": r["sim_id"],
                "name": r["name"],
                "base_policy_id": r["base_policy_id"],
                "proposed_rules": json.loads(r["proposed_rules_json"]),
                "comparison": json.loads(r["comparison_json"]),
                "created_at": r["created_at"],
            }
            for r in rows
        ],
    }
