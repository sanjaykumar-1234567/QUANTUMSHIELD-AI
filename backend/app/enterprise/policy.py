"""Enterprise Crypto-Agility Policy Engine.

Evaluates discovered enterprise cryptographic inventory against configurable policy profiles.
Does NOT claim regulatory certification or compliance based solely on internal scores.
"""

from datetime import datetime, timezone
import json
import sqlite3
import uuid

from app.enterprise.inventory import sync_inventory_from_existing_tables

DEFAULT_POLICY_RULES = {
    "min_rsa_bits": 2048,
    "min_ecc_bits": 256,
    "forbidden_families": ["Weak-Legacy"],
    "require_pqc_readiness": True,
    "require_aes_256": False,
    "max_cert_expiry_warning_days": 30,
}


def ensure_default_policy(db: sqlite3.Connection) -> dict[str, object]:
    """Ensure at least one baseline policy profile exists without overwriting user policies."""
    row = db.execute("SELECT * FROM crypto_policies ORDER BY created_at ASC LIMIT 1").fetchone()
    if row is not None:
        return {
            "policy_id": row["policy_id"],
            "name": row["name"],
            "environment": row["environment"],
            "rules": json.loads(row["rules_json"]),
            "is_active": bool(row["is_active"]),
            "created_at": row["created_at"],
        }
    return create_policy_profile(
        db,
        name="Enterprise PQC Baseline",
        environment="production",
        rules=DEFAULT_POLICY_RULES,
    )


def create_policy_profile(
    db: sqlite3.Connection,
    *,
    name: str,
    environment: str = "production",
    rules: dict[str, object] | None = None,
) -> dict[str, object]:
    merged_rules = {**DEFAULT_POLICY_RULES, **(rules or {})}
    policy_id = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()
    db.execute(
        """
        INSERT INTO crypto_policies (policy_id, name, environment, rules_json, is_active, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (policy_id, name, environment, json.dumps(merged_rules), 1, now_iso),
    )
    db.commit()
    return {
        "policy_id": policy_id,
        "name": name,
        "environment": environment,
        "rules": merged_rules,
        "is_active": True,
        "created_at": now_iso,
    }


def list_policies(db: sqlite3.Connection) -> list[dict[str, object]]:
    ensure_default_policy(db)
    rows = db.execute("SELECT * FROM crypto_policies ORDER BY created_at DESC").fetchall()
    return [
        {
            "policy_id": r["policy_id"],
            "name": r["name"],
            "environment": r["environment"],
            "rules": json.loads(r["rules_json"]),
            "is_active": bool(r["is_active"]),
            "created_at": r["created_at"],
        }
        for r in rows
    ]


def evaluate_policy(db: sqlite3.Connection, policy_id: str | None = None) -> dict[str, object]:
    """Evaluate enterprise_assets against a selected (or default) policy profile."""
    if policy_id:
        row = db.execute("SELECT * FROM crypto_policies WHERE policy_id = ?", (policy_id,)).fetchone()
        if row is None:
            raise ValueError(f"Policy '{policy_id}' not found.")
        policy = {
            "policy_id": row["policy_id"],
            "name": row["name"],
            "environment": row["environment"],
            "rules": json.loads(row["rules_json"]),
        }
    else:
        policy = ensure_default_policy(db)

    sync_inventory_from_existing_tables(db)
    assets = db.execute("SELECT * FROM enterprise_assets").fetchall()
    eval_id = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()
    rules = policy["rules"]

    if not assets:
        res = {
            "eval_id": eval_id,
            "policy_id": policy["policy_id"],
            "policy_name": policy["name"],
            "environment": policy["environment"],
            "total_evaluated": 0,
            "violation_count": 0,
            "compliance_ratio": None,
            "violations": [],
            "disclaimer": "Internal policy evaluation only; does not constitute regulatory certification.",
            "created_at": now_iso,
        }
        db.execute(
            """
            INSERT INTO policy_evaluations (
                eval_id, policy_id, policy_name, total_evaluated, violation_count,
                compliance_ratio, violations_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (eval_id, policy["policy_id"], policy["name"], 0, 0, None, "[]", now_iso),
        )
        db.commit()
        return res

    violations: list[dict[str, object]] = []
    violating_assets: set[str] = set()
    forbidden = set(rules.get("forbidden_families", []))
    min_rsa = int(rules.get("min_rsa_bits", 2048))
    min_ecc = int(rules.get("min_ecc_bits", 256))
    warn_days = int(rules.get("max_cert_expiry_warning_days", 30))

    for a in assets:
        fam = a["algorithm_family"]
        key_size = a["key_size"]
        aid = a["asset_id"]

        if fam in forbidden:
            violating_assets.add(aid)
            violations.append(
                {
                    "asset_id": aid,
                    "asset_name": a["asset_name"],
                    "rule": "forbidden_algorithm_family",
                    "severity": "critical",
                    "message": f"Forbidden legacy/weak primitive '{a['algorithm']}' detected.",
                    "remediation": "Replace immediately with SHA-256/SHA3-256, AES-256-GCM, or TLS 1.3.",
                    "evidence_provenance": a["evidence_provenance"],
                }
            )
        if fam == "RSA" and key_size is not None and int(key_size) < min_rsa:
            violating_assets.add(aid)
            violations.append(
                {
                    "asset_id": aid,
                    "asset_name": a["asset_name"],
                    "rule": "min_rsa_bits",
                    "severity": "high",
                    "message": f"RSA key size {key_size} bits is below policy minimum {min_rsa} bits.",
                    "remediation": f"Rotate to >= {min_rsa}-bit RSA immediately and plan ML-DSA/ML-KEM migration.",
                    "evidence_provenance": a["evidence_provenance"],
                }
            )
        if fam == "ECC" and key_size is not None and int(key_size) < min_ecc:
            violating_assets.add(aid)
            violations.append(
                {
                    "asset_id": aid,
                    "asset_name": a["asset_name"],
                    "rule": "min_ecc_bits",
                    "severity": "high",
                    "message": f"ECC key size {key_size} bits is below policy minimum {min_ecc} bits.",
                    "remediation": f"Rotate to >= {min_ecc}-bit curve and plan ML-DSA/ML-KEM transition.",
                    "evidence_provenance": a["evidence_provenance"],
                }
            )
        if bool(a["is_expired"]) or (a["cert_validity_days"] is not None and int(a["cert_validity_days"]) <= warn_days):
            violating_assets.add(aid)
            violations.append(
                {
                    "asset_id": aid,
                    "asset_name": a["asset_name"],
                    "rule": "certificate_validity",
                    "severity": "critical" if bool(a["is_expired"]) else "high",
                    "message": f"Certificate expired or expiring within {warn_days} days ({a['cert_validity_days']}d).",
                    "remediation": "Renew certificate and evaluate hybrid/PQC certificate readiness.",
                    "evidence_provenance": a["evidence_provenance"],
                }
            )
        if rules.get("require_pqc_readiness") and fam in {"RSA", "ECC", "X25519"}:
            violating_assets.add(aid)
            violations.append(
                {
                    "asset_id": aid,
                    "asset_name": a["asset_name"],
                    "rule": "pqc_readiness_gap",
                    "severity": "medium",
                    "message": f"Classical public-key algorithm '{a['algorithm']}' lacks PQC/hybrid transition.",
                    "remediation": "Schedule migration to NIST FIPS 203 (ML-KEM) or FIPS 204 (ML-DSA).",
                    "evidence_provenance": a["evidence_provenance"],
                }
            )
        if rules.get("require_aes_256") and fam == "AES" and key_size == 128:
            violating_assets.add(aid)
            violations.append(
                {
                    "asset_id": aid,
                    "asset_name": a["asset_name"],
                    "rule": "require_aes_256",
                    "severity": "medium",
                    "message": "AES-128 detected; policy requires AES-256 for Grover margin.",
                    "remediation": "Rotate symmetric cipher configuration to AES-256-GCM.",
                    "evidence_provenance": a["evidence_provenance"],
                }
            )

    compliant_assets = max(0, len(assets) - len(violating_assets))
    compliance_ratio = round((compliant_assets / len(assets)) * 100.0, 2)

    db.execute(
        """
        INSERT INTO policy_evaluations (
            eval_id, policy_id, policy_name, total_evaluated, violation_count,
            compliance_ratio, violations_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            eval_id,
            policy["policy_id"],
            policy["name"],
            len(assets),
            len(violations),
            compliance_ratio,
            json.dumps(violations),
            now_iso,
        ),
    )
    db.commit()
    return {
        "eval_id": eval_id,
        "policy_id": policy["policy_id"],
        "policy_name": policy["name"],
        "environment": policy["environment"],
        "total_evaluated": len(assets),
        "violation_count": len(violations),
        "compliance_ratio": compliance_ratio,
        "violations": violations[:200],
        "disclaimer": "Internal policy evaluation only; does not constitute regulatory certification.",
        "created_at": now_iso,
    }


def list_policy_evaluations(db: sqlite3.Connection, limit: int = 20) -> list[dict[str, object]]:
    rows = db.execute(
        "SELECT * FROM policy_evaluations ORDER BY created_at DESC LIMIT ?",
        (limit,),
    ).fetchall()
    return [
        {
            "eval_id": r["eval_id"],
            "policy_id": r["policy_id"],
            "policy_name": r["policy_name"],
            "total_evaluated": r["total_evaluated"],
            "violation_count": r["violation_count"],
            "compliance_ratio": r["compliance_ratio"],
            "created_at": r["created_at"],
        }
        for r in rows
    ]
