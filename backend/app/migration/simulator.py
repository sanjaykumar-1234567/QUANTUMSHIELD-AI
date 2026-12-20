"""Adaptive PQC Migration Simulator.

All effort, timeline, and residual-risk projections are explicitly labelled `simulated`
and derived from deterministic scoring rules over real or user-supplied asset inventories.
"""

from datetime import datetime, timezone
import json
import sqlite3
import uuid

MIGRATION_RULES: dict[str, dict[str, object]] = {
    "RSA": {
        "target": "ML-DSA-65 (FIPS 204) / ML-KEM-768",
        "compatibility": "High payload expansion (signatures 256B -> 3,309B); verify TLS/X.509 MTU.",
        "base_effort_days": 8.0,
        "quantum_risk": 90.0,
    },
    "ECC/ECDSA": {
        "target": "ML-DSA-44 / ML-DSA-65 (FIPS 204)",
        "compatibility": "Signature size 72B -> 2,420–3,309B; check embedded & JWT size limits.",
        "base_effort_days": 7.0,
        "quantum_risk": 88.0,
    },
    "X25519": {
        "target": "ML-KEM-768 (FIPS 203) or X25519MLKEM768",
        "compatibility": "Direct hybrid KEX drop-in in modern TLS 1.3 stacks.",
        "base_effort_days": 5.0,
        "quantum_risk": 92.0,
    },
    "Weak-Hash/Cipher": {
        "target": "SHA-256 / SHA-3 / AES-256-GCM",
        "compatibility": "Immediate classical remediation required regardless of quantum timeline.",
        "base_effort_days": 4.0,
        "quantum_risk": 98.0,
    },
    "Legacy-TLS": {
        "target": "TLS 1.3 + Hybrid X25519MLKEM768",
        "compatibility": "Requires deprecating TLS 1.0/1.1 clients.",
        "base_effort_days": 6.0,
        "quantum_risk": 95.0,
    },
    "AES-128": {
        "target": "AES-256-GCM",
        "compatibility": "Key-length rotation only; minimal protocol impact.",
        "base_effort_days": 2.0,
        "quantum_risk": 45.0,
    },
    "AES-256": {
        "target": "Retain AES-256-GCM",
        "compatibility": "Already quantum-safe against Grover's algorithm.",
        "base_effort_days": 0.0,
        "quantum_risk": 5.0,
    },
}

CRITICALITY_WEIGHT = {"low": 0.8, "medium": 1.0, "high": 1.25, "critical": 1.5}


def _collect_inventory_from_db(db: sqlite3.Connection) -> list[dict[str, object]]:
    items: list[dict[str, object]] = []
    seen: set[tuple[str, str]] = set()
    assets = db.execute("SELECT * FROM crypto_assets").fetchall()
    for a in assets:
        key = (a["relative_path"], a["detected_algorithm"])
        seen.add(key)
        items.append(
            {
                "asset_name": a["relative_path"],
                "algorithm": a["detected_algorithm"],
                "criticality": a["severity"] if a["severity"] in CRITICALITY_WEIGHT else "medium",
                "dependencies_count": 1,
                "source": "recorded:crypto_assets",
            }
        )
    certs = db.execute("SELECT * FROM certificates").fetchall()
    for c in certs:
        alg = "RSA" if "RSA" in c["public_key_algorithm"] else "ECC/ECDSA"
        crit = "critical" if bool(c["is_expired"]) or int(c["days_until_expiry"]) <= 30 else "high"
        name = f"cert:{c['subject'][:48]}"
        seen.add((name, alg))
        items.append(
            {
                "asset_name": name,
                "algorithm": alg,
                "criticality": crit,
                "dependencies_count": max(1, len(json.loads(c["san_json"] or "[]"))),
                "source": "recorded:certificates",
            }
        )
    ent_rows = db.execute("SELECT * FROM enterprise_assets").fetchall()
    for e in ent_rows:
        if e["asset_category"] in {"certificate", "dependency"}:
            continue
        alg = "ECC/ECDSA" if e["algorithm_family"] == "ECC" else (
            "Weak-Hash/Cipher" if e["algorithm_family"] == "Weak-Legacy" else e["algorithm"]
        )
        if (e["asset_name"], alg) in seen or (e["asset_name"], e["algorithm"]) in seen:
            continue
        items.append(
            {
                "asset_name": e["asset_name"],
                "algorithm": alg,
                "criticality": "critical" if bool(e["is_expired"]) else "high",
                "dependencies_count": 1,
                "source": e["evidence_provenance"],
            }
        )
    return items


def run_migration_simulation(
    db: sqlite3.Connection,
    strategy: str = "phased",
    custom_assets: list[dict[str, object]] | None = None,
    name: str = "Enterprise PQC Migration Scenario",
    max_effort_days: float | None = None,
    daily_rate_usd: float | None = None,
) -> dict[str, object]:
    """Simulate PQC migration roadmap, uncertainty bands, and optional what-if budget constraints."""
    if strategy not in {"no_migration", "immediate", "phased", "hybrid_transition"}:
        raise ValueError(f"Unsupported migration strategy '{strategy}'.")

    inventory = custom_assets if custom_assets else _collect_inventory_from_db(db)
    data_source = "user_supplied_inventory" if custom_assets else "sqlite_discovered_inventory"

    if not inventory:
        return {
            "status": "no_inventory",
            "data_origin": "simulated",
            "message": "No discovered assets or certificates in SQLite. Scan a directory, parse a certificate, or provide custom assets.",
        }

    roadmap: list[dict[str, object]] = []
    total_effort = 0.0
    priorities: list[float] = []
    residual_risks: list[float] = []

    strategy_effort_mult = {
        "no_migration": 0.0,
        "immediate": 1.25,
        "phased": 1.0,
        "hybrid_transition": 1.1,
    }[strategy]

    strategy_risk_reduction = {
        "no_migration": 0.0,
        "immediate": 0.90,
        "phased": 0.85,
        "hybrid_transition": 0.82,
    }[strategy]

    for item in inventory:
        alg = str(item.get("algorithm", "RSA"))
        crit = str(item.get("criticality", "medium")).lower()
        deps = int(item.get("dependencies_count", 1))
        rule = MIGRATION_RULES.get(
            alg,
            {
                "target": "Evaluate NIST FIPS 203/204/205",
                "compatibility": "Requires manual cryptographic review.",
                "base_effort_days": 5.0,
                "quantum_risk": 70.0,
            },
        )

        q_risk = float(rule["quantum_risk"])
        c_weight = CRITICALITY_WEIGHT.get(crit, 1.0)
        priority_score = round(min(100.0, q_risk * c_weight * (1.0 + 0.08 * min(deps, 5))), 2)
        effort = round(float(rule["base_effort_days"]) * c_weight * strategy_effort_mult, 2)
        residual = round(q_risk * (1.0 - strategy_risk_reduction), 2) if q_risk > 10 else q_risk

        wave = "Retain"
        if strategy == "no_migration":
            wave = "Deferred (Unmitigated)"
        elif strategy == "immediate":
            wave = "Wave 1 (Immediate)"
        elif strategy == "hybrid_transition":
            wave = "Wave 1 (Hybrid KEX)" if alg in {"X25519", "Legacy-TLS"} else "Wave 2 (PQC Signatures)"
        else:
            wave = "Wave 1 (Critical)" if priority_score >= 85 else ("Wave 2 (High)" if priority_score >= 60 else "Wave 3 (Standard)")

        total_effort += effort
        priorities.append(priority_score)
        residual_risks.append(residual)

        within_budget = (max_effort_days is None) or (total_effort <= max_effort_days)
        effort_low = round(effort * 0.8, 2)
        effort_high = round(effort * 1.25, 2)
        priority_reason = (
            f"quantum_risk={q_risk} x criticality={crit} ({c_weight}x) x deps={deps}"
        )

        roadmap.append(
            {
                "asset_name": str(item.get("asset_name", "unnamed")),
                "current_algorithm": alg,
                "recommended_target": rule["target"],
                "compatibility_note": rule["compatibility"],
                "criticality": crit,
                "dependencies_count": deps,
                "priority_score": priority_score,
                "priority_reason": priority_reason,
                "estimated_effort_days": effort,
                "effort_range_days": [effort_low, effort_high],
                "within_what_if_budget": within_budget,
                "before_risk_score": q_risk,
                "after_risk_score": residual,
                "migration_wave": wave if within_budget else "Deferred (Over Budget)",
                "source": item.get("source", data_source),
            }
        )

    roadmap.sort(key=lambda r: float(r["priority_score"]), reverse=True)
    avg_priority = round(sum(priorities) / len(priorities), 2)
    avg_residual = round(sum(residual_risks) / len(residual_risks), 2)
    avg_before = round(sum(float(r["before_risk_score"]) for r in roadmap) / len(roadmap), 2)

    scenario_id = str(uuid.uuid4())
    created_at = datetime.now(timezone.utc).isoformat()
    db.execute(
        """
        INSERT INTO migration_scenarios (
            scenario_id, name, strategy, asset_count, avg_priority_score,
            estimated_effort_days, residual_risk_score, roadmap_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            scenario_id,
            name,
            strategy,
            len(roadmap),
            avg_priority,
            round(total_effort, 2),
            avg_residual,
            json.dumps(roadmap),
            created_at,
        ),
    )
    db.commit()

    return {
        "status": "simulated",
        "scenario_id": scenario_id,
        "name": name,
        "strategy": strategy,
        "data_origin": "simulated",
        "data_source": data_source,
        "asset_count": len(roadmap),
        "avg_priority_score": avg_priority,
        "estimated_effort_days": round(total_effort, 2),
        "effort_uncertainty_range_days": [round(total_effort * 0.8, 2), round(total_effort * 1.25, 2)],
        "estimated_cost_usd": round(total_effort * daily_rate_usd, 2) if daily_rate_usd is not None else None,
        "cost_assumption_note": (
            f"Simulated using user-provided rate ${daily_rate_usd}/day."
            if daily_rate_usd is not None
            else "No financial cost assumed; provide daily_rate_usd to estimate cost."
        ),
        "before_avg_risk_score": avg_before,
        "residual_risk_score": avg_residual,
        "simulation_disclaimer": (
            "Effort days and risk scores are deterministic model-derived simulations, not measured financial or audit facts."
        ),
        "roadmap": roadmap,
        "created_at": created_at,
    }
