"""Evidence-Based Quantum Exposure Intelligence Engine.

Strictly separates:
- Potentially quantum-vulnerable public-key mechanisms (RSA, ECC, X25519)
- PQC-capable mechanisms (ML-KEM, ML-DSA, SLH-DSA)
- Symmetric cryptography (AES-128 vs AES-256 Grover considerations)
- Hashing (SHA-256 / SHA3-256 vs deprecated MD5/SHA-1)
- Unknown or unclassified configurations

Does NOT claim to predict when a cryptographically relevant quantum computer will exist.
"""

from datetime import datetime, timezone
import json
import sqlite3
import uuid

from app.enterprise.inventory import sync_inventory_from_existing_tables

SENSITIVITY_FACTOR = {"low": 0.4, "medium": 0.7, "high": 1.0, "critical": 1.2}

EXPOSURE_CLASSIFICATION: dict[str, tuple[str, float, str]] = {
    "RSA": ("quantum_vulnerable_public_key", 85.0, "Shor's algorithm breaks integer factorization."),
    "ECC": ("quantum_vulnerable_public_key", 85.0, "Shor's algorithm breaks elliptic-curve discrete logarithm."),
    "X25519": ("quantum_vulnerable_public_key", 85.0, "Shor's algorithm breaks Curve25519 ECDH."),
    "TLS": ("protocol_configuration", 40.0, "Protocol exposure depends on negotiated KEX & signature suite."),
    "Weak-Legacy": ("classical_deprecated", 95.0, "Broken against classical attacks (MD5/SHA-1/DES/RC4); remediate immediately."),
    "AES": ("symmetric_grover_margin", 25.0, "Symmetric cipher; AES-256 retains >=128-bit security under Grover's bound."),
    "Hash": ("hashing", 15.0, "SHA-256/SHA3-256 remain suitable; verify collision margin for use case."),
    "ML-KEM": ("pqc_capable", 5.0, "NIST FIPS 203 post-quantum KEM."),
    "ML-DSA": ("pqc_capable", 5.0, "NIST FIPS 204 post-quantum signature."),
    "SLH-DSA": ("pqc_capable", 5.0, "NIST FIPS 205 stateless hash-based signature."),
    "Library": ("software_dependency", 30.0, "Cryptographic library dependency; verify PQC support & OSV status."),
    "Unknown": ("unknown_unclassified", 50.0, "Unclassified algorithm; manual cryptographic review required."),
}

FORMULA_DOC = (
    "exposure_score = clamp(0, 100, base_algo_risk * (0.45 + 0.25 * sensitivity_factor "
    "+ 0.15 * lifetime_factor + 0.15 * criticality_factor))"
)


def assess_quantum_exposure(
    db: sqlite3.Connection,
    *,
    data_sensitivity: str = "high",
    expected_data_lifetime_years: int = 10,
    asset_criticality: str = "high",
) -> dict[str, object]:
    """Evaluate quantum exposure across discovered enterprise assets with transparent methodology."""
    if data_sensitivity not in SENSITIVITY_FACTOR:
        raise ValueError(f"Invalid data_sensitivity '{data_sensitivity}'.")
    if asset_criticality not in SENSITIVITY_FACTOR:
        raise ValueError(f"Invalid asset_criticality '{asset_criticality}'.")

    sync_inventory_from_existing_tables(db)
    rows = db.execute("SELECT * FROM enterprise_assets").fetchall()
    exposure_id = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()

    sens_f = SENSITIVITY_FACTOR[data_sensitivity]
    crit_f = SENSITIVITY_FACTOR[asset_criticality]
    life_f = min(1.2, max(0.2, expected_data_lifetime_years / 15.0))

    if not rows:
        empty_res = {
            "exposure_id": exposure_id,
            "asset_count": 0,
            "avg_exposure_score": None,
            "confidence_level": "insufficient_data",
            "evidence_coverage": 0.0,
            "formula": FORMULA_DOC,
            "factors": {
                "data_sensitivity": data_sensitivity,
                "expected_data_lifetime_years": expected_data_lifetime_years,
                "asset_criticality": asset_criticality,
            },
            "category_breakdown": {},
            "assets": [],
            "limitations": "No enterprise assets discovered yet. Run discovery or import certificates first.",
            "created_at": now_iso,
        }
        db.execute(
            """
            INSERT INTO exposure_assessments (
                exposure_id, asset_count, avg_exposure_score, confidence_level,
                evidence_coverage, factors_json, result_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                exposure_id,
                0,
                None,
                "insufficient_data",
                0.0,
                json.dumps(empty_res["factors"]),
                json.dumps(empty_res),
                now_iso,
            ),
        )
        db.commit()
        return empty_res

    assessed: list[dict[str, object]] = []
    category_counts: dict[str, int] = {}
    known_count = 0

    for r in rows:
        fam = r["algorithm_family"] or "Unknown"
        exp_cat, base_risk, rationale = EXPOSURE_CLASSIFICATION.get(
            fam, EXPOSURE_CLASSIFICATION["Unknown"]
        )
        if fam == "AES" and r["key_size"] == 256:
            base_risk = 10.0
            rationale = "AES-256 retains >=128-bit effective security under Grover's bound."
        elif fam == "AES" and r["key_size"] == 128:
            base_risk = 35.0
            rationale = "AES-128 has reduced Grover margin (~64-bit); consider AES-256."

        if fam != "Unknown":
            known_count += 1

        multiplier = 0.45 + 0.25 * sens_f + 0.15 * life_f + 0.15 * crit_f
        score = round(min(100.0, max(0.0, base_risk * multiplier)), 2)
        category_counts[exp_cat] = category_counts.get(exp_cat, 0) + 1

        assessed.append(
            {
                "asset_id": r["asset_id"],
                "asset_name": r["asset_name"],
                "asset_category": r["asset_category"],
                "algorithm": r["algorithm"],
                "algorithm_family": fam,
                "key_size": r["key_size"],
                "exposure_category": exp_cat,
                "base_algorithm_risk": base_risk,
                "exposure_score": score,
                "rationale": rationale,
                "evidence_provenance": r["evidence_provenance"],
            }
        )

    assessed.sort(key=lambda x: float(x["exposure_score"]), reverse=True)
    avg_score = round(sum(float(a["exposure_score"]) for a in assessed) / len(assessed), 2)
    coverage = round((known_count / len(assessed)) * 100.0, 1)
    confidence = "high" if len(assessed) >= 20 and coverage >= 80 else ("medium" if len(assessed) >= 5 else "low")

    result = {
        "exposure_id": exposure_id,
        "asset_count": len(assessed),
        "avg_exposure_score": avg_score,
        "confidence_level": confidence,
        "evidence_coverage": coverage,
        "formula": FORMULA_DOC,
        "factors": {
            "data_sensitivity": data_sensitivity,
            "expected_data_lifetime_years": expected_data_lifetime_years,
            "asset_criticality": asset_criticality,
            "sensitivity_factor": sens_f,
            "lifetime_factor": round(life_f, 3),
            "criticality_factor": crit_f,
        },
        "category_breakdown": category_counts,
        "assets": assessed[:200],
        "limitations": (
            "Exposure scores evaluate cryptographic exposure from discovered inventory and user-supplied "
            "sensitivity/lifetime assumptions. They do NOT predict when a cryptographically relevant quantum computer will exist."
        ),
        "created_at": now_iso,
    }

    db.execute(
        """
        INSERT INTO exposure_assessments (
            exposure_id, asset_count, avg_exposure_score, confidence_level,
            evidence_coverage, factors_json, result_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            exposure_id,
            len(assessed),
            avg_score,
            confidence,
            coverage,
            json.dumps(result["factors"]),
            json.dumps(result),
            now_iso,
        ),
    )
    db.commit()
    return result
