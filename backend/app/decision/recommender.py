"""Cryptographic Intelligence & Algorithm Recommendation Engine.

Strictly enforces cryptographic category boundaries (KEM vs Signature vs Symmetric AEAD vs Hashing)
and combines NIST FIPS 203/204/205 standards, measured benchmarks, and persistent AI predictions.
"""

from datetime import datetime, timezone
import json
import sqlite3
import uuid

from app.crypto.standards import CRYPTO_STANDARDS
from app.intelligence.inference import run_verified_prediction

VALID_CATEGORIES = {"kem_or_kex", "signature", "symmetric_aead", "hashing"}

HASH_STANDARDS = [
    {
        "algorithm": "SHA-256",
        "family": "SHA-2",
        "primitive_type": "hashing",
        "standard_ref": "NIST FIPS 180-4",
        "quantum_status": "grover_reduced",
        "nist_category": 1,
        "public_key_bytes": None,
        "private_key_bytes": None,
        "signature_bytes": None,
        "ciphertext_bytes": None,
        "shared_secret_bytes": 32,
        "recommended_replacement": "SHA-256 / SHA3-256 (128-bit collision resistance against Grover/BHT)",
    },
    {
        "algorithm": "SHA3-256",
        "family": "SHA-3",
        "primitive_type": "hashing",
        "standard_ref": "NIST FIPS 202",
        "quantum_status": "quantum_safe",
        "nist_category": 3,
        "public_key_bytes": None,
        "private_key_bytes": None,
        "signature_bytes": None,
        "ciphertext_bytes": None,
        "shared_secret_bytes": 32,
        "recommended_replacement": "Quantum-Safe Standard Hash (Keccak sponge)",
    },
]

PRIMITIVE_CODE = {"kem_or_kex": 0, "signature": 1, "symmetric_aead": 2, "hashing": 3}
PRIMARY_OP = {"kem_or_kex": "encaps", "signature": "sign", "symmetric_aead": "encrypt", "hashing": "hash"}


def _lookup_measured_metrics(db: sqlite3.Connection, algorithm: str, op: str) -> dict[str, object] | None:
    row = db.execute(
        """
        SELECT mean_ms, median_ms, ops_per_sec, peak_memory_kb, public_key_bytes,
               signature_bytes, ciphertext_bytes, verified
        FROM bench_measurements
        WHERE UPPER(algorithm) = UPPER(?) AND operation = ? AND supported = 1 AND mean_ms IS NOT NULL
        ORDER BY id DESC LIMIT 1
        """,
        (algorithm, op),
    ).fetchone()
    if row is None and op == "encaps":
        row = db.execute(
            """
            SELECT mean_ms, median_ms, ops_per_sec, peak_memory_kb, public_key_bytes,
                   signature_bytes, ciphertext_bytes, verified
            FROM bench_measurements
            WHERE UPPER(algorithm) = UPPER(?) AND operation = 'shared_secret' AND supported = 1 AND mean_ms IS NOT NULL
            ORDER BY id DESC LIMIT 1
            """,
            (algorithm,),
        ).fetchone()
    return dict(row) if row is not None else None


def _try_predict_latency(db: sqlite3.Connection, spec: dict[str, object]) -> dict[str, object] | None:
    """Use active registered XGBoost or Random Forest model when measured latency is absent."""
    prim = str(spec["primitive_type"])
    if prim == "hashing":
        return None
    op_code = 3 if prim == "kem_or_kex" else (1 if prim == "signature" else 6)
    artifact = spec.get("signature_bytes") or spec.get("ciphertext_bytes") or 0
    feats = {
        "primitive_type_code": float(PRIMITIVE_CODE.get(prim, 3)),
        "operation_code": float(op_code),
        "public_key_bytes": float(spec.get("public_key_bytes") or 0),
        "private_key_bytes": float(spec.get("private_key_bytes") or 0),
        "artifact_bytes": float(artifact),
    }
    try:
        return run_verified_prediction(
            db,
            task_name="benchmark_latency_regression",
            features=feats,
            target_entity=f"decision_candidate:{spec['algorithm']}",
        )
    except Exception:
        return None


def recommend_cryptographic_algorithm(
    db: sqlite3.Connection,
    *,
    operation_category: str,
    use_case: str = "general_enterprise",
    min_nist_level: int = 1,
    max_latency_ms: float | None = None,
    max_artifact_bytes: int | None = None,
    preference: str = "pqc",
    compliance_mode: str = "nist_pqc_ready",
) -> dict[str, object]:
    """Recommend a compatible cryptographic algorithm with measured/predicted evidence and rejections."""
    if operation_category not in VALID_CATEGORIES:
        raise ValueError(
            f"Invalid operation_category '{operation_category}'. Must be one of {sorted(VALID_CATEGORIES)}."
        )
    if preference not in {"pqc", "hybrid", "classical", "any"}:
        raise ValueError(f"Invalid preference '{preference}'.")

    pool: list[dict[str, object]] = []
    if operation_category == "hashing":
        pool = list(HASH_STANDARDS)
    else:
        for s in CRYPTO_STANDARDS:
            if s.primitive_type == operation_category:
                pool.append(
                    {
                        "algorithm": s.algorithm,
                        "family": s.family,
                        "primitive_type": s.primitive_type,
                        "standard_ref": s.standard_ref,
                        "quantum_status": s.quantum_status,
                        "nist_category": s.nist_category,
                        "public_key_bytes": s.public_key_bytes,
                        "private_key_bytes": s.private_key_bytes,
                        "signature_bytes": s.signature_bytes,
                        "ciphertext_bytes": s.ciphertext_bytes,
                        "shared_secret_bytes": s.shared_secret_bytes,
                        "recommended_replacement": s.recommended_replacement,
                    }
                )

    candidates: list[dict[str, object]] = []
    rejected: list[dict[str, object]] = []
    primary_op = PRIMARY_OP[operation_category]

    for spec in pool:
        alg = str(spec["algorithm"])
        q_status = str(spec["quantum_status"])
        nist_cat = spec["nist_category"]
        artifact_size = spec["signature_bytes"] or spec["ciphertext_bytes"] or 0

        measured = _lookup_measured_metrics(db, alg, primary_op)
        predicted = None if measured else _try_predict_latency(db, spec)

        latency_ms: float | None = None
        evidence_origin = "standards_only"
        if measured:
            latency_ms = float(measured["mean_ms"])
            evidence_origin = "measured"
        elif predicted:
            latency_ms = float(predicted["predicted_value"])
            evidence_origin = "predicted"

        # Apply constraint filtering
        rejection_reasons: list[str] = []
        if compliance_mode == "strict_fips_203_204_205" and q_status == "vulnerable":
            rejection_reasons.append("Violates strict PQC compliance (Shor-vulnerable classical primitive).")
        if preference == "pqc" and q_status == "vulnerable":
            rejection_reasons.append("Excluded by PQC preference (quantum-vulnerable).")
        if preference == "classical" and q_status == "quantum_safe" and operation_category != "symmetric_aead":
            rejection_reasons.append("Excluded by classical-only preference.")
        if nist_cat is not None and int(nist_cat) < min_nist_level:
            rejection_reasons.append(f"NIST category {nist_cat} below required level {min_nist_level}.")
        if max_artifact_bytes is not None and int(artifact_size) > max_artifact_bytes:
            rejection_reasons.append(f"Artifact size {artifact_size} B exceeds max {max_artifact_bytes} B.")
        if max_latency_ms is not None and latency_ms is not None and latency_ms > max_latency_ms:
            rejection_reasons.append(f"Latency {latency_ms:.3f} ms ({evidence_origin}) exceeds max {max_latency_ms} ms.")

        entry = {
            **spec,
            "artifact_bytes": int(artifact_size),
            "latency_ms": round(latency_ms, 4) if latency_ms is not None else None,
            "evidence_origin": evidence_origin,
            "measured_details": measured,
            "ai_prediction_details": (
                {
                    "predicted_ms": predicted["predicted_value"],
                    "model_provenance": predicted["model_provenance"],
                    "attribution_notice": predicted["explanation"]["attribution_notice"],
                }
                if predicted
                else None
            ),
        }

        if rejection_reasons:
            rejected.append({**entry, "rejection_reasons": rejection_reasons})
        else:
            # Deterministic suitability score (standards first, then latency & size)
            q_bonus = 100.0 if q_status == "quantum_safe" else (60.0 if q_status == "grover_reduced" else 10.0)
            lat_penalty = min(40.0, (latency_ms or 1.0) * 0.1)
            size_penalty = min(20.0, int(artifact_size) / 2000.0)
            entry["suitability_score"] = round(q_bonus - lat_penalty - size_penalty, 2)
            candidates.append(entry)

    candidates.sort(key=lambda c: float(c["suitability_score"]), reverse=True)
    top = candidates[0] if candidates else None
    alternatives = candidates[1:4] if len(candidates) > 1 else []

    evidence_level = (
        str(top["evidence_origin"]) if top else "none"
    )
    reasons = []
    if top:
        reasons.append(f"Matches category '{operation_category}' and preference '{preference}'.")
        reasons.append(f"Authoritative reference: {top['standard_ref']} (quantum_status={top['quantum_status']}).")
        if top["evidence_origin"] == "measured":
            reasons.append(f"Backed by local measured benchmark latency ({top['latency_ms']} ms).")
        elif top["evidence_origin"] == "predicted":
            reasons.append(f"Latency estimated via registered AI model ({top['latency_ms']} ms; not a security proof).")
        else:
            reasons.append("No local benchmark or AI prediction available; ranked by NIST standards metadata.")
        if preference == "hybrid" and operation_category == "kem_or_kex":
            reasons.append("For hybrid TLS key exchange, pair ML-KEM-768 with X25519 (X25519MLKEM768).")

    rec_id = str(uuid.uuid4())
    created_at = datetime.now(timezone.utc).isoformat()
    constraints = {
        "use_case": use_case,
        "min_nist_level": min_nist_level,
        "max_latency_ms": max_latency_ms,
        "max_artifact_bytes": max_artifact_bytes,
        "compliance_mode": compliance_mode,
    }
    result = {
        "recommendation_id": rec_id,
        "operation_category": operation_category,
        "preference": preference,
        "constraints": constraints,
        "recommended": top,
        "alternatives": alternatives,
        "rejected_candidates": rejected,
        "evidence_level": evidence_level,
        "reasons": reasons,
        "limitations": (
            "Recommendations enforce NIST FIPS 203/204/205 category boundaries. "
            "AI predictions estimate performance only and never establish mathematical cryptographic security."
        ),
        "created_at": created_at,
    }

    db.execute(
        """
        INSERT INTO decision_recommendations (
            recommendation_id, operation_category, preference, constraints_json,
            recommended_algorithm, evidence_level, result_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            rec_id,
            operation_category,
            preference,
            json.dumps(constraints),
            str(top["algorithm"]) if top else None,
            evidence_level,
            json.dumps(result),
            created_at,
        ),
    )
    db.commit()
    return result


def recommend_for_enterprise(
    db: sqlite3.Connection,
    *,
    min_nist_level: int = 3,
    preference: str = "pqc",
    max_latency_ms: float | None = None,
) -> dict[str, object]:
    """Generate explainable enterprise migration recommendations driven by inventory, PKIGRAPH & policies."""
    from app.enterprise.inventory import sync_inventory_from_existing_tables
    from app.enterprise.policy import evaluate_policy
    from app.graph.engine import build_trust_graph

    sync_inventory_from_existing_tables(db)
    ent_assets = db.execute("SELECT * FROM enterprise_assets").fetchall()
    policy_eval = evaluate_policy(db)
    graph_res = build_trust_graph(db)
    bottlenecks = graph_res["metrics"].get("migration_bottlenecks", [])  # type: ignore[union-attr]

    families = {r["algorithm_family"] for r in ent_assets}
    kem_needed = bool(families & {"X25519", "TLS", "RSA"})
    sig_needed = bool(families & {"RSA", "ECC"}) or not ent_assets

    kem_rec = (
        recommend_cryptographic_algorithm(
            db,
            operation_category="kem_or_kex",
            use_case="Enterprise Key Establishment Migration",
            min_nist_level=min_nist_level,
            max_latency_ms=max_latency_ms,
            preference=preference,
        )
        if kem_needed
        else None
    )
    sig_rec = (
        recommend_cryptographic_algorithm(
            db,
            operation_category="signature",
            use_case="Enterprise X.509 & Code-Signing Migration",
            min_nist_level=min_nist_level,
            max_latency_ms=max_latency_ms,
            preference=preference,
        )
        if sig_needed
        else None
    )

    return {
        "enterprise_asset_count": len(ent_assets),
        "observed_families": sorted(families),
        "policy_name": policy_eval["policy_name"],
        "policy_violations_count": policy_eval["violation_count"],
        "graph_bottlenecks": bottlenecks[:5],
        "kem_recommendation": kem_rec,
        "signature_recommendation": sig_rec,
        "evidence_note": (
            "Recommendations combine observed SQLite enterprise inventory, NetworkX PKIGRAPH bottlenecks, "
            "active crypto-agility policy evaluation, and Phase 5.5 Decision Intelligence."
        ),
    }
