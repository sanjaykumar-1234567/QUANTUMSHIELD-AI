"""Multi-Objective Optimization & Pareto-Front Engine."""

from datetime import datetime, timezone
import json
import sqlite3
import uuid

from app.crypto.standards import CRYPTO_STANDARDS
from app.decision.recommender import PRIMARY_OP, _lookup_measured_metrics, _try_predict_latency

COMPLEXITY_ESTIMATE: dict[str, float] = {
    "AES-256-GCM": 1.5,
    "AES-128-GCM": 1.0,
    "X25519": 2.0,
    "ECDSA-P256": 2.5,
    "RSA-2048": 3.0,
    "RSA-4096": 3.5,
    "ML-KEM-512": 4.5,
    "ML-KEM-768": 5.0,
    "ML-KEM-1024": 5.5,
    "ML-DSA-44": 6.0,
    "ML-DSA-65": 6.5,
    "ML-DSA-87": 7.0,
    "SLH-DSA-SHA2-128s": 8.0,
    "SLH-DSA-SHA2-256s": 9.0,
}

QUANTUM_SCORE: dict[str, float] = {
    "quantum_safe": 100.0,
    "grover_reduced": 55.0,
    "vulnerable": 10.0,
}


def _is_dominated(cand: dict[str, float], other: dict[str, float]) -> bool:
    """Return True if `other` dominates `cand` (<= on minimize objs, >= on maximize quantum_score)."""
    min_keys = ("latency_ms", "public_key_bytes", "artifact_bytes", "migration_complexity")
    le_all = all(other[k] <= cand[k] for k in min_keys) and other["quantum_score"] >= cand["quantum_score"]
    lt_one = any(other[k] < cand[k] for k in min_keys) or other["quantum_score"] > cand["quantum_score"]
    return le_all and lt_one


def run_multi_objective_optimization(
    db: sqlite3.Connection,
    *,
    operation_category: str = "signature",
    weights: dict[str, float] | None = None,
) -> dict[str, object]:
    """Evaluate candidates across latency, key/artifact sizes, complexity, and quantum safety + Pareto front."""
    if operation_category not in {"kem_or_kex", "signature", "symmetric_aead"}:
        raise ValueError("operation_category must be one of: kem_or_kex, signature, symmetric_aead.")

    w = {
        "latency": 0.25,
        "pubkey_size": 0.15,
        "artifact_size": 0.20,
        "complexity": 0.15,
        "quantum_safety": 0.25,
    }
    if weights:
        for k in w:
            if k in weights:
                w[k] = max(0.0, float(weights[k]))
    w_sum = sum(w.values()) or 1.0
    w = {k: round(v / w_sum, 4) for k, v in w.items()}

    primary_op = PRIMARY_OP[operation_category]
    candidates: list[dict[str, object]] = []
    excluded: list[dict[str, object]] = []

    for s in CRYPTO_STANDARDS:
        if s.primitive_type != operation_category:
            continue
        spec_dict = {
            "algorithm": s.algorithm,
            "primitive_type": s.primitive_type,
            "public_key_bytes": s.public_key_bytes,
            "private_key_bytes": s.private_key_bytes,
            "signature_bytes": s.signature_bytes,
            "ciphertext_bytes": s.ciphertext_bytes,
        }
        measured = _lookup_measured_metrics(db, s.algorithm, primary_op)
        predicted = None if measured else _try_predict_latency(db, spec_dict)

        if measured:
            lat = float(measured["mean_ms"])
            origin = "measured"
        elif predicted:
            lat = float(predicted["predicted_value"])
            origin = "predicted"
        else:
            excluded.append({"algorithm": s.algorithm, "reason": "No measured or AI-predicted latency available (not fabricated)."})
            continue

        pub_b = float(s.public_key_bytes or 0)
        art_b = float(s.signature_bytes or s.ciphertext_bytes or 0)
        comp = COMPLEXITY_ESTIMATE.get(s.algorithm, 5.0)
        q_sc = QUANTUM_SCORE.get(s.quantum_status, 10.0)

        candidates.append(
            {
                "algorithm": s.algorithm,
                "standard_ref": s.standard_ref,
                "quantum_status": s.quantum_status,
                "latency_ms": round(lat, 4),
                "public_key_bytes": int(pub_b),
                "artifact_bytes": int(art_b),
                "migration_complexity": comp,
                "quantum_score": q_sc,
                "evidence_origin": origin,
            }
        )

    if not candidates:
        return {
            "status": "no_evaluable_candidates",
            "operation_category": operation_category,
            "weights": w,
            "candidates": [],
            "pareto_front": [],
            "excluded": excluded,
        }

    # Min-max normalization for weighted scoring
    def _norm(key: str, invert: bool = False) -> list[float]:
        vals = [float(c[key]) for c in candidates]
        lo, hi = min(vals), max(vals)
        if hi - lo < 1e-9:
            return [1.0 for _ in vals]
        return [((hi - v) / (hi - lo) if invert else (v - lo) / (hi - lo)) for v in vals]

    n_lat = _norm("latency_ms", invert=True)
    n_pub = _norm("public_key_bytes", invert=True)
    n_art = _norm("artifact_bytes", invert=True)
    n_comp = _norm("migration_complexity", invert=True)
    n_q = _norm("quantum_score", invert=False)

    for i, c in enumerate(candidates):
        obj_vec = {
            "latency_ms": float(c["latency_ms"]),
            "public_key_bytes": float(c["public_key_bytes"]),
            "artifact_bytes": float(c["artifact_bytes"]),
            "migration_complexity": float(c["migration_complexity"]),
            "quantum_score": float(c["quantum_score"]),
        }
        is_pareto = not any(
            _is_dominated(
                obj_vec,
                {
                    "latency_ms": float(o["latency_ms"]),
                    "public_key_bytes": float(o["public_key_bytes"]),
                    "artifact_bytes": float(o["artifact_bytes"]),
                    "migration_complexity": float(o["migration_complexity"]),
                    "quantum_score": float(o["quantum_score"]),
                },
            )
            for j, o in enumerate(candidates)
            if i != j
        )
        score = (
            w["latency"] * n_lat[i]
            + w["pubkey_size"] * n_pub[i]
            + w["artifact_size"] * n_art[i]
            + w["complexity"] * n_comp[i]
            + w["quantum_safety"] * n_q[i]
        )
        c["is_pareto_optimal"] = is_pareto
        c["weighted_score"] = round(score * 100.0, 2)

    candidates.sort(key=lambda x: float(x["weighted_score"]), reverse=True)
    pareto_front = [c for c in candidates if c["is_pareto_optimal"]]

    # Sensitivity check: what happens if latency weight is doubled?
    sens_winner = candidates[0]["algorithm"]
    if len(candidates) > 1:
        alt_scores = [
            (
                c["algorithm"],
                (w["latency"] * 2.0) * n_lat[idx]
                + w["pubkey_size"] * n_pub[idx]
                + w["artifact_size"] * n_art[idx]
                + w["complexity"] * n_comp[idx]
                + w["quantum_safety"] * n_q[idx],
            )
            for idx, c in enumerate(candidates)
        ]
        sens_winner = max(alt_scores, key=lambda t: t[1])[0]

    opt_id = str(uuid.uuid4())
    created_at = datetime.now(timezone.utc).isoformat()
    result = {
        "optimization_id": opt_id,
        "status": "optimized",
        "operation_category": operation_category,
        "weights": w,
        "winner": candidates[0],
        "pareto_front": pareto_front,
        "candidates": candidates,
        "excluded": excluded,
        "sensitivity": {
            "latency_2x_winner": sens_winner,
            "stable_under_latency_2x": sens_winner == candidates[0]["algorithm"],
        },
        "created_at": created_at,
    }

    db.execute(
        """
        INSERT INTO decision_optimizations (
            optimization_id, operation_category, weights_json, pareto_count,
            candidate_count, result_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            opt_id,
            operation_category,
            json.dumps(w),
            len(pareto_front),
            len(candidates),
            json.dumps(result),
            created_at,
        ),
    )
    db.commit()
    return result
