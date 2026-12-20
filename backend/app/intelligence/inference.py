"""Persistent AI Inference Engine with strict schema validation and TreeSHAP attributions."""

from datetime import datetime, timezone
import json
import sqlite3
import time
import uuid

import numpy as np
import xgboost as xgb

from app.intelligence.classical_models import PureNumpyRandomForestRegressor
from app.intelligence.registry import load_booster_verified, load_json_model_verified

TASK_SCHEMAS: dict[str, dict[str, object]] = {
    "benchmark_latency_regression": {
        "schema_version": "latency_v1",
        "feature_names": [
            "primitive_type_code",
            "operation_code",
            "public_key_bytes",
            "private_key_bytes",
            "artifact_bytes",
        ],
        "unit": "ms",
    },
    "migration_priority_prediction": {
        "schema_version": "migration_v1",
        "feature_names": [
            "criticality_level",
            "dependencies_count",
            "before_risk_score",
            "estimated_effort_days",
        ],
        "unit": "priority_score",
    },
}


def run_verified_prediction(
    db: sqlite3.Connection,
    *,
    task_name: str,
    features: dict[str, float],
    feature_schema_version: str | None = None,
    model_id: str | None = None,
    version: int | None = None,
    model_family: str | None = None,
    target_entity: str = "interactive_query",
) -> dict[str, object]:
    """Validate feature schema, load verified .ubj or .json model, compute prediction + attributions, and persist."""
    if task_name not in TASK_SCHEMAS:
        raise ValueError(f"Unsupported prediction task '{task_name}'. Supported: {list(TASK_SCHEMAS)}")

    spec = TASK_SCHEMAS[task_name]
    expected_schema = str(spec["schema_version"])
    expected_features: list[str] = spec["feature_names"]  # type: ignore[assignment]

    if feature_schema_version and feature_schema_version != expected_schema:
        raise ValueError(
            f"Feature schema mismatch: expected '{expected_schema}', got '{feature_schema_version}'."
        )

    missing = [f for f in expected_features if f not in features]
    extra = [f for f in features if f not in expected_features]
    if missing or extra:
        raise ValueError(f"Feature keys mismatch. Missing={missing}, Unexpected={extra}")

    use_rf = (model_family or "").lower() in {"random_forest", "rf"}
    if model_id:
        row = db.execute("SELECT artifact_path FROM ai_models WHERE model_id = ?", (model_id,)).fetchone()
        if row and str(row["artifact_path"]).endswith(".json"):
            use_rf = True

    row_vec = np.array([[float(features[k]) for k in expected_features]], dtype=np.float32)
    t0 = time.perf_counter_ns()

    if use_rf:
        payload, model_meta = load_json_model_verified(
            db,
            model_name="benchmark_latency_rf" if task_name == "benchmark_latency_regression" else None,
            model_id=model_id,
            version=version,
        )
        if model_meta["feature_schema_version"] != expected_schema:
            raise ValueError(
                f"Registered model schema '{model_meta['feature_schema_version']}' does not match '{expected_schema}'."
            )
        rf = PureNumpyRandomForestRegressor.from_dict(payload)
        pred_val = float(rf.predict(row_vec)[0])
        exec_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 4)
        explanation = {
            "feature_schema_version": expected_schema,
            "inputs": features,
            "feature_importances_global": {
                name: round(float(val), 4) for name, val in zip(expected_features, rf.feature_importances_)
            },
            "shap_consistent": None,
            "attribution_notice": "Global Random Forest impurity-decrease importances; not causal or cryptographic security.",
        }
    else:
        booster, model_meta = load_booster_verified(
            db,
            task_name=task_name,
            model_id=model_id,
            version=version,
        )
        if model_meta["feature_schema_version"] != expected_schema:
            raise ValueError(
                f"Registered model schema '{model_meta['feature_schema_version']}' does not match '{expected_schema}'."
            )
        dmat = xgb.DMatrix(row_vec, feature_names=expected_features)
        pred_val = float(booster.predict(dmat)[0])
        contribs = booster.predict(dmat, pred_contribs=True)[0]
        exec_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 4)

        expected_value = float(contribs[-1])
        feature_contribs = {
            name: round(float(val), 6) for name, val in zip(expected_features, contribs[:-1])
        }
        reconstructed = expected_value + sum(float(val) for val in contribs[:-1])
        reconstruction_error = abs(reconstructed - pred_val)
        explanation = {
            "feature_schema_version": expected_schema,
            "inputs": features,
            "expected_value": round(expected_value, 6),
            "feature_contributions": feature_contribs,
            "reconstructed_prediction": round(reconstructed, 6),
            "reconstruction_error": round(reconstruction_error, 8),
            "shap_consistent": reconstruction_error < 1e-3,
            "attribution_notice": "TreeSHAP feature attributions explain model output only, not causal or cryptographic security.",
        }

    # Link to latest matching experiment_id for FK integrity
    exp_row = db.execute(
        "SELECT experiment_id FROM ai_experiments WHERE task_name = ? ORDER BY created_at DESC LIMIT 1",
        (task_name,),
    ).fetchone()
    if exp_row is None:
        raise LookupError(f"No parent ai_experiments row found for task '{task_name}'.")

    pred_id = str(uuid.uuid4())
    created_at = datetime.now(timezone.utc).isoformat()

    db.execute(
        """
        INSERT INTO ai_predictions (
            prediction_id, experiment_id, model_id, model_version, execution_ms,
            target_entity, predicted_value, confidence, explanation_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            pred_id,
            exp_row["experiment_id"],
            model_meta["model_id"],
            model_meta["version"],
            exec_ms,
            target_entity,
            str(round(pred_val, 6)),
            None,
            json.dumps(explanation),
            created_at,
        ),
    )
    db.commit()

    return {
        "prediction_id": pred_id,
        "task_name": task_name,
        "unit": spec["unit"],
        "predicted_value": round(pred_val, 6),
        "execution_ms": exec_ms,
        "model_provenance": {
            "model_id": model_meta["model_id"],
            "model_name": model_meta["model_name"],
            "model_family": model_meta["model_family"],
            "version": model_meta["version"],
            "dataset_provenance": model_meta["dataset_provenance"],
            "sha256": model_meta["sha256"],
        },
        "explanation": explanation,
        "created_at": created_at,
    }


def list_predictions(db: sqlite3.Connection, limit: int = 30) -> list[dict[str, object]]:
    rows = db.execute(
        "SELECT * FROM ai_predictions ORDER BY created_at DESC LIMIT ?",
        (limit,),
    ).fetchall()
    return [
        {**dict(r), "explanation": json.loads(r["explanation_json"])}
        for r in rows
    ]
