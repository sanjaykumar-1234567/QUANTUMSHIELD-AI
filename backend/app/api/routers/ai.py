"""Explainable AI Intelligence, Model Registry & Inference API endpoints."""

import json
import sqlite3
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from app.database.session import get_db
from app.intelligence.dataset_audit import audit_ai_datasets
from app.intelligence.dl_models import (
    check_1d_cnn_side_channel_readiness,
    get_dl_capabilities,
    predict_with_mlp,
    run_autoencoder_anomaly_experiment,
    run_mlp_latency_experiment,
)
from app.intelligence.experiments import (
    run_isolation_forest_experiment,
    run_latency_regression_experiment,
    run_migration_priority_experiment,
    run_model_comparison,
    run_performance_anomaly_detection,
    run_random_forest_latency_experiment,
)
from app.intelligence.inference import list_predictions, run_verified_prediction
from app.intelligence.registry import get_registered_model, list_registered_models

router = APIRouter(prefix="/ai", tags=["ai"])


class PredictRequest(BaseModel):
    task_name: str = Field(..., description="benchmark_latency_regression | migration_priority_prediction")
    features: dict[str, float]
    feature_schema_version: str | None = None
    model_id: str | None = None
    version: int | None = None
    model_family: str | None = Field(default=None, description="xgboost | random_forest")
    target_entity: str = "interactive_query"


@router.get("/datasets")
def get_ai_dataset_audit(db: sqlite3.Connection = Depends(get_db)):
    return audit_ai_datasets(db)


@router.post("/experiments/latency")
def train_latency_baseline(
    random_seed: int = Query(default=42, ge=0, le=99999),
    db: sqlite3.Connection = Depends(get_db),
):
    return run_latency_regression_experiment(db, random_seed=random_seed)


@router.post("/experiments/anomalies")
def evaluate_performance_anomalies(db: sqlite3.Connection = Depends(get_db)):
    return run_performance_anomaly_detection(db)


@router.post("/experiments/migration-priority")
def train_migration_priority_baseline(
    random_seed: int = Query(default=42, ge=0, le=99999),
    db: sqlite3.Connection = Depends(get_db),
):
    return run_migration_priority_experiment(db, random_seed=random_seed)


@router.post("/experiments/random-forest")
def train_random_forest_baseline(
    random_seed: int = Query(default=42, ge=0, le=99999),
    db: sqlite3.Connection = Depends(get_db),
):
    return run_random_forest_latency_experiment(db, random_seed=random_seed)


@router.post("/experiments/isolation-forest")
def train_isolation_forest_anomalies(
    contamination: float = Query(default=0.1, ge=0.01, le=0.49),
    random_seed: int = Query(default=42, ge=0, le=99999),
    db: sqlite3.Connection = Depends(get_db),
):
    return run_isolation_forest_experiment(db, contamination=contamination, random_seed=random_seed)


@router.post("/compare")
def compare_models(
    random_seed: int = Query(default=42, ge=0, le=99999),
    db: sqlite3.Connection = Depends(get_db),
):
    return run_model_comparison(db, random_seed=random_seed)


@router.get("/anomalies/history")
def list_anomaly_history(
    limit: int = Query(default=15, ge=1, le=50),
    db: sqlite3.Connection = Depends(get_db),
):
    rows = db.execute(
        "SELECT * FROM ai_experiments WHERE task_name = 'benchmark_anomaly_detection' ORDER BY created_at DESC LIMIT ?",
        (limit,),
    ).fetchall()
    return {
        "count": len(rows),
        "runs": [
            {
                "experiment_id": r["experiment_id"],
                "model_family": r["model_family"],
                "metrics": json.loads(r["metrics_json"]),
                "anomalies": json.loads(r["feature_importance_json"]).get("anomalies_top", []),
                "limitations": r["limitations"],
                "created_at": r["created_at"],
            }
            for r in rows
        ],
    }


@router.get("/experiments")
def list_ai_experiments(
    limit: int = Query(default=20, ge=1, le=100),
    db: sqlite3.Connection = Depends(get_db),
):
    rows = db.execute(
        "SELECT * FROM ai_experiments ORDER BY created_at DESC LIMIT ?",
        (limit,),
    ).fetchall()
    exps = [
        {
            **dict(r),
            "metrics": json.loads(r["metrics_json"]),
            "feature_importance": json.loads(r["feature_importance_json"]),
            "shap_summary": json.loads(r["shap_summary_json"]) if r["shap_summary_json"] else None,
        }
        for r in rows
    ]
    return {"count": len(exps), "experiments": exps}


@router.get("/models")
def get_models(
    limit: int = Query(default=50, ge=1, le=100),
    db: sqlite3.Connection = Depends(get_db),
):
    models = list_registered_models(db, limit=limit)
    return {"count": len(models), "models": models}


@router.get("/models/{model_id}")
def get_model_detail(model_id: str, db: sqlite3.Connection = Depends(get_db)):
    model = get_registered_model(db, model_id)
    if model is None:
        raise HTTPException(status_code=404, detail=f"Model '{model_id}' not found.")
    return model


@router.post("/predict")
def predict(req: PredictRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return run_verified_prediction(
            db,
            task_name=req.task_name,
            features=req.features,
            feature_schema_version=req.feature_schema_version,
            model_id=req.model_id,
            version=req.version,
            model_family=req.model_family,
            target_entity=req.target_entity,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except (ValueError, FileNotFoundError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/predictions")
def get_prediction_history(
    limit: int = Query(default=30, ge=1, le=100),
    db: sqlite3.Connection = Depends(get_db),
):
    preds = list_predictions(db, limit=limit)
    return {"count": len(preds), "predictions": preds}


# --- Deep Learning Research Engine Endpoints ---

class DlMlpPredictRequest(BaseModel):
    features: dict[str, float]
    version: int | None = None
    target_entity: str = "dl_interactive_query"


@router.get("/dl/capabilities")
def dl_capabilities():
    return get_dl_capabilities()


@router.post("/dl/mlp/train")
def train_dl_mlp(
    epochs: int = Query(default=120, ge=10, le=500),
    patience: int = Query(default=15, ge=3, le=50),
    random_seed: int = Query(default=42, ge=0, le=99999),
    db: sqlite3.Connection = Depends(get_db),
):
    try:
        return run_mlp_latency_experiment(db, random_seed=random_seed, epochs=epochs, patience=patience)
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.post("/dl/mlp/predict")
def predict_dl_mlp(req: DlMlpPredictRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return predict_with_mlp(db, features=req.features, version=req.version, target_entity=req.target_entity)
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except (ValueError, FileNotFoundError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/dl/autoencoder/train")
def train_dl_autoencoder(
    contamination: float = Query(default=0.1, ge=0.01, le=0.49),
    epochs: int = Query(default=80, ge=10, le=300),
    random_seed: int = Query(default=42, ge=0, le=99999),
    db: sqlite3.Connection = Depends(get_db),
):
    try:
        return run_autoencoder_anomaly_experiment(db, contamination=contamination, epochs=epochs, random_seed=random_seed)
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.get("/dl/models")
def list_dl_models(db: sqlite3.Connection = Depends(get_db)):
    models = [m for m in list_registered_models(db, limit=100) if "PyTorch" in str(m["model_family"])]
    return {"count": len(models), "models": models}


@router.get("/dl/experiments")
def list_dl_experiments(db: sqlite3.Connection = Depends(get_db)):
    rows = db.execute(
        "SELECT * FROM ai_experiments WHERE task_name LIKE 'benchmark_%dl_%' ORDER BY created_at DESC LIMIT 20"
    ).fetchall()
    return {
        "count": len(rows),
        "experiments": [
            {
                **dict(r),
                "metrics": json.loads(r["metrics_json"]),
                "details": json.loads(r["feature_importance_json"]),
            }
            for r in rows
        ],
    }


@router.get("/dl/side-channel-readiness")
def dl_side_channel_readiness(db: sqlite3.Connection = Depends(get_db)):
    return check_1d_cnn_side_channel_readiness(db)
