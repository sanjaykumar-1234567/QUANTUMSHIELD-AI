"""Defensive Side-Channel Research Lab & LEAKLAB AI API endpoints."""

from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import uuid
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field

from app.api.routers.reports import _build_minimal_pdf
from app.database.session import get_db
from app.side_channel.aes_hd_audit import load_aes_hd_audit_report
from app.side_channel.analyzer import analyze_trace_file, list_available_trace_datasets
from app.side_channel.datasets import acquire_public_dataset, create_working_subset, get_dataset_catalog, register_dataset
from app.side_channel.ml_dl import (
    create_defensive_assessment,
    start_background_training_job,
    train_side_channel_model,
)
from app.side_channel.stats import run_statistical_analysis

router = APIRouter(prefix="/side-channel", tags=["side-channel"])


class TraceAnalyzeRequest(BaseModel):
    file_path: str
    provenance: str = "local_user_import"
    license_name: str = "Verify upstream dataset license"
    random_seed: int = 42


@router.get("/datasets")
def get_side_channel_datasets(db: sqlite3.Connection = Depends(get_db)):
    return list_available_trace_datasets(db)


@router.post("/analyze")
def analyze_side_channel_traces(req: TraceAnalyzeRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return analyze_trace_file(
            db,
            req.file_path,
            provenance=req.provenance,
            license_name=req.license_name,
            random_seed=req.random_seed,
        )
    except (FileNotFoundError, ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/experiments")
def list_side_channel_experiments(
    limit: int = Query(default=10, ge=1, le=50),
    db: sqlite3.Connection = Depends(get_db),
):
    rows = db.execute(
        "SELECT * FROM side_channel_experiments ORDER BY created_at DESC LIMIT ?",
        (limit,),
    ).fetchall()
    return {
        "count": len(rows),
        "experiments": [
            {
                **dict(r),
                "metrics": json.loads(r["metrics_json"]),
                "leakage_summary": json.loads(r["leakage_summary_json"]),
            }
            for r in rows
        ],
    }


class DatasetAcquireRequest(BaseModel):
    dataset_key: str
    confirm_download: bool = False
    allow_large_download: bool = False
    expected_sha256: str | None = None


class DatasetRegisterRequest(BaseModel):
    file_path: str
    name: str | None = None
    provenance: str = "local_user_import"
    license_name: str = "Verify upstream dataset license"
    max_traces: int = Field(default=2000, ge=10, le=20000)
    max_samples: int = Field(default=1000, ge=10, le=10000)


class PreprocessingSaveRequest(BaseModel):
    name: str
    window_start: int = 0
    window_end: int | None = None
    downsample_step: int = Field(default=1, ge=1, le=50)
    center_mean: bool = False
    standardize: bool = True


class StatAnalysisRequest(BaseModel):
    dataset_id: str
    threshold: float = Field(default=4.5, gt=0.0, le=50.0)
    max_traces: int = Field(default=2000, ge=10, le=20000)
    max_samples: int = Field(default=1000, ge=10, le=10000)
    window_start: int = 0
    window_end: int | None = None
    downsample_step: int = 1
    center_mean: bool = False
    standardize: bool = True


class TrainModelRequest(BaseModel):
    dataset_id: str
    model_family: str = "nearest_centroid"
    max_traces: int = Field(default=1000, ge=10, le=10000)
    max_samples: int = Field(default=400, ge=10, le=5000)
    epochs: int = Field(default=20, ge=5, le=100)
    batch_size: int = Field(default=32, ge=4, le=256)
    random_seed: int = 42
    async_job: bool = False


class AssessmentRequest(BaseModel):
    dataset_id: str
    enterprise_asset_id: str | None = None


@router.get("/catalog")
def side_channel_catalog():
    return {"catalog": get_dataset_catalog()}


@router.post("/datasets/acquire")
def acquire_dataset(req: DatasetAcquireRequest):
    try:
        return acquire_public_dataset(
            dataset_key=req.dataset_key,
            confirm_download=req.confirm_download,
            allow_large_download=req.allow_large_download,
            expected_sha256=req.expected_sha256,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/datasets/register")
def register_side_channel_dataset(req: DatasetRegisterRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return register_dataset(
            db,
            file_path_str=req.file_path,
            name=req.name,
            provenance=req.provenance,
            license_name=req.license_name,
            max_traces=req.max_traces,
            max_samples=req.max_samples,
        )
    except (FileNotFoundError, ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/datasets/{dataset_id}/inspect")
def inspect_dataset(dataset_id: str, db: sqlite3.Connection = Depends(get_db)):
    row = db.execute("SELECT * FROM side_channel_datasets WHERE dataset_id = ?", (dataset_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail=f"Dataset '{dataset_id}' not found.")
    return {**dict(row), "summary": json.loads(row["summary_json"])}


@router.get("/datasets/{dataset_id}/preview")
def preview_dataset(dataset_id: str, db: sqlite3.Connection = Depends(get_db)):
    row = db.execute("SELECT * FROM side_channel_datasets WHERE dataset_id = ?", (dataset_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail=f"Dataset '{dataset_id}' not found.")
    summary = json.loads(row["summary_json"])
    return {
        "dataset_id": dataset_id,
        "name": row["name"],
        "trace_count": row["trace_count"],
        "trace_length": row["trace_length"],
        "mean_trace_preview": summary.get("mean_trace_preview", []),
        "label_distribution": summary.get("label_distribution", {}),
    }


class SubsetCreateRequest(BaseModel):
    subset_traces: int = Field(default=2000, ge=50, le=10000)
    random_seed: int = 42


@router.post("/datasets/{dataset_id}/subset")
def create_dataset_subset(dataset_id: str, req: SubsetCreateRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return create_working_subset(
            db,
            dataset_id=dataset_id,
            subset_traces=req.subset_traces,
            random_seed=req.random_seed,
        )
    except (FileNotFoundError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/preprocessing")
def save_preprocessing_config(req: PreprocessingSaveRequest, db: sqlite3.Connection = Depends(get_db)):
    cid = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()
    cfg = req.model_dump()
    db.execute(
        "INSERT INTO leaklab_preprocessing_configs (config_id, name, config_json, created_at) VALUES (?, ?, ?, ?)",
        (cid, req.name, json.dumps(cfg), now_iso),
    )
    db.commit()
    return {"config_id": cid, "config": cfg, "created_at": now_iso}


@router.post("/analysis/{method}")
def run_stat_analysis(method: str, req: StatAnalysisRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return run_statistical_analysis(
            db,
            dataset_id=req.dataset_id,
            method=method,
            threshold=req.threshold,
            max_traces=req.max_traces,
            max_samples=req.max_samples,
            window_start=req.window_start,
            window_end=req.window_end,
            downsample_step=req.downsample_step,
            center_mean=req.center_mean,
            standardize=req.standardize,
        )
    except (FileNotFoundError, ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/experiments/train")
def train_leaklab_model(req: TrainModelRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        if req.async_job:
            return start_background_training_job(
                db,
                dataset_id=req.dataset_id,
                model_family=req.model_family,
                max_traces=req.max_traces,
                max_samples=req.max_samples,
                epochs=req.epochs,
                random_seed=req.random_seed,
            )
        return train_side_channel_model(
            db,
            dataset_id=req.dataset_id,
            model_family=req.model_family,
            max_traces=req.max_traces,
            max_samples=req.max_samples,
            epochs=req.epochs,
            batch_size=req.batch_size,
            random_seed=req.random_seed,
        )
    except (FileNotFoundError, ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/jobs/{job_id}")
def get_training_job_status(job_id: str, db: sqlite3.Connection = Depends(get_db)):
    row = db.execute("SELECT * FROM leaklab_training_jobs WHERE job_id = ?", (job_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail=f"Training job '{job_id}' not found.")
    return {
        **dict(row),
        "result": json.loads(row["result_json"]) if row["result_json"] else None,
    }


@router.get("/experiments/compare")
def compare_side_channel_experiments(db: sqlite3.Connection = Depends(get_db)):
    rows = db.execute("SELECT * FROM side_channel_experiments ORDER BY created_at DESC LIMIT 30").fetchall()
    return {
        "count": len(rows),
        "experiments": [
            {
                "experiment_id": r["experiment_id"],
                "dataset_id": r["dataset_id"],
                "method": r["method"],
                "train_size": r["train_size"],
                "val_size": r["val_size"],
                "metrics": json.loads(r["metrics_json"]),
                "leakage_summary": json.loads(r["leakage_summary_json"]),
                "created_at": r["created_at"],
            }
            for r in rows
        ],
    }


@router.get("/models")
def list_side_channel_models(db: sqlite3.Connection = Depends(get_db)):
    rows = db.execute(
        "SELECT model_id, model_name, model_family, version, status, metrics_json, sha256, created_at FROM ai_models WHERE task_name = 'side_channel_leakage_classification' ORDER BY created_at DESC LIMIT 30"
    ).fetchall()
    return {
        "count": len(rows),
        "models": [{**dict(r), "metrics": json.loads(r["metrics_json"])} for r in rows],
    }


@router.post("/assessments")
def create_leakage_assessment(req: AssessmentRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return create_defensive_assessment(db, dataset_id=req.dataset_id, enterprise_asset_id=req.enterprise_asset_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/assessments")
def list_leakage_assessments(db: sqlite3.Connection = Depends(get_db)):
    rows = db.execute("SELECT * FROM leaklab_assessments ORDER BY created_at DESC LIMIT 20").fetchall()
    return {
        "count": len(rows),
        "assessments": [
            {
                **dict(r),
                "findings": json.loads(r["findings_json"]),
                "remediations": json.loads(r["remediations_json"]),
            }
            for r in rows
        ],
    }


@router.get("/reports.json")
def export_leaklab_json(db: sqlite3.Connection = Depends(get_db)):
    ds = [dict(r) for r in db.execute("SELECT dataset_id, name, format, trace_count, trace_length, provenance, license, created_at FROM side_channel_datasets ORDER BY created_at DESC LIMIT 20").fetchall()]
    stats = [dict(r) for r in db.execute("SELECT analysis_id, dataset_id, method, max_score, leakage_points_count, threshold, created_at FROM leaklab_statistical_analyses ORDER BY created_at DESC LIMIT 20").fetchall()]
    exps = compare_side_channel_experiments(db)["experiments"]
    return Response(
        content=json.dumps({"generated_at": datetime.now(timezone.utc).isoformat(), "datasets": ds, "statistical_analyses": stats, "experiments": exps}, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": "attachment; filename=leaklab-report.json"},
    )


@router.get("/aes-hd/audit")
def get_aes_hd_scientific_audit():
    """Return persisted Phase 5.12 AES_HD scientific validation and audit metrics."""
    return load_aes_hd_audit_report()


@router.get("/reports.pdf")
def export_leaklab_pdf(db: sqlite3.Connection = Depends(get_db)):
    stats = db.execute("SELECT method, max_score, leakage_points_count, threshold FROM leaklab_statistical_analyses ORDER BY created_at DESC LIMIT 10").fetchall()
    exps = db.execute("SELECT method, train_size, val_size, metrics_json FROM side_channel_experiments ORDER BY created_at DESC LIMIT 10").fetchall()
    lines = [
        "LEAKLAB AI - SIDE-CHANNEL LEAKAGE & DL RESEARCH REPORT",
        f"Generated At (UTC): {datetime.now(timezone.utc).isoformat()}",
        "Scope: Defensive side-channel evaluation only; statistical crossings are not exploit proofs.",
        "--------------------------------------------------------------------------------",
        "1. STATISTICAL ANALYSES (TVLA / SNR / NICV)",
    ]
    for s in stats:
        lines.append(f"   {s['method'].upper()} | max={s['max_score']} | thresh={s['threshold']} | pts={s['leakage_points_count']}")
    lines.append("--------------------------------------------------------------------------------")
    lines.append("2. ML / DL EXPERIMENTS")
    for e in exps:
        lines.append(f"   {e['method']} | train={e['train_size']} test={e['val_size']} | metrics={e['metrics_json'][:80]}")
    return Response(content=_build_minimal_pdf(lines), media_type="application/pdf", headers={"Content-Disposition": "attachment; filename=leaklab-report.pdf"})
