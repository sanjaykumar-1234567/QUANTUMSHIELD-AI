"""QUANTUMSHIELD Decision Intelligence Engine API endpoints."""

import json
import sqlite3
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from app.database.session import get_db
from app.decision.agility import assess_crypto_agility
from app.decision.optimizer import run_multi_objective_optimization
from app.decision.recommender import recommend_cryptographic_algorithm, recommend_for_enterprise
from app.migration.simulator import run_migration_simulation
from app.protocol.hybrid_kex import compare_protocol_tradeoffs

router = APIRouter(prefix="/decision", tags=["decision"])


class RecommendRequest(BaseModel):
    operation_category: str = Field(default="signature", description="kem_or_kex | signature | symmetric_aead | hashing")
    use_case: str = "general_enterprise"
    min_nist_level: int = Field(default=1, ge=1, le=5)
    max_latency_ms: float | None = Field(default=None, gt=0.0)
    max_artifact_bytes: int | None = Field(default=None, gt=0)
    preference: str = Field(default="pqc", description="pqc | hybrid | classical | any")
    compliance_mode: str = Field(default="nist_pqc_ready")


class OptimizeRequest(BaseModel):
    operation_category: str = Field(default="signature")
    weights: dict[str, float] | None = None


class WhatIfRequest(BaseModel):
    strategy: str = "phased"
    max_effort_days: float | None = Field(default=None, gt=0.0)
    daily_rate_usd: float | None = Field(default=None, gt=0.0)
    custom_assets: list[dict[str, object]] | None = None


class ProtocolTradeoffRequest(BaseModel):
    mtu_bytes: int = Field(default=1500, ge=576, le=9000)
    simulated_rtt_ms: float = Field(default=25.0, ge=0.0, le=1000.0)
    cert_chain_bytes: int = Field(default=3200, ge=256, le=65536)


@router.post("/recommend")
def recommend_algorithm(req: RecommendRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return recommend_cryptographic_algorithm(
            db,
            operation_category=req.operation_category,
            use_case=req.use_case,
            min_nist_level=req.min_nist_level,
            max_latency_ms=req.max_latency_ms,
            max_artifact_bytes=req.max_artifact_bytes,
            preference=req.preference,
            compliance_mode=req.compliance_mode,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/recommendations")
def list_recommendations(limit: int = Query(default=20, ge=1, le=50), db: sqlite3.Connection = Depends(get_db)):
    rows = db.execute(
        "SELECT * FROM decision_recommendations ORDER BY created_at DESC LIMIT ?",
        (limit,),
    ).fetchall()
    return {
        "count": len(rows),
        "recommendations": [json.loads(r["result_json"]) for r in rows],
    }


@router.post("/optimize")
def optimize_candidates(req: OptimizeRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return run_multi_objective_optimization(
            db,
            operation_category=req.operation_category,
            weights=req.weights,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/optimizations")
def list_optimizations(limit: int = Query(default=15, ge=1, le=50), db: sqlite3.Connection = Depends(get_db)):
    rows = db.execute(
        "SELECT * FROM decision_optimizations ORDER BY created_at DESC LIMIT ?",
        (limit,),
    ).fetchall()
    return {
        "count": len(rows),
        "optimizations": [json.loads(r["result_json"]) for r in rows],
    }


@router.post("/agility")
def run_agility_assessment(db: sqlite3.Connection = Depends(get_db)):
    return assess_crypto_agility(db)


@router.get("/agility/latest")
def get_latest_agility(db: sqlite3.Connection = Depends(get_db)):
    row = db.execute("SELECT * FROM agility_assessments ORDER BY created_at DESC LIMIT 1").fetchone()
    if row is None:
        return assess_crypto_agility(db)
    return json.loads(row["result_json"])


@router.post("/what-if")
def run_migration_what_if(req: WhatIfRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return run_migration_simulation(
            db,
            strategy=req.strategy,
            custom_assets=req.custom_assets,
            name=f"What-If: {req.strategy}",
            max_effort_days=req.max_effort_days,
            daily_rate_usd=req.daily_rate_usd,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/protocol-tradeoffs")
def analyze_protocol_tradeoffs(req: ProtocolTradeoffRequest):
    return compare_protocol_tradeoffs(
        mtu_bytes=req.mtu_bytes,
        simulated_rtt_ms=req.simulated_rtt_ms,
        cert_chain_bytes=req.cert_chain_bytes,
    )


class EnterpriseRecommendRequest(BaseModel):
    min_nist_level: int = Field(default=3, ge=1, le=5)
    preference: str = "pqc"
    max_latency_ms: float | None = Field(default=None, gt=0)


@router.post("/enterprise-recommend")
def enterprise_recommendation(req: EnterpriseRecommendRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return recommend_for_enterprise(
            db,
            min_nist_level=req.min_nist_level,
            preference=req.preference,
            max_latency_ms=req.max_latency_ms,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
