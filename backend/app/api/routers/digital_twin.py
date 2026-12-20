"""Quantum Migration Digital Twin API endpoints."""

import sqlite3
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from app.database.session import get_db
from app.enterprise.digital_twin import (
    build_digital_twin_state,
    compare_digital_twin_scenarios,
    list_digital_twin_scenarios,
    run_digital_twin_scenario,
)

router = APIRouter(prefix="/digital-twin", tags=["digital-twin"])


class DigitalTwinScenarioRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    strategy: str = "hybrid"
    kex_algorithm: str = "ML-KEM-768"
    sig_algorithm: str = "ML-DSA-65"
    include_slh_dsa_backup: bool = False


class DigitalTwinCompareRequest(BaseModel):
    scenario_ids: list[str]


@router.get("/state")
def get_digital_twin_state(db: sqlite3.Connection = Depends(get_db)):
    return build_digital_twin_state(db)


@router.post("/scenarios")
def create_digital_twin_scenario(req: DigitalTwinScenarioRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return run_digital_twin_scenario(
            db,
            name=req.name,
            strategy=req.strategy,
            kex_algorithm=req.kex_algorithm,
            sig_algorithm=req.sig_algorithm,
            include_slh_dsa_backup=req.include_slh_dsa_backup,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/scenarios")
def get_digital_twin_scenarios(limit: int = Query(default=25, ge=1, le=100), db: sqlite3.Connection = Depends(get_db)):
    return list_digital_twin_scenarios(db, limit=limit)


@router.post("/compare")
def compare_scenarios(req: DigitalTwinCompareRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return compare_digital_twin_scenarios(db, req.scenario_ids)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
