"""Adaptive PQC Migration Simulator API endpoints."""

import json
import sqlite3
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel

from app.database.session import get_db
from app.migration.simulator import run_migration_simulation

router = APIRouter(prefix="/migration", tags=["migration"])


class MigrationSimulateRequest(BaseModel):
    name: str = "Enterprise PQC Migration Scenario"
    strategy: str = "phased"
    custom_assets: list[dict[str, object]] | None = None


@router.post("/simulate")
def simulate_migration(req: MigrationSimulateRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return run_migration_simulation(
            db,
            strategy=req.strategy,
            custom_assets=req.custom_assets,
            name=req.name,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/compare")
def compare_migration_strategies(
    custom_assets: list[dict[str, object]] | None = None,
    db: sqlite3.Connection = Depends(get_db),
):
    scenarios = []
    for strat in ("no_migration", "immediate", "phased", "hybrid_transition"):
        scenarios.append(
            run_migration_simulation(
                db,
                strategy=strat,
                custom_assets=custom_assets,
                name=f"Comparison: {strat}",
            )
        )
    return {"scenarios": scenarios}


@router.get("/scenarios")
def list_migration_scenarios(
    limit: int = Query(default=15, ge=1, le=50),
    db: sqlite3.Connection = Depends(get_db),
):
    rows = db.execute(
        "SELECT * FROM migration_scenarios ORDER BY created_at DESC LIMIT ?",
        (limit,),
    ).fetchall()
    return {
        "count": len(rows),
        "scenarios": [
            {**dict(r), "roadmap": json.loads(r["roadmap_json"])}
            for r in rows
        ],
    }
