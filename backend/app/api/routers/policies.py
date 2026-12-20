"""Crypto-Agility Policy Engine API endpoints."""

import json
import sqlite3
from typing import Any
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from app.database.session import get_db
from app.enterprise.policy_engine import (
    DEFAULT_POLICY_TEMPLATES,
    create_policy,
    evaluate_policy,
    list_policies,
    list_policy_simulations,
    simulate_what_if_policy,
    update_policy,
)

router = APIRouter(prefix="/policies", tags=["policies"])


class PolicyCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    environment: str = "enterprise_production"
    rules: dict[str, Any]
    is_active: bool = True


class PolicyUpdateRequest(BaseModel):
    name: str | None = None
    rules: dict[str, Any] | None = None
    is_active: bool | None = None


class PolicySimulateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    base_policy_id: str | None = None
    proposed_rules: dict[str, Any]


@router.get("/templates")
def get_policy_templates():
    return {"templates": DEFAULT_POLICY_TEMPLATES}


@router.get("")
def get_all_policies(db: sqlite3.Connection = Depends(get_db)):
    return list_policies(db)


@router.post("")
def create_new_policy(req: PolicyCreateRequest, db: sqlite3.Connection = Depends(get_db)):
    return create_policy(db, name=req.name, environment=req.environment, rules=req.rules, is_active=req.is_active)


@router.patch("/{policy_id}")
def patch_policy(policy_id: str, req: PolicyUpdateRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return update_policy(db, policy_id, rules=req.rules, is_active=req.is_active, name=req.name)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/{policy_id}/evaluate")
def run_policy_evaluation(policy_id: str, db: sqlite3.Connection = Depends(get_db)):
    try:
        return evaluate_policy(db, policy_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/evaluations")
def get_policy_evaluations(db: sqlite3.Connection = Depends(get_db)):
    rows = db.execute("SELECT * FROM policy_evaluations ORDER BY created_at DESC LIMIT 30").fetchall()
    return {
        "count": len(rows),
        "evaluations": [{**dict(r), "violations": json.loads(r["violations_json"])} for r in rows],
    }


@router.post("/simulate")
def simulate_policy(req: PolicySimulateRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return simulate_what_if_policy(db, name=req.name, proposed_rules=req.proposed_rules, base_policy_id=req.base_policy_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/simulations")
def get_policy_simulations(db: sqlite3.Connection = Depends(get_db)):
    return list_policy_simulations(db)
