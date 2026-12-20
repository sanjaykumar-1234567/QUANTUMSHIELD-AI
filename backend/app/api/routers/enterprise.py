"""Enterprise Crypto-Agility & PKIGRAPH Intelligence API endpoints."""

import sqlite3
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from app.database.session import get_db
from app.decision.agility import assess_crypto_agility
from app.enterprise.exposure import assess_quantum_exposure
from app.enterprise.inventory import (
    get_inventory_history,
    import_certificate_bundle,
    import_inventory_records,
    list_enterprise_assets,
    scan_enterprise_target,
)
from app.enterprise.policy import (
    create_policy_profile,
    evaluate_policy,
    list_policies,
    list_policy_evaluations,
)
from app.enterprise.risk import correlate_enterprise_risks, get_unified_enterprise_command_center
from app.graph.engine import build_trust_graph

router = APIRouter(prefix="/enterprise", tags=["enterprise"])


class EnterpriseScanRequest(BaseModel):
    target_path: str


class CertBundleImportRequest(BaseModel):
    pem_bundle: str
    source_label: str = "manual_bundle_import"


class InventoryImportRequest(BaseModel):
    records: list[dict[str, object]]
    source_label: str = "json_inventory_import"


class ExposureRequest(BaseModel):
    data_sensitivity: str = "high"
    expected_data_lifetime_years: int = Field(default=10, ge=1, le=50)
    asset_criticality: str = "high"


class PolicyCreateRequest(BaseModel):
    name: str
    environment: str = "production"
    rules: dict[str, object] | None = None


class PolicyEvaluateRequest(BaseModel):
    policy_id: str | None = None


@router.get("/assets")
def get_enterprise_assets(
    algorithm_family: str | None = Query(default=None),
    asset_category: str | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=500),
    db: sqlite3.Connection = Depends(get_db),
):
    items = list_enterprise_assets(
        db,
        algorithm_family=algorithm_family,
        asset_category=asset_category,
        limit=limit,
    )
    return {"count": len(items), "assets": items}


@router.post("/scan")
def run_enterprise_scan(req: EnterpriseScanRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return scan_enterprise_target(db, req.target_path)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/import-certs")
def import_certs(req: CertBundleImportRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return import_certificate_bundle(db, req.pem_bundle, req.source_label)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/import-inventory")
def import_inventory(req: InventoryImportRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return import_inventory_records(db, req.records, req.source_label)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/history")
def get_scan_history(limit: int = Query(default=30, ge=1, le=100), db: sqlite3.Connection = Depends(get_db)):
    items = get_inventory_history(db, limit=limit)
    return {"count": len(items), "history": items}


@router.post("/exposure")
def run_exposure_assessment(req: ExposureRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return assess_quantum_exposure(
            db,
            data_sensitivity=req.data_sensitivity,
            expected_data_lifetime_years=req.expected_data_lifetime_years,
            asset_criticality=req.asset_criticality,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/policies")
def get_policies(db: sqlite3.Connection = Depends(get_db)):
    items = list_policies(db)
    return {"count": len(items), "policies": items}


@router.post("/policies")
def create_policy(req: PolicyCreateRequest, db: sqlite3.Connection = Depends(get_db)):
    return create_policy_profile(db, name=req.name, environment=req.environment, rules=req.rules)


@router.post("/policies/evaluate")
def run_policy_evaluation(req: PolicyEvaluateRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return evaluate_policy(db, policy_id=req.policy_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/policies/evaluations")
def get_policy_evaluations(limit: int = Query(default=20, ge=1, le=50), db: sqlite3.Connection = Depends(get_db)):
    items = list_policy_evaluations(db, limit=limit)
    return {"count": len(items), "evaluations": items}


@router.post("/pkigraph/build")
def build_pkigraph(db: sqlite3.Connection = Depends(get_db)):
    return build_trust_graph(db)


@router.post("/readiness")
def run_enterprise_readiness(db: sqlite3.Connection = Depends(get_db)):
    return assess_crypto_agility(db)


@router.get("/command-center")
def enterprise_command_center(db: sqlite3.Connection = Depends(get_db)):
    return get_unified_enterprise_command_center(db)


@router.post("/risks/correlate")
def enterprise_risk_correlation(db: sqlite3.Connection = Depends(get_db)):
    return correlate_enterprise_risks(db)
