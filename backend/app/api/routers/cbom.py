"""Cryptographic Bill of Materials (CBOM) API endpoints."""

import json
import sqlite3
from typing import Any
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field

from app.database.session import get_db
from app.enterprise.cbom import (
    diff_cbom_snapshots,
    generate_cbom_snapshot,
    get_cbom_snapshot,
    import_cbom_snapshot,
    list_cbom_snapshots,
    validate_cbom_document,
)

router = APIRouter(prefix="/cbom", tags=["cbom"])


class CbomGenerateRequest(BaseModel):
    version_tag: str = Field(default="1.0.0", min_length=1, max_length=64)
    source: str = "enterprise_inventory"


class CbomValidateRequest(BaseModel):
    bom: dict[str, Any]


class CbomImportRequest(BaseModel):
    version_tag: str = Field(default="imported-1.0", min_length=1, max_length=64)
    bom: dict[str, Any]


class CbomDiffRequest(BaseModel):
    base_snapshot_id: str
    target_snapshot_id: str


@router.post("/generate")
def generate_cbom(req: CbomGenerateRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return generate_cbom_snapshot(db, version_tag=req.version_tag, source=req.source)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/snapshots")
def get_snapshots(limit: int = Query(default=25, ge=1, le=100), db: sqlite3.Connection = Depends(get_db)):
    return list_cbom_snapshots(db, limit=limit)


@router.get("/snapshots/{snapshot_id}")
def get_snapshot_detail(snapshot_id: str, db: sqlite3.Connection = Depends(get_db)):
    try:
        return get_cbom_snapshot(db, snapshot_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/snapshots/{snapshot_id}/export")
def export_snapshot_json(snapshot_id: str, db: sqlite3.Connection = Depends(get_db)):
    try:
        snap = get_cbom_snapshot(db, snapshot_id)
        return Response(
            content=json.dumps(snap["bom"], indent=2),
            media_type="application/json",
            headers={"Content-Disposition": f"attachment; filename=cbom-{snapshot_id[:8]}.json"},
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/validate")
def validate_cbom(req: CbomValidateRequest):
    return validate_cbom_document(req.bom)


@router.post("/import")
def import_cbom(req: CbomImportRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return import_cbom_snapshot(db, bom_doc=req.bom, version_tag=req.version_tag)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/diff")
def diff_snapshots(req: CbomDiffRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return diff_cbom_snapshots(db, req.base_snapshot_id, req.target_snapshot_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
