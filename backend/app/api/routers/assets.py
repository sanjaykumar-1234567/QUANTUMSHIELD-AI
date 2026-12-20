"""Cryptographic Asset Discovery API endpoints."""

from dataclasses import asdict
from datetime import datetime, timezone
import sqlite3
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel

from app.core.config import get_settings
from app.database.session import get_db
from app.discovery.scanner import scan_directory

router = APIRouter(prefix="/assets", tags=["assets"])


class AssetScanRequest(BaseModel):
    target_path: str


def execute_and_persist_scan(target_path: str, db: sqlite3.Connection) -> dict[str, object]:
    settings = get_settings()
    res = scan_directory(
        target_path,
        max_file_size_bytes=settings.discovery_max_file_size_bytes,
        max_files=settings.discovery_max_files,
    )
    db.execute(
        """
        INSERT INTO discovery_scans (
            scan_id, target_path, started_at, files_scanned,
            files_skipped, findings_count, secrets_redacted_count
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            res.scan_id,
            res.target_path,
            res.started_at.isoformat(),
            res.files_scanned,
            res.files_skipped,
            len(res.findings),
            res.secrets_redacted_count,
        ),
    )
    now_iso = datetime.now(timezone.utc).isoformat()
    for f in res.findings:
        db.execute(
            """
            INSERT INTO crypto_assets (
                asset_id, scan_id, relative_path, line_number, category,
                detected_algorithm, severity, redacted_snippet, recommendation, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(uuid.uuid4()),
                res.scan_id,
                f.relative_path,
                f.line_number,
                f.category,
                f.detected_algorithm,
                f.severity,
                f.redacted_snippet,
                f.recommendation,
                now_iso,
            ),
        )
    db.commit()

    return {
        "scan_id": res.scan_id,
        "target_path": res.target_path,
        "started_at": res.started_at.isoformat(),
        "files_scanned": res.files_scanned,
        "files_skipped": res.files_skipped,
        "secrets_redacted_count": res.secrets_redacted_count,
        "errors": res.errors,
        "findings_count": len(res.findings),
        "findings": [asdict(f) for f in res.findings],
    }


@router.post("/scan")
def scan_assets(req: AssetScanRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return execute_and_persist_scan(req.target_path, db)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/list")
def list_assets(
    limit: int = Query(default=100, ge=1, le=500),
    db: sqlite3.Connection = Depends(get_db),
):
    rows = db.execute(
        "SELECT * FROM crypto_assets ORDER BY created_at DESC LIMIT ?",
        (limit,),
    ).fetchall()
    return {"count": len(rows), "assets": [dict(r) for r in rows]}
