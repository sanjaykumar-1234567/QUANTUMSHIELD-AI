"""Certificate analysis & Certificate Transparency ingestion API endpoints."""

from dataclasses import asdict
from datetime import datetime, timezone
import json
import sqlite3
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel

from app.certificates.ct_ingest import fetch_ct_records, load_ct_sample
from app.certificates.parser import parse_x509_bytes
from app.database.session import get_db

router = APIRouter(prefix="/certificates", tags=["certificates"])


class CertParseRequest(BaseModel):
    pem_content: str
    label: str = "manual_input"


class CtIngestRequest(BaseModel):
    domain: str
    limit: int = 10


@router.post("/parse")
def parse_certificate(req: CertParseRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        parsed = parse_x509_bytes(req.pem_content.encode("utf-8"))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid X.509 certificate: {exc}") from exc

    source_id = str(uuid.uuid4())
    collected_at = datetime.now(timezone.utc).isoformat()
    db.execute(
        """
        INSERT INTO certificate_sources (source_id, source_type, target, collected_at, record_count, status, notes)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (source_id, "manual_pem", req.label, collected_at, 1, "ok", "Parsed X.509 certificate"),
    )
    db.execute(
        """
        INSERT INTO certificates (
            cert_id, source_id, subject, issuer, serial_number, not_before, not_after,
            signature_algorithm, public_key_algorithm, public_key_bits, key_usage_json,
            ext_key_usage_json, san_json, is_self_signed, is_expired, days_until_expiry,
            warnings_json, sha256_fingerprint, collected_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            parsed.cert_id,
            source_id,
            parsed.subject,
            parsed.issuer,
            parsed.serial_number,
            parsed.not_before,
            parsed.not_after,
            parsed.signature_algorithm,
            parsed.public_key_algorithm,
            parsed.public_key_bits,
            json.dumps(parsed.key_usage),
            json.dumps(parsed.ext_key_usage),
            json.dumps(parsed.san),
            1 if parsed.is_self_signed else 0,
            1 if parsed.is_expired else 0,
            parsed.days_until_expiry,
            json.dumps(parsed.warnings),
            parsed.sha256_fingerprint,
            collected_at,
        ),
    )
    db.commit()
    return {"source_id": source_id, "certificate": asdict(parsed)}


@router.post("/ct-ingest")
def ingest_ct_logs(req: CtIngestRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        res = fetch_ct_records(req.domain, limit=req.limit)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    records = res["records"]
    db.execute(
        """
        INSERT INTO certificate_sources (source_id, source_type, target, collected_at, record_count, status, notes)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            res["source_id"],
            res["source_type"],
            res["target"],
            res["collected_at"],
            len(records),  # type: ignore[arg-type]
            res["status"],
            res["notes"],
        ),
    )
    db.commit()
    return res


@router.post("/ct-sample")
def ingest_ct_sample(db: sqlite3.Connection = Depends(get_db)):
    res = load_ct_sample()
    records = res["records"]
    db.execute(
        """
        INSERT INTO certificate_sources (source_id, source_type, target, collected_at, record_count, status, notes)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            res["source_id"],
            res["source_type"],
            res["target"],
            res["collected_at"],
            len(records),  # type: ignore[arg-type]
            res["status"],
            res["notes"],
        ),
    )
    db.commit()
    return res


@router.get("/list")
def list_certificates(
    limit: int = Query(default=50, ge=1, le=200),
    db: sqlite3.Connection = Depends(get_db),
):
    rows = db.execute(
        "SELECT * FROM certificates ORDER BY collected_at DESC LIMIT ?",
        (limit,),
    ).fetchall()
    certs = [
        {
            **dict(r),
            "key_usage": json.loads(r["key_usage_json"]),
            "ext_key_usage": json.loads(r["ext_key_usage_json"]),
            "san": json.loads(r["san_json"]),
            "warnings": json.loads(r["warnings_json"]),
            "is_self_signed": bool(r["is_self_signed"]),
            "is_expired": bool(r["is_expired"]),
        }
        for r in rows
    ]
    return {"count": len(certs), "certificates": certs}
