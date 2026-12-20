"""Cryptographic Trust & Dependency Graph API endpoints."""

import json
import sqlite3
from fastapi import APIRouter, Depends

from app.database.session import get_db
from app.graph.engine import build_trust_graph

router = APIRouter(prefix="/graph", tags=["graph"])


@router.post("/build")
def build_graph_snapshot(db: sqlite3.Connection = Depends(get_db)):
    return build_trust_graph(db)


@router.get("/latest")
def get_latest_graph(db: sqlite3.Connection = Depends(get_db)):
    row = db.execute(
        "SELECT * FROM graph_snapshots ORDER BY created_at DESC LIMIT 1"
    ).fetchone()
    if row is None:
        return build_trust_graph(db)
    return {
        "snapshot_id": row["snapshot_id"],
        "created_at": row["created_at"],
        "metrics": json.loads(row["metrics_json"]),
        "graph": json.loads(row["graph_json"]),
    }
