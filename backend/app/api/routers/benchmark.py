"""Benchmark Laboratory API endpoints."""

import json
import sqlite3
from fastapi import APIRouter, Depends, Query

from app.benchmark.runner import get_pqc_capabilities, run_benchmark_suite
from app.benchmark.schemas import BenchmarkRequest, BenchmarkRunResponse
from app.database.session import get_db

router = APIRouter(prefix="/benchmark", tags=["benchmark"])


@router.get("/capabilities")
def benchmark_capabilities():
    return get_pqc_capabilities()


@router.post("/run", response_model=BenchmarkRunResponse)
def execute_benchmark(req: BenchmarkRequest, db: sqlite3.Connection = Depends(get_db)):
    result = run_benchmark_suite(
        algorithms=req.algorithms,
        repetitions=req.repetitions,
        warmup_iterations=req.warmup_iterations,
        payload_bytes=req.payload_bytes,
        notes=req.notes,
    )
    db.execute(
        """
        INSERT INTO bench_runs (
            run_id, created_at, repetitions, warmup_iterations,
            data_origin, liboqs_version, environment_json, notes
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            result.run_id,
            result.created_at.isoformat(),
            result.repetitions,
            result.warmup_iterations,
            result.data_origin,
            result.liboqs_version,
            json.dumps(result.environment),
            result.notes,
        ),
    )
    for m in result.measurements:
        db.execute(
            """
            INSERT INTO bench_measurements (
                run_id, algorithm, primitive_type, quantum_status, operation,
                supported, limitation_reason, mean_ms, median_ms, std_ms,
                min_ms, max_ms, ops_per_sec, peak_memory_kb, process_rss_kb,
                verified, public_key_bytes, private_key_bytes,
                signature_bytes, ciphertext_bytes
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                result.run_id,
                m.algorithm,
                m.primitive_type,
                m.quantum_status,
                m.operation,
                1 if m.supported else 0,
                m.limitation_reason,
                m.mean_ms,
                m.median_ms,
                m.std_ms,
                m.min_ms,
                m.max_ms,
                m.ops_per_sec,
                m.peak_memory_kb,
                m.process_rss_kb,
                (1 if m.verified else 0) if m.verified is not None else None,
                m.public_key_bytes,
                m.private_key_bytes,
                m.signature_bytes,
                m.ciphertext_bytes,
            ),
        )
    db.commit()
    return result


@router.get("/runs")
def list_benchmark_runs(
    limit: int = Query(default=10, ge=1, le=50),
    db: sqlite3.Connection = Depends(get_db),
):
    runs = db.execute(
        "SELECT * FROM bench_runs ORDER BY created_at DESC LIMIT ?",
        (limit,),
    ).fetchall()
    output = []
    for r in runs:
        meas = db.execute(
            "SELECT * FROM bench_measurements WHERE run_id = ?",
            (r["run_id"],),
        ).fetchall()
        output.append(
            {
                "run_id": r["run_id"],
                "created_at": r["created_at"],
                "repetitions": r["repetitions"],
                "warmup_iterations": r["warmup_iterations"],
                "data_origin": r["data_origin"],
                "liboqs_version": r["liboqs_version"],
                "environment": json.loads(r["environment_json"]),
                "notes": r["notes"],
                "measurements": [
                    {
                        **dict(m),
                        "supported": bool(m["supported"]),
                        "verified": bool(m["verified"]) if m["verified"] is not None else None,
                    }
                    for m in meas
                ],
            }
        )
    return {"count": len(output), "runs": output}
