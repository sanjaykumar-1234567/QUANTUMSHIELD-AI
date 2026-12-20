"""Comprehensive Research & Audit Reporting Endpoints (JSON, CSV, PDF)."""

import csv
from datetime import datetime, timezone
import io
import json
import sqlite3

from fastapi import APIRouter, Depends
from fastapi.responses import Response

from app.benchmark.runner import get_pqc_capabilities
from app.database.session import get_db

router = APIRouter(prefix="/reports", tags=["reports"])


def _compile_payload(db: sqlite3.Connection) -> dict[str, object]:
    caps = get_pqc_capabilities()
    bench_runs = [
        {**dict(r), "environment": json.loads(r["environment_json"])}
        for r in db.execute("SELECT * FROM bench_runs ORDER BY created_at DESC LIMIT 10").fetchall()
    ]
    bench_meas = [
        {**dict(m), "supported": bool(m["supported"]), "verified": bool(m["verified"]) if m["verified"] is not None else None}
        for m in db.execute("SELECT * FROM bench_measurements ORDER BY id DESC LIMIT 100").fetchall()
    ]
    assets = [dict(a) for a in db.execute("SELECT * FROM crypto_assets ORDER BY created_at DESC LIMIT 100").fetchall()]
    certs = [dict(c) for c in db.execute("SELECT cert_id, subject, issuer, public_key_algorithm, public_key_bits, is_expired, days_until_expiry, collected_at FROM certificates ORDER BY collected_at DESC LIMIT 50").fetchall()]
    vulns = [dict(v) for v in db.execute("SELECT finding_id, source, vuln_id, severity, summary, queried_at FROM vulnerability_findings ORDER BY queried_at DESC LIMIT 100").fetchall()]
    scenarios = [
        {
            "scenario_id": r["scenario_id"],
            "name": r["name"],
            "strategy": r["strategy"],
            "asset_count": r["asset_count"],
            "avg_priority_score": r["avg_priority_score"],
            "estimated_effort_days": r["estimated_effort_days"],
            "residual_risk_score": r["residual_risk_score"],
            "created_at": r["created_at"],
        }
        for r in db.execute("SELECT * FROM migration_scenarios ORDER BY created_at DESC LIMIT 20").fetchall()
    ]
    ai_exps = [
        {
            "experiment_id": r["experiment_id"],
            "task_name": r["task_name"],
            "model_family": r["model_family"],
            "dataset_source": r["dataset_source"],
            "random_seed": r["random_seed"],
            "train_size": r["train_size"],
            "test_size": r["test_size"],
            "metrics": json.loads(r["metrics_json"]),
            "feature_importance": json.loads(r["feature_importance_json"]),
            "limitations": r["limitations"],
            "created_at": r["created_at"],
        }
        for r in db.execute("SELECT * FROM ai_experiments ORDER BY created_at DESC LIMIT 20").fetchall()
    ]

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "platform": "QUANTUMSHIELD AI (Phase 4)",
        "provenance_notice": (
            "Measured benchmark/asset/certificate data is strictly separated from AI model predictions "
            "and simulated migration scenarios. No private keys or secrets are included."
        ),
        "algorithm_capabilities": caps,
        "measured_data": {
            "benchmark_runs_count": len(bench_runs),
            "benchmark_measurements": bench_meas,
            "discovered_assets_count": len(assets),
            "discovered_assets": assets,
            "certificates_count": len(certs),
            "certificates": certs,
            "supply_chain_findings_count": len(vulns),
            "supply_chain_findings": vulns,
        },
        "ai_predictions": {"experiments": ai_exps},
        "simulated_scenarios": {"migration_scenarios": scenarios},
    }


def _build_minimal_pdf(lines: list[str]) -> bytes:
    """Generate a valid single/multi-page PDF 1.4 document using only Python stdlib."""
    def _esc(s: str) -> str:
        ascii_s = s.encode("ascii", errors="replace").decode("ascii")
        return ascii_s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    pages: list[list[str]] = [lines[i : i + 48] for i in range(0, max(1, len(lines)), 48)]
    objects: list[bytes] = []

    # 1: Catalog, 2: Pages, 3: Font
    objects.append(b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n")
    page_refs = " ".join(f"{4 + i * 2} 0 R" for i in range(len(pages)))
    objects.append(f"2 0 obj << /Type /Pages /Kids [{page_refs}] /Count {len(pages)} >> endobj\n".encode("ascii"))
    objects.append(b"3 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n")

    for i, chunk in enumerate(pages):
        page_obj_num = 4 + i * 2
        content_obj_num = page_obj_num + 1
        stream_lines = ["BT", "/F1 9 Tf", "40 760 Td", "14 TL"]
        for line in chunk:
            stream_lines.append(f"({_esc(line)}) Tj T*")
        stream_lines.append("ET")
        stream_bytes = "\n".join(stream_lines).encode("ascii")
        objects.append(
            f"{page_obj_num} 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 3 0 R >> >> /Contents {content_obj_num} 0 R >> endobj\n".encode("ascii")
        )
        objects.append(
            f"{content_obj_num} 0 obj << /Length {len(stream_bytes)} >> stream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream endobj\n"
        )

    buf = io.BytesIO()
    buf.write(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for obj in objects:
        offsets.append(buf.tell())
        buf.write(obj)
    xref_pos = buf.tell()
    buf.write(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        buf.write(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.write(
        f"trailer << /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return buf.getvalue()


@router.get("/compile")
def compile_report(db: sqlite3.Connection = Depends(get_db)):
    return _compile_payload(db)


@router.get("/export.csv")
def export_benchmarks_csv(db: sqlite3.Connection = Depends(get_db)):
    rows = db.execute(
        """
        SELECT r.run_id, r.created_at, r.data_origin, r.liboqs_version,
               m.algorithm, m.primitive_type, m.quantum_status, m.operation,
               m.supported, m.mean_ms, m.median_ms, m.std_ms, m.ops_per_sec,
               m.public_key_bytes, m.signature_bytes, m.ciphertext_bytes, m.verified
        FROM bench_measurements m
        JOIN bench_runs r ON m.run_id = r.run_id
        ORDER BY m.id DESC
        LIMIT 500
        """
    ).fetchall()

    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(
        [
            "run_id", "created_at", "data_origin", "liboqs_version",
            "algorithm", "primitive_type", "quantum_status", "operation",
            "supported", "mean_ms", "median_ms", "std_ms", "ops_per_sec",
            "public_key_bytes", "signature_bytes", "ciphertext_bytes", "verified",
        ]
    )
    for r in rows:
        writer.writerow([r[k] for k in r.keys()])

    return Response(
        content=out.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=quantumshield-benchmarks.csv"},
    )


@router.get("/export.pdf")
def export_research_pdf(db: sqlite3.Connection = Depends(get_db)):
    payload = _compile_payload(db)
    caps = payload["algorithm_capabilities"]  # type: ignore[assignment]
    meas = payload["measured_data"]  # type: ignore[assignment]
    ai_exps = payload["ai_predictions"]["experiments"]  # type: ignore[index]
    sims = payload["simulated_scenarios"]["migration_scenarios"]  # type: ignore[index]

    lines = [
        "QUANTUMSHIELD AI - RESEARCH & ENTERPRISE CRYPTOGRAPHIC AUDIT REPORT",
        f"Generated At (UTC): {payload['generated_at']}",
        f"Native PQC Engine (liboqs): {caps.get('liboqs_version') or 'Unavailable (Classical Fallback)'}",
        "Provenance: Measured data, AI predictions, and simulated scenarios are strictly separated.",
        "--------------------------------------------------------------------------------",
        "1. MEASURED INVENTORY & SUPPLY-CHAIN SUMMARY",
        f"   Benchmark Runs: {meas['benchmark_runs_count']} | Measurements: {len(meas['benchmark_measurements'])}",
        f"   Discovered Crypto Assets: {meas['discovered_assets_count']} | Certificates: {meas['certificates_count']}",
        f"   Supply-Chain Findings (OSV + OpenSSF): {meas['supply_chain_findings_count']}",
        "--------------------------------------------------------------------------------",
        "2. RECENT MEASURED BENCHMARK OPERATIONS (TOP 15)",
    ]
    for m in meas["benchmark_measurements"][:15]:
        lines.append(
            f"   {m['algorithm']} | {m['operation']} | sup={m['supported']} | mean={m['mean_ms']} ms | ops/s={m['ops_per_sec']} | ver={m['verified']}"
        )

    lines.append("--------------------------------------------------------------------------------")
    lines.append("3. AI EXPERIMENTS (MODEL PREDICTIONS - NOT SECURITY GUARANTEES)")
    for e in ai_exps[:6]:
        lines.append(f"   {e['task_name']} ({e['model_family']}) | train={e['train_size']} test={e['test_size']} | metrics={e['metrics']}")

    lines.append("--------------------------------------------------------------------------------")
    lines.append("4. SIMULATED MIGRATION SCENARIOS (ESTIMATED EFFORT & RISK)")
    for s in sims[:6]:
        lines.append(
            f"   {s['strategy']} | assets={s['asset_count']} | effort_days={s['estimated_effort_days']} | residual_risk={s['residual_risk_score']}"
        )

    pdf_bytes = _build_minimal_pdf(lines)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": "attachment; filename=quantumshield-research-report.pdf"},
    )
