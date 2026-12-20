"""Hybrid TLS & PROTOGUARD Protocol Intelligence API endpoints."""

import csv
from datetime import datetime, timezone
import io
import json
import sqlite3
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field

from app.api.routers.reports import _build_minimal_pdf
from app.database.session import get_db
from app.protocol.compatibility import (
    assess_protocol_compatibility,
    integrate_enterprise_protocol,
    recommend_protocol,
)
from app.protocol.hybrid_kex import run_hybrid_protocol_experiment
from app.protocol.network_sim import (
    NETWORK_PROFILES,
    compare_network_scenarios,
    simulate_handshake,
)
from app.protocol.protoguard import (
    benchmark_protocol_algorithm,
    execute_protocol_kex,
    get_protocol_capabilities,
)

router = APIRouter(prefix="/protocol", tags=["protocol"])


class HybridProtocolRequest(BaseModel):
    mode: str = Field(default="hybrid_x25519_mlkem768")
    simulated_rtt_ms: float = Field(default=25.0, ge=0.0, le=1000.0)
    cert_chain_bytes: int = Field(default=3200, ge=256, le=65536)


def _persist_protocol_exp(res: dict[str, object], db: sqlite3.Connection) -> None:
    if not res.get("supported"):
        return
    db.execute(
        """
        INSERT INTO protocol_experiments (
            experiment_id, mode, kdf_label, shared_secret_verified, tamper_rejected,
            public_key_bytes, ciphertext_bytes, handshake_total_bytes,
            crypto_latency_ms, simulated_rtt_ms, simulated_total_ms, details_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            res["experiment_id"],
            res["mode"],
            res["kdf_label"],
            1 if res["shared_secret_verified"] else 0,
            1 if res["tamper_rejected"] else 0,
            res["public_key_bytes"],
            res["ciphertext_bytes"],
            res["handshake_total_bytes"],
            res["crypto_latency_ms"],
            res["simulated_rtt_ms"],
            res["simulated_total_ms"],
            json.dumps(res),
            res["created_at"],
        ),
    )
    db.commit()


@router.post("/hybrid-kex")
def run_protocol_kex(req: HybridProtocolRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        res = run_hybrid_protocol_experiment(
            mode=req.mode,
            simulated_rtt_ms=req.simulated_rtt_ms,
            cert_chain_bytes=req.cert_chain_bytes,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _persist_protocol_exp(res, db)
    return res


@router.post("/compare")
def compare_protocol_modes(
    simulated_rtt_ms: float = Query(default=25.0, ge=0.0, le=1000.0),
    db: sqlite3.Connection = Depends(get_db),
):
    results = []
    for mode in ("classical_x25519", "pqc_mlkem768", "hybrid_x25519_mlkem768"):
        res = run_hybrid_protocol_experiment(mode=mode, simulated_rtt_ms=simulated_rtt_ms)
        _persist_protocol_exp(res, db)
        results.append(res)
    return {"simulated_rtt_ms": simulated_rtt_ms, "comparisons": results}


@router.get("/history")
def list_protocol_history(
    limit: int = Query(default=15, ge=1, le=50),
    db: sqlite3.Connection = Depends(get_db),
):
    rows = db.execute(
        "SELECT * FROM protocol_experiments ORDER BY created_at DESC LIMIT ?",
        (limit,),
    ).fetchall()
    return {
        "count": len(rows),
        "experiments": [
            {
                **dict(r),
                "shared_secret_verified": bool(r["shared_secret_verified"]),
                "tamper_rejected": bool(r["tamper_rejected"]),
                "details": json.loads(r["details_json"]),
            }
            for r in rows
        ],
    }


class ProtocolExecuteRequest(BaseModel):
    algorithm: str = "X25519+ML-KEM-768"


class ProtocolBenchmarkRequest(BaseModel):
    algorithm: str = "X25519+ML-KEM-768"
    repetitions: int = Field(default=20, ge=1, le=200)
    warmup: int = Field(default=3, ge=0, le=20)


class HandshakeSimulateRequest(BaseModel):
    algorithm: str = "X25519+ML-KEM-768"
    profile_name: str = "regional_network"
    rtt_ms: float | None = Field(default=None, ge=0.0, le=2000.0)
    bandwidth_mbps: float | None = Field(default=None, gt=0.0, le=100000.0)
    mtu_bytes: int | None = Field(default=None, ge=300, le=9000)
    loss_rate: float | None = Field(default=None, ge=0.0, le=0.5)
    cert_chain_bytes: int = Field(default=3200, ge=0, le=65536)
    signature_bytes: int = Field(default=0, ge=0, le=65536)
    exchanges: int = Field(default=1, ge=1, le=10)


class NetworkCompareRequest(BaseModel):
    profile_name: str = "regional_network"
    algorithms: list[str] | None = None
    rtt_ms: float | None = Field(default=None, ge=0.0, le=2000.0)
    bandwidth_mbps: float | None = Field(default=None, gt=0.0, le=100000.0)
    mtu_bytes: int | None = Field(default=None, ge=300, le=9000)
    loss_rate: float | None = Field(default=None, ge=0.0, le=0.5)


class CompatibilityRequest(BaseModel):
    algorithm: str = "X25519+ML-KEM-768"
    mtu_bytes: int = Field(default=1500, ge=300, le=9000)
    cert_algorithm: str = "ML-DSA-65"
    target_tls_stack: str = "openssl_3_x"


class ProtocolRecommendRequest(BaseModel):
    weights: dict[str, float] | None = None


class EnterpriseLinkRequest(BaseModel):
    protocol_ref_id: str
    ref_type: str = "protocol_experiment"
    notes: str = ""


class ThreatSimRequest(BaseModel):
    scenario: str = "hndl"  # shor | grover | hndl | downgrade_tamper
    classical_algorithm: str = "RSA-2048"
    mitigated_algorithm: str = "X25519+ML-KEM-768"
    data_shelf_life_years: int = Field(default=10, ge=1, le=50)
    migration_years: int = Field(default=4, ge=0, le=30)
    crqc_horizon_years: int = Field(default=12, ge=1, le=50)


class ConformanceCheckRequest(BaseModel):
    algorithms: list[str] | None = None


@router.get("/capabilities")
def protocol_capabilities():
    return get_protocol_capabilities()


@router.get("/algorithms")
def protocol_algorithms():
    caps = get_protocol_capabilities()
    return {"algorithms": caps["algorithms"]}


@router.post("/execute")
def execute_protocol(req: ProtocolExecuteRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return execute_protocol_kex(db, req.algorithm)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/benchmark")
def benchmark_protocol(req: ProtocolBenchmarkRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return benchmark_protocol_algorithm(
            db,
            algorithm=req.algorithm,
            repetitions=req.repetitions,
            warmup=req.warmup,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/experiments")
def list_protoguard_experiments(
    limit: int = Query(default=30, ge=1, le=100),
    db: sqlite3.Connection = Depends(get_db),
):
    benchmarks = [
        {**dict(r), "verified": bool(r["verified"]), "supported": bool(r["supported"])}
        for r in db.execute(
            "SELECT * FROM protocol_benchmarks ORDER BY created_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
    ]
    simulations = [
        json.loads(r["result_json"])
        for r in db.execute(
            "SELECT result_json FROM protocol_simulations ORDER BY created_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
    ]
    compat = [
        json.loads(r["result_json"])
        for r in db.execute(
            "SELECT result_json FROM protocol_compatibility ORDER BY created_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
    ]
    recs = [
        json.loads(r["result_json"])
        for r in db.execute(
            "SELECT result_json FROM protocol_recommendations ORDER BY created_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
    ]
    return {
        "benchmarks": benchmarks,
        "simulations": simulations,
        "compatibility": compat,
        "recommendations": recs,
    }


@router.post("/handshake/simulate")
def simulate_protocol_handshake(req: HandshakeSimulateRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return simulate_handshake(
            db,
            algorithm=req.algorithm,
            profile_name=req.profile_name,
            rtt_ms=req.rtt_ms,
            bandwidth_mbps=req.bandwidth_mbps,
            mtu_bytes=req.mtu_bytes,
            loss_rate=req.loss_rate,
            cert_chain_bytes=req.cert_chain_bytes,
            signature_bytes=req.signature_bytes,
            exchanges=req.exchanges,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/network/profiles")
def get_network_profiles():
    return {
        "profiles": [
            {"profile_name": key, **val}
            for key, val in NETWORK_PROFILES.items()
        ]
    }


@router.post("/network/compare")
def compare_network(req: NetworkCompareRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return compare_network_scenarios(
            db,
            profile_name=req.profile_name,
            algorithms=req.algorithms,
            rtt_ms=req.rtt_ms,
            bandwidth_mbps=req.bandwidth_mbps,
            mtu_bytes=req.mtu_bytes,
            loss_rate=req.loss_rate,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/compatibility")
def evaluate_compatibility(req: CompatibilityRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return assess_protocol_compatibility(
            db,
            algorithm=req.algorithm,
            mtu_bytes=req.mtu_bytes,
            cert_algorithm=req.cert_algorithm,
            target_tls_stack=req.target_tls_stack,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/recommend")
def recommend_protocol_endpoint(req: ProtocolRecommendRequest, db: sqlite3.Connection = Depends(get_db)):
    return recommend_protocol(db, weights=req.weights)


@router.get("/enterprise")
def get_enterprise_protocol_context(db: sqlite3.Connection = Depends(get_db)):
    return integrate_enterprise_protocol(db)


@router.post("/enterprise/{asset_id}")
def link_enterprise_protocol_asset(
    asset_id: str,
    req: EnterpriseLinkRequest,
    db: sqlite3.Connection = Depends(get_db),
):
    try:
        return integrate_enterprise_protocol(
            db,
            asset_id=asset_id,
            protocol_ref_id=req.protocol_ref_id,
            ref_type=req.ref_type,
            notes=req.notes,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/export.json")
def export_protocol_json(db: sqlite3.Connection = Depends(get_db)):
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "capabilities": get_protocol_capabilities(),
        "experiments": list_protoguard_experiments(limit=50, db=db),
    }
    return Response(
        content=json.dumps(payload, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": "attachment; filename=protoguard-report.json"},
    )


@router.get("/export.csv")
def export_protocol_csv(db: sqlite3.Connection = Depends(get_db)):
    rows = db.execute(
        """
        SELECT bench_id, created_at, algorithm, operation, repetitions, warmup,
               median_ms, mean_ms, std_ms, p95_ms, p99_ms, ops_per_sec,
               peak_memory_kb, public_key_bytes, ciphertext_bytes, verified
        FROM protocol_benchmarks
        ORDER BY created_at DESC LIMIT 200
        """
    ).fetchall()
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow([
        "bench_id", "created_at", "algorithm", "operation", "repetitions", "warmup",
        "median_ms", "mean_ms", "std_ms", "p95_ms", "p99_ms", "ops_per_sec",
        "peak_memory_kb", "public_key_bytes", "ciphertext_bytes", "verified",
    ])
    for r in rows:
        writer.writerow([r[k] for k in r.keys()])
    return Response(
        content=out.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=protoguard-benchmarks.csv"},
    )


@router.get("/export.pdf")
def export_protocol_pdf(db: sqlite3.Connection = Depends(get_db)):
    caps = get_protocol_capabilities()
    exps = list_protoguard_experiments(limit=20, db=db)
    lines = [
        "PROTOGUARD - ADVANCED HYBRID PROTOCOL & NETWORK INTELLIGENCE REPORT",
        f"Generated At (UTC): {datetime.now(timezone.utc).isoformat()}",
        f"liboqs Version: {caps.get('liboqs_version') or 'Unavailable'} | cryptography: {caps.get('cryptography_version')}",
        "Provenance: Measured CPU benchmarks, calculated payload sizes, and simulated network models are separated.",
        "--------------------------------------------------------------------------------",
        "1. MEASURED PROTOCOL BENCHMARKS (TOP 15)",
    ]
    for b in exps["benchmarks"][:15]:
        lines.append(
            f"   {b['algorithm']} | {b['operation']} | med={b['median_ms']}ms mean={b['mean_ms']}ms | pk={b['public_key_bytes']}B ct={b['ciphertext_bytes']}B | ver={b['verified']}"
        )
    lines.append("--------------------------------------------------------------------------------")
    lines.append("2. SIMULATED HANDSHAKE & NETWORK SCENARIOS (TOP 8)")
    for s in exps["simulations"][:8]:
        sizes = s.get("sizes", {})
        lat = s.get("latency_breakdown_ms", {})
        lines.append(
            f"   {s['algorithm']} ({s['profile_label']}) | payload={sizes.get('crypto_payload_bytes')}B wire={sizes.get('wire_bytes')}B | total={lat.get('total_modelled_ms')}ms"
        )
    lines.append("--------------------------------------------------------------------------------")
    lines.append("3. COMPATIBILITY & AI RECOMMENDATIONS")
    for c in exps["compatibility"][:5]:
        lines.append(f"   COMPAT: {c['algorithm']} | mtu={c['mtu_bytes']} | status={c['status']}")
    for r in exps["recommendations"][:3]:
        lines.append(f"   RECOMMEND: status={r['status']} | winner={r['recommended_algorithm']}")
    pdf_bytes = _build_minimal_pdf(lines)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": "attachment; filename=protoguard-report.pdf"},
    )


@router.post("/threat-simulate")
def simulate_cryptographic_threat(req: ThreatSimRequest, db: sqlite3.Connection = Depends(get_db)):
    """Safe, isolated Cryptographic Attack Simulation Lab (Shor, Grover, HNDL, Downgrade/Tamper)."""
    allowed = {"shor", "grover", "hndl", "downgrade_tamper"}
    if req.scenario not in allowed:
        raise HTTPException(status_code=400, detail=f"Unsupported scenario '{req.scenario}'. Allowed: {sorted(allowed)}")

    total_exposure_years = req.data_shelf_life_years + req.migration_years
    hndl_exposed = total_exposure_years >= req.crqc_horizon_years

    if req.scenario == "shor":
        baseline_risk, mitigated_risk = 95.0, 12.0
        summary = f"Shor's algorithm breaks {req.classical_algorithm} public-key security asymptotically; {req.mitigated_algorithm} mitigates Shor vulnerability."
    elif req.scenario == "grover":
        baseline_risk, mitigated_risk = 55.0, 15.0
        summary = "Grover's quadratic speedup halves symmetric key search (AES-128 -> ~64-bit); AES-256 retains ~128-bit post-quantum security."
    elif req.scenario == "hndl":
        baseline_risk = 90.0 if hndl_exposed else 45.0
        mitigated_risk = 10.0
        summary = (
            f"Mosca inequality check: migration ({req.migration_years}y) + shelf-life ({req.data_shelf_life_years}y) = {total_exposure_years}y "
            f"vs CRQC horizon ({req.crqc_horizon_years}y) -> {'HNDL EXPOSED' if hndl_exposed else 'WITHIN HORIZON'}."
        )
    else:
        kex_res = execute_protocol_kex(db, "X25519+ML-KEM-768")
        tamper_ok = bool(kex_res.get("tamper_rejected")) and bool(kex_res.get("malformed_rejected"))
        baseline_risk = 80.0
        mitigated_risk = 15.0 if tamper_ok else 65.0
        summary = f"Live hybrid tamper/malformed-ciphertext rejection verified={tamper_ok} (prov={kex_res.get('provenance')})."

    return {
        "scenario": req.scenario,
        "classical_algorithm": req.classical_algorithm,
        "mitigated_algorithm": req.mitigated_algorithm,
        "baseline_risk_score": baseline_risk,
        "mitigated_risk_score": mitigated_risk,
        "risk_reduction_pct": round(((baseline_risk - mitigated_risk) / baseline_risk) * 100.0, 2),
        "hndl_exposed": hndl_exposed,
        "summary": summary,
        "provenance": "controlled_mathematical_and_functional_simulation",
        "disclaimer": "Safe isolated threat model only. Does not target external systems or claim to predict CRQC arrival.",
    }


@router.post("/conformance-check")
def run_pqc_conformance_check(req: ConformanceCheckRequest, db: sqlite3.Connection = Depends(get_db)):
    """Execute live local functional conformance & interoperability checks across supported PQC/hybrid mechanisms."""
    from app.integrity.signing import sign_and_verify_artifact

    caps = get_protocol_capabilities()
    targets = req.algorithms or ["X25519", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "X25519+ML-KEM-768"]
    kem_checks = []
    for alg in targets:
        res = execute_protocol_kex(db, alg)
        kem_checks.append({
            "algorithm": alg,
            "kind": "KEM / Key Agreement",
            "supported": bool(res.get("supported")),
            "functional_pass": bool(res.get("shared_secret_verified")) and bool(res.get("tamper_rejected")),
            "tamper_rejected": bool(res.get("tamper_rejected")),
            "provenance": res.get("provenance"),
        })

    sig_checks = []
    for sig_alg in ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s"]:
        try:
            sres = sign_and_verify_artifact("conformance-probe.txt", b"quantumshield-conformance-probe", algorithm=sig_alg, run_tamper_test=True)
            sig_checks.append({
                "algorithm": sig_alg,
                "kind": "Digital Signature",
                "supported": bool(sres.get("supported")),
                "functional_pass": bool(sres.get("verified")) and bool(sres.get("tamper_rejected")),
                "tamper_rejected": bool(sres.get("tamper_rejected")),
                "provenance": sres.get("data_origin"),
            })
        except Exception as exc:
            sig_checks.append({
                "algorithm": sig_alg,
                "kind": "Digital Signature",
                "supported": False,
                "functional_pass": False,
                "tamper_rejected": False,
                "provenance": f"unavailable: {exc}",
            })

    all_checks = kem_checks + sig_checks
    passed = sum(1 for c in all_checks if c["functional_pass"])
    return {
        "total_checked": len(all_checks),
        "passed_count": passed,
        "liboqs_version": caps.get("liboqs_version"),
        "checks": all_checks,
        "disclaimer": "Local functional interoperability & round-trip checks only; NOT formal NIST CAVP or FIPS 140-3 certification.",
    }
