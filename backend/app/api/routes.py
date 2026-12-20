"""Main FastAPI API router aggregating all Phase 1 and Phase 2 modules."""

from dataclasses import asdict
import sqlite3
from fastapi import APIRouter, Depends, HTTPException

from app.api.routers import ai, assets, benchmark, cbom, certificates, decision, digital_twin, enterprise, graph, integrity, migration, policies, protocol, reports, research, side_channel
from app.core.config import get_settings
from app.crypto.standards import CRYPTO_STANDARDS
from app.database.session import get_db

router = APIRouter(prefix="/api/v1")


@router.get("/health")
def health_check(db: sqlite3.Connection = Depends(get_db)):
    settings = get_settings()
    db_ok = False
    try:
        db.execute("SELECT 1").fetchone()
        db_ok = True
    except Exception:
        db_ok = False

    return {
        "status": "ok" if db_ok else "degraded",
        "app": settings.app_name,
        "version": "0.4.0-phase4",
        "database": "connected" if db_ok else "error",
    }


@router.get("/summary")
def command_center_summary(db: sqlite3.Connection = Depends(get_db)):
    """Aggregate real SQLite counts for the Command Center without fabricated scores."""
    assets_total = db.execute("SELECT COUNT(*) FROM crypto_assets").fetchone()[0]
    classical_assets = db.execute(
        "SELECT COUNT(*) FROM crypto_assets WHERE detected_algorithm IN ('RSA', 'ECC/ECDSA', 'X25519', 'Weak-Hash/Cipher')"
    ).fetchone()[0]
    certs_total = db.execute("SELECT COUNT(*) FROM certificates").fetchone()[0]
    certs_expiring = db.execute(
        "SELECT COUNT(*) FROM certificates WHERE is_expired = 1 OR days_until_expiry <= 30"
    ).fetchone()[0]
    vulns_osv = db.execute(
        "SELECT COUNT(*) FROM vulnerability_findings WHERE source = 'osv'"
    ).fetchone()[0]
    malicious_pkgs = db.execute(
        "SELECT COUNT(*) FROM vulnerability_findings WHERE source = 'openssf_malicious'"
    ).fetchone()[0]
    bench_runs = db.execute("SELECT COUNT(*) FROM bench_runs").fetchone()[0]
    ai_exps = db.execute("SELECT COUNT(*) FROM ai_experiments").fetchone()[0]
    protocol_exps = db.execute("SELECT COUNT(*) FROM protocol_experiments").fetchone()[0]
    migration_sims = db.execute("SELECT COUNT(*) FROM migration_scenarios").fetchone()[0]
    signed_artifacts = db.execute("SELECT COUNT(*) FROM integrity_artifacts").fetchone()[0]
    sca_datasets = db.execute("SELECT COUNT(*) FROM side_channel_datasets").fetchone()[0]

    return {
        "assets_total": assets_total,
        "classical_assets": classical_assets,
        "certificates_total": certs_total,
        "certificates_expiring_or_expired": certs_expiring,
        "vulnerabilities_osv": vulns_osv,
        "malicious_openssf": malicious_pkgs,
        "benchmark_runs": bench_runs,
        "ai_experiments": ai_exps,
        "protocol_experiments": protocol_exps,
        "migration_scenarios": migration_sims,
        "integrity_artifacts": signed_artifacts,
        "side_channel_datasets": sca_datasets,
    }


@router.get("/crypto/standards")
def list_crypto_standards():
    return {
        "count": len(CRYPTO_STANDARDS),
        "standards": [asdict(s) for s in CRYPTO_STANDARDS],
    }


# Phase 1 backward-compatible route
@router.post("/discovery/scan")
def legacy_discovery_scan(req: assets.AssetScanRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return assets.execute_and_persist_scan(req.target_path, db)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


router.include_router(benchmark.router)
router.include_router(certificates.router)
router.include_router(assets.router)
router.include_router(graph.router)
router.include_router(integrity.router)
router.include_router(ai.router)
router.include_router(protocol.router)
router.include_router(migration.router)
router.include_router(side_channel.router)
router.include_router(reports.router)
router.include_router(decision.router)
router.include_router(enterprise.router)
router.include_router(research.router)
router.include_router(digital_twin.router)
router.include_router(cbom.router)
router.include_router(policies.router)
