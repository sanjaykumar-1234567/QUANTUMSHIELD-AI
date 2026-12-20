"""Software Supply-Chain Integrity & SIGNSENTRY Digital Integrity API endpoints."""

import csv
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import sqlite3
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field

from app.api.routers.reports import _build_minimal_pdf
from app.database.session import get_db
from app.integrity.manifests import parse_manifest_content
from app.integrity.merkle import (
    build_batch_merkle_tree,
    generate_batch_merkle_proof,
    verify_batch_merkle_proof,
)
from app.integrity.osv_client import query_package_integrity
from app.integrity.signing import sign_and_verify_artifact
from app.integrity.signsentry import (
    append_transparency_entry,
    assess_signer_certificate_trust,
    batch_sign_artifacts,
    batch_verify_envelopes,
    benchmark_signature_algorithm,
    compute_artifact_hashes,
    get_signature_capabilities,
    integrate_enterprise_integrity,
    recommend_signature_algorithm,
    sign_detached_envelope,
    verify_detached_envelope,
    verify_transparency_log,
)

router = APIRouter(prefix="/integrity", tags=["integrity"])


class ArtifactSignRequest(BaseModel):
    filename: str
    content_text: str
    algorithm: str = "ML-DSA-65"
    run_tamper_test: bool = True


class ManifestScanRequest(BaseModel):
    filename: str
    content: str


def _scan_and_persist_manifest(filename: str, content: str, db: sqlite3.Connection) -> dict[str, object]:
    deps = parse_manifest_content(filename, content)
    now_iso = datetime.now(timezone.utc).isoformat()
    results = []

    for d in deps:
        dep_id = str(uuid.uuid4())
        db.execute(
            """
            INSERT INTO software_dependencies (dep_id, scan_source, ecosystem, package_name, version, manifest_path, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (dep_id, "manifest_upload", d.ecosystem, d.package_name, d.version, filename, now_iso),
        )
        intel = query_package_integrity(d.ecosystem, d.package_name, d.version)
        for v in intel["vulnerabilities"]:  # type: ignore[attr-defined]
            db.execute(
                """
                INSERT INTO vulnerability_findings (
                    finding_id, dep_id, source, vuln_id, summary, severity,
                    affected_versions, fixed_versions, references_json, queried_at, scan_status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(uuid.uuid4()),
                    dep_id,
                    "osv",
                    v["vuln_id"],
                    v["summary"],
                    v["severity"],
                    v["affected_versions"],
                    v["fixed_versions"],
                    json.dumps(v["references"]),
                    intel["queried_at"],
                    intel["scan_status"],
                ),
            )
        for m in intel["malicious_packages"]:  # type: ignore[attr-defined]
            db.execute(
                """
                INSERT INTO vulnerability_findings (
                    finding_id, dep_id, source, vuln_id, summary, severity,
                    affected_versions, fixed_versions, references_json, queried_at, scan_status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(uuid.uuid4()),
                    dep_id,
                    "openssf_malicious",
                    m["vuln_id"],
                    m["summary"],
                    m["severity"],
                    m["affected_versions"],
                    m["fixed_versions"],
                    json.dumps(m["references"]),
                    intel["queried_at"],
                    intel["scan_status"],
                ),
            )
        results.append({"dep_id": dep_id, **intel})

    db.commit()
    return {"manifest": filename, "dependencies_scanned": len(results), "results": results}


@router.post("/scan-manifest")
def scan_manifest(req: ManifestScanRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return _scan_and_persist_manifest(req.filename, req.content, db)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/sample-scan")
def scan_sample_manifest(db: sqlite3.Connection = Depends(get_db)):
    sample_path = Path(__file__).resolve().parents[4] / "data" / "samples" / "sample_requirements.txt"
    content = sample_path.read_text(encoding="utf-8")
    return _scan_and_persist_manifest("sample_requirements.txt", content, db)


@router.get("/findings")
def list_integrity_findings(
    limit: int = Query(default=100, ge=1, le=500),
    db: sqlite3.Connection = Depends(get_db),
):
    rows = db.execute(
        """
        SELECT vf.*, sd.ecosystem, sd.package_name, sd.version, sd.manifest_path
        FROM vulnerability_findings vf
        JOIN software_dependencies sd ON vf.dep_id = sd.dep_id
        ORDER BY vf.queried_at DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()
    return {"count": len(rows), "findings": [dict(r) for r in rows]}


@router.post("/sign-artifact")
def sign_artifact(req: ArtifactSignRequest, db: sqlite3.Connection = Depends(get_db)):
    res = sign_and_verify_artifact(
        filename=req.filename,
        content=req.content_text.encode("utf-8"),
        algorithm=req.algorithm,
        run_tamper_test=req.run_tamper_test,
    )
    if res.get("supported"):
        db.execute(
            """
            INSERT INTO integrity_artifacts (
                artifact_id, filename, sha256_hex, sha3_256_hex, signature_algorithm,
                public_key_hex, signature_hex, verified, tamper_tested,
                merkle_root_hex, merkle_proof_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                res["artifact_id"],
                res["filename"],
                res["sha256_hex"],
                res["sha3_256_hex"],
                res["signature_algorithm"],
                res["public_key_hex"],
                res["signature_hex"],
                1 if res["verified"] else 0,
                1 if res["tamper_tested"] else 0,
                res["merkle"]["merkle_root_hex"],  # type: ignore[index]
                json.dumps(res["merkle"]["proof_for_chunk_0"]),  # type: ignore[index]
                res["created_at"],
            ),
        )
        db.commit()
    return res


@router.get("/artifacts")
def list_signed_artifacts(
    limit: int = Query(default=20, ge=1, le=100),
    db: sqlite3.Connection = Depends(get_db),
):
    rows = db.execute(
        "SELECT * FROM integrity_artifacts ORDER BY created_at DESC LIMIT ?",
        (limit,),
    ).fetchall()
    return {
        "count": len(rows),
        "artifacts": [
            {**dict(r), "verified": bool(r["verified"]), "tamper_tested": bool(r["tamper_tested"])}
            for r in rows
        ],
    }


class HashRequest(BaseModel):
    content_text: str


class DetachedSignRequest(BaseModel):
    filename: str = "artifact.txt"
    content_text: str
    algorithm: str = "ML-DSA-65"
    hash_algorithm: str = "SHA-256"


class DetachedVerifyRequest(BaseModel):
    content_text: str
    envelope: dict[str, object]


class BatchSignRequest(BaseModel):
    items: list[dict[str, str]]
    algorithm: str = "ML-DSA-65"
    hash_algorithm: str = "SHA-256"


class BatchVerifyRequest(BaseModel):
    items: list[dict[str, object]]


class MerkleBuildRequest(BaseModel):
    items: list[str]
    hash_algorithm: str = "SHA-256"


class MerkleProofRequest(BaseModel):
    tree_id: str
    leaf_index: int = Field(ge=0)


class MerkleVerifyRequest(BaseModel):
    leaf_text: str
    proof: list[dict[str, str]]
    expected_root_hex: str
    hash_algorithm: str = "SHA-256"


class TransparencyAppendRequest(BaseModel):
    artifact_digest: str
    envelope_digest: str
    public_key_fingerprint: str
    algorithm: str
    merkle_root_ref: str | None = None


class CertTrustAssessRequest(BaseModel):
    public_key_fingerprint: str
    signature_valid: bool = True


class SigBenchmarkRequest(BaseModel):
    algorithm: str = "ML-DSA-65"
    repetitions: int = Field(default=20, ge=1, le=200)
    warmup: int = Field(default=3, ge=0, le=20)
    message_bytes: int = Field(default=1024, ge=64, le=65536)


class SigRecommendRequest(BaseModel):
    weights: dict[str, float] | None = None


class EnterpriseIntegrityLinkRequest(BaseModel):
    envelope_id: str
    notes: str = ""


@router.get("/capabilities")
def signature_capabilities():
    return get_signature_capabilities()


@router.get("/algorithms")
def signature_algorithms():
    return {"algorithms": get_signature_capabilities()["algorithms"]}


@router.post("/hash")
def hash_artifact(req: HashRequest):
    try:
        return compute_artifact_hashes(req.content_text.encode("utf-8"))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/sign")
def sign_detached(req: DetachedSignRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return sign_detached_envelope(
            db,
            filename=req.filename,
            content=req.content_text.encode("utf-8"),
            algorithm=req.algorithm,
            hash_algorithm=req.hash_algorithm,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/verify")
def verify_detached(req: DetachedVerifyRequest):
    try:
        return verify_detached_envelope(
            content=req.content_text.encode("utf-8"),
            envelope=req.envelope,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/envelopes")
def list_envelopes(limit: int = Query(default=30, ge=1, le=100), db: sqlite3.Connection = Depends(get_db)):
    rows = db.execute(
        "SELECT envelope_id, artifact_id, filename, artifact_size, artifact_digest, hash_algorithm, signature_algorithm, public_key_fingerprint, verified, provenance, created_at, envelope_json FROM signsentry_envelopes ORDER BY created_at DESC LIMIT ?",
        (limit,),
    ).fetchall()
    return {
        "count": len(rows),
        "envelopes": [{**dict(r), "verified": bool(r["verified"]), "envelope": json.loads(r["envelope_json"])} for r in rows],
    }


@router.post("/batch/sign")
def batch_sign(req: BatchSignRequest, db: sqlite3.Connection = Depends(get_db)):
    return batch_sign_artifacts(db, items=req.items, algorithm=req.algorithm, hash_algorithm=req.hash_algorithm)


@router.post("/batch/verify")
def batch_verify(req: BatchVerifyRequest, db: sqlite3.Connection = Depends(get_db)):
    return batch_verify_envelopes(db, items=req.items)


@router.post("/merkle/build")
def build_merkle(req: MerkleBuildRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        tree = build_batch_merkle_tree([s.encode("utf-8") for s in req.items], hash_algorithm=req.hash_algorithm)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    tree_id = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()
    db.execute(
        """
        INSERT INTO signsentry_merkle_trees (
            tree_id, hash_algorithm, leaf_count, depth, root_hex, leaves_json, build_ms, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (tree_id, tree["hash_algorithm"], tree["leaf_count"], tree["depth"], tree["root_hex"], json.dumps(tree["levels"]), tree["build_ms"], now_iso),
    )
    db.commit()
    return {"tree_id": tree_id, **tree, "created_at": now_iso}


@router.post("/merkle/proof")
def merkle_proof(req: MerkleProofRequest, db: sqlite3.Connection = Depends(get_db)):
    row = db.execute("SELECT * FROM signsentry_merkle_trees WHERE tree_id = ?", (req.tree_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail=f"Merkle tree '{req.tree_id}' not found.")
    levels = json.loads(row["leaves_json"])
    try:
        proof = generate_batch_merkle_proof(levels, req.leaf_index)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {
        "tree_id": req.tree_id,
        "leaf_index": req.leaf_index,
        "hash_algorithm": row["hash_algorithm"],
        "root_hex": row["root_hex"],
        "proof": proof,
    }


@router.post("/merkle/verify")
def merkle_verify(req: MerkleVerifyRequest):
    try:
        valid = verify_batch_merkle_proof(
            req.leaf_text.encode("utf-8"),
            req.proof,
            req.expected_root_hex,
            hash_algorithm=req.hash_algorithm,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"valid": valid, "expected_root_hex": req.expected_root_hex}


@router.post("/transparency/append")
def transparency_append(req: TransparencyAppendRequest, db: sqlite3.Connection = Depends(get_db)):
    return append_transparency_entry(
        db,
        artifact_digest=req.artifact_digest,
        envelope_digest=req.envelope_digest,
        public_key_fingerprint=req.public_key_fingerprint,
        algorithm=req.algorithm,
        merkle_root_ref=req.merkle_root_ref,
    )


@router.get("/transparency/verify")
def transparency_verify(db: sqlite3.Connection = Depends(get_db)):
    return verify_transparency_log(db)


@router.get("/transparency/history")
def transparency_history(limit: int = Query(default=30, ge=1, le=100), db: sqlite3.Connection = Depends(get_db)):
    rows = db.execute("SELECT * FROM signsentry_transparency_log ORDER BY seq_id DESC LIMIT ?", (limit,)).fetchall()
    return {"count": len(rows), "entries": [dict(r) for r in rows]}


@router.post("/certificates/assess")
def assess_cert_trust(req: CertTrustAssessRequest, db: sqlite3.Connection = Depends(get_db)):
    return assess_signer_certificate_trust(
        db,
        public_key_fingerprint=req.public_key_fingerprint,
        signature_valid=req.signature_valid,
    )


@router.post("/benchmark")
def benchmark_signature(req: SigBenchmarkRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return benchmark_signature_algorithm(
            db,
            algorithm=req.algorithm,
            repetitions=req.repetitions,
            warmup=req.warmup,
            message_bytes=req.message_bytes,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/recommend")
def recommend_signature(req: SigRecommendRequest, db: sqlite3.Connection = Depends(get_db)):
    return recommend_signature_algorithm(db, weights=req.weights)


@router.get("/enterprise")
def get_enterprise_integrity(db: sqlite3.Connection = Depends(get_db)):
    return integrate_enterprise_integrity(db)


@router.post("/enterprise/{asset_id}")
def link_enterprise_integrity(asset_id: str, req: EnterpriseIntegrityLinkRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return integrate_enterprise_integrity(db, asset_id=asset_id, envelope_id=req.envelope_id, notes=req.notes)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/export.json")
def export_signsentry_json(db: sqlite3.Connection = Depends(get_db)):
    envs = [dict(r) for r in db.execute("SELECT envelope_id, filename, artifact_digest, signature_algorithm, public_key_fingerprint, verified, created_at FROM signsentry_envelopes ORDER BY created_at DESC LIMIT 50").fetchall()]
    benches = [dict(r) for r in db.execute("SELECT bench_id, algorithm, operation, median_ms, mean_ms, signature_bytes, public_key_bytes, created_at FROM signsentry_benchmarks ORDER BY created_at DESC LIMIT 50").fetchall()]
    tlog = verify_transparency_log(db)
    return Response(
        content=json.dumps({"generated_at": datetime.now(timezone.utc).isoformat(), "envelopes": envs, "benchmarks": benches, "transparency": tlog}, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": "attachment; filename=signsentry-report.json"},
    )


@router.get("/export.csv")
def export_signsentry_csv(db: sqlite3.Connection = Depends(get_db)):
    rows = db.execute("SELECT bench_id, created_at, algorithm, operation, repetitions, median_ms, mean_ms, std_ms, p95_ms, p99_ms, ops_per_sec, public_key_bytes, signature_bytes FROM signsentry_benchmarks ORDER BY created_at DESC LIMIT 200").fetchall()
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["bench_id", "created_at", "algorithm", "operation", "repetitions", "median_ms", "mean_ms", "std_ms", "p95_ms", "p99_ms", "ops_per_sec", "public_key_bytes", "signature_bytes"])
    for r in rows:
        writer.writerow([r[k] for k in r.keys()])
    return Response(content=out.getvalue(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=signsentry-benchmarks.csv"})


@router.get("/export.pdf")
def export_signsentry_pdf(db: sqlite3.Connection = Depends(get_db)):
    caps = get_signature_capabilities()
    tlog = verify_transparency_log(db)
    envs = db.execute("SELECT filename, signature_algorithm, public_key_fingerprint, verified FROM signsentry_envelopes ORDER BY created_at DESC LIMIT 10").fetchall()
    benches = db.execute("SELECT algorithm, operation, median_ms, signature_bytes FROM signsentry_benchmarks ORDER BY created_at DESC LIMIT 10").fetchall()
    lines = [
        "SIGNSENTRY - DIGITAL INTEGRITY & POST-QUANTUM SIGNATURE REPORT",
        f"Generated At (UTC): {datetime.now(timezone.utc).isoformat()}",
        f"liboqs: {caps.get('liboqs_version') or 'Unavailable'} | Key Policy: Ephemeral keys only (no private keys stored)",
        f"Transparency Log: entries={tlog['entry_count']} | chain_valid={tlog['chain_valid']}",
        "--------------------------------------------------------------------------------",
        "1. DETACHED SIGNATURE ENVELOPES (TOP 10)",
    ]
    for e in envs:
        lines.append(f"   {e['filename']} | {e['signature_algorithm']} | fp={e['public_key_fingerprint'][:16]} | verified={bool(e['verified'])}")
    lines.append("--------------------------------------------------------------------------------")
    lines.append("2. SIGNATURE BENCHMARKS (TOP 10)")
    for b in benches:
        lines.append(f"   {b['algorithm']} | {b['operation']} | med={b['median_ms']}ms | sig={b['signature_bytes']}B")
    return Response(content=_build_minimal_pdf(lines), media_type="application/pdf", headers={"Content-Disposition": "attachment; filename=signsentry-report.pdf"})
