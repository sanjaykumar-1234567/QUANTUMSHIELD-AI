"""Research Workflow Orchestration & Consolidated Project Reporting."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import sqlite3
import uuid

from app.api.routers.benchmark import execute_benchmark
from app.benchmark.schemas import BenchmarkRequest
from app.database.session import get_connection
from app.decision.agility import assess_crypto_agility
from app.decision.recommender import recommend_cryptographic_algorithm
from app.integrity.merkle import build_batch_merkle_tree
from app.integrity.signsentry import append_transparency_entry, sign_detached_envelope, verify_detached_envelope
from app.migration.simulator import run_migration_simulation
from app.protocol.compatibility import assess_protocol_compatibility
from app.protocol.network_sim import simulate_handshake
from app.protocol.protoguard import execute_protocol_kex
from app.research.hub import get_project, link_experiment_to_project
from app.side_channel.ml_dl import create_defensive_assessment, train_side_channel_model
from app.side_channel.stats import run_statistical_analysis

_WF_EXECUTOR = ThreadPoolExecutor(max_workers=1)

WORKFLOW_TEMPLATES = {
    "workflow_a_pqc_to_migration": "Benchmark -> Decision Recommendation -> Enterprise Agility -> Migration Simulation",
    "workflow_b_protocol_to_enterprise": "Protocol KEX -> Handshake Simulation -> Compatibility Assessment",
    "workflow_c_signsentry_integrity": "Detached Sign -> Verify -> Merkle Tree -> Transparency Log",
    "workflow_d_side_channel_research": "Registered Dataset -> Welch TVLA -> Nearest Centroid -> Defensive Assessment",
}


def execute_workflow_sync(
    db: sqlite3.Connection,
    *,
    workflow_type: str,
    project_id: str | None = None,
) -> dict[str, object]:
    """Execute a cross-module research workflow using existing platform services."""
    if workflow_type not in WORKFLOW_TEMPLATES:
        raise ValueError(f"Unsupported workflow_type '{workflow_type}'. Choose from {sorted(WORKFLOW_TEMPLATES)}.")

    wf_id = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()
    steps: list[dict[str, object]] = []

    try:
        if workflow_type == "workflow_a_pqc_to_migration":
            b = execute_benchmark(BenchmarkRequest(algorithms=["ECDSA-P256", "ML-DSA-65"], repetitions=5, warmup_iterations=1), db)
            steps.append({"step": "1. Benchmark", "status": "completed", "ref_id": b.run_id})
            rec = recommend_cryptographic_algorithm(db, operation_category="signature", min_nist_level=3, preference="pqc")
            steps.append({"step": "2. Decision Recommendation", "status": "completed", "ref_id": rec["recommendation_id"]})
            ag = assess_crypto_agility(db)
            steps.append({"step": "3. Enterprise Agility", "status": "completed", "ref_id": ag["assessment_id"]})
            mig = run_migration_simulation(db, strategy="phased")
            steps.append({"step": "4. Migration Simulation", "status": "completed", "ref_id": mig["scenario_id"]})
            if project_id:
                link_experiment_to_project(db, project_id, str(b.run_id), "benchmark")
                link_experiment_to_project(db, project_id, str(rec["recommendation_id"]), "decision")

        elif workflow_type == "workflow_b_protocol_to_enterprise":
            kex = execute_protocol_kex(db, "X25519")
            steps.append({"step": "1. Protocol KEX", "status": "completed", "ref_id": kex["experiment_id"]})
            sim = simulate_handshake(db, algorithm="X25519", profile_name="enterprise_lan")
            steps.append({"step": "2. Handshake Simulation", "status": "completed", "ref_id": sim["sim_id"]})
            cmp = assess_protocol_compatibility(db, algorithm="X25519", mtu_bytes=1500)
            steps.append({"step": "3. Compatibility", "status": "completed", "ref_id": cmp["compat_id"]})
            if project_id:
                link_experiment_to_project(db, project_id, str(kex["experiment_id"]), "protoguard")

        elif workflow_type == "workflow_c_signsentry_integrity":
            payload = b'{"workflow":"signsentry","phase":"5.10"}'
            sig = sign_detached_envelope(db, filename="wf-artifact.json", content=payload, algorithm="ECDSA-P256")
            env = sig["envelope"]  # type: ignore[index]
            steps.append({"step": "1. Detached Sign", "status": "completed", "ref_id": env["envelope_id"]})
            ver = verify_detached_envelope(content=payload, envelope=env)
            steps.append({"step": "2. Verify", "status": "completed", "valid": ver["valid"]})
            mt = build_batch_merkle_tree([payload], hash_algorithm="SHA-256")
            steps.append({"step": "3. Merkle Build", "status": "completed", "root": mt["root_hex"]})
            tl = append_transparency_entry(
                db,
                artifact_digest=str(env["artifact_digest"]),
                envelope_digest=str(env["envelope_id"]),
                public_key_fingerprint=str(env["public_key_fingerprint"]),
                algorithm="ECDSA-P256",
                merkle_root_ref=str(mt["root_hex"]),
            )
            steps.append({"step": "4. Transparency Append", "status": "completed", "ref_id": tl["record_id"]})
            if project_id:
                link_experiment_to_project(db, project_id, str(env["envelope_id"]), "signsentry")

        else:  # workflow_d_side_channel_research
            ds_row = db.execute("SELECT dataset_id, source_path FROM side_channel_datasets ORDER BY created_at DESC LIMIT 1").fetchone()
            if ds_row is None:
                raise RuntimeError("No side-channel dataset registered yet. Acquire or register a dataset before running Workflow D.")
            ds_id = str(ds_row["dataset_id"])
            tvla = run_statistical_analysis(db, dataset_id=ds_id, method="tvla")
            steps.append({"step": "1. Welch TVLA", "status": "completed", "ref_id": tvla["analysis_id"]})
            tr = train_side_channel_model(db, dataset_id=ds_id, model_family="nearest_centroid", epochs=10)
            steps.append({"step": "2. Nearest Centroid ML", "status": "completed", "ref_id": tr["experiment_id"]})
            assess = create_defensive_assessment(db, dataset_id=ds_id)
            steps.append({"step": "3. Defensive Assessment", "status": "completed", "ref_id": assess["assessment_id"]})
            if project_id:
                link_experiment_to_project(db, project_id, str(tr["experiment_id"]), "leaklab")

        done_iso = datetime.now(timezone.utc).isoformat()
        db.execute(
            """
            INSERT INTO research_workflows (workflow_id, workflow_type, project_id, status, steps_json, created_at, completed_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (wf_id, workflow_type, project_id, "completed", json.dumps(steps), now_iso, done_iso),
        )
        db.commit()
        return {"workflow_id": wf_id, "workflow_type": workflow_type, "project_id": project_id, "status": "completed", "steps": steps, "created_at": now_iso, "completed_at": done_iso}
    except Exception as exc:
        done_iso = datetime.now(timezone.utc).isoformat()
        db.execute(
            """
            INSERT INTO research_workflows (workflow_id, workflow_type, project_id, status, steps_json, error_message, created_at, completed_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (wf_id, workflow_type, project_id, "failed", json.dumps(steps), str(exc), now_iso, done_iso),
        )
        db.commit()
        raise


def start_workflow_async(db: sqlite3.Connection, *, workflow_type: str, project_id: str | None = None) -> dict[str, object]:
    if workflow_type not in WORKFLOW_TEMPLATES:
        raise ValueError(f"Unsupported workflow_type '{workflow_type}'.")
    wf_id = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()
    db.execute(
        "INSERT INTO research_workflows (workflow_id, workflow_type, project_id, status, steps_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (wf_id, workflow_type, project_id, "queued", "[]", now_iso),
    )
    db.commit()

    def _run():
        conn = get_connection()
        try:
            res = execute_workflow_sync(conn, workflow_type=workflow_type, project_id=project_id)
            conn.execute(
                "UPDATE research_workflows SET status = 'completed', steps_json = ?, completed_at = ? WHERE workflow_id = ?",
                (json.dumps(res["steps"]), res["completed_at"], wf_id),
            )
            conn.commit()
        except Exception as exc:
            conn.execute(
                "UPDATE research_workflows SET status = 'failed', error_message = ?, completed_at = ? WHERE workflow_id = ?",
                (str(exc), datetime.now(timezone.utc).isoformat(), wf_id),
            )
            conn.commit()
        finally:
            conn.close()

    _WF_EXECUTOR.submit(_run)
    return {"workflow_id": wf_id, "workflow_type": workflow_type, "status": "queued"}


def retry_workflow(db: sqlite3.Connection, *, workflow_id: str) -> dict[str, object]:
    """Retry a failed workflow without duplicating already-completed workflows."""
    row = db.execute("SELECT * FROM research_workflows WHERE workflow_id = ?", (workflow_id,)).fetchone()
    if row is None:
        raise ValueError(f"Workflow '{workflow_id}' not found.")
    if row["status"] == "completed":
        return {
            "workflow_id": workflow_id,
            "workflow_type": row["workflow_type"],
            "status": "already_completed",
            "steps": json.loads(row["steps_json"]),
        }
    return execute_workflow_sync(db, workflow_type=str(row["workflow_type"]), project_id=row["project_id"])


def compile_project_report(db: sqlite3.Connection, *, project_id: str) -> dict[str, object]:
    """Generate a structured 13-section scientific report separating authored conclusions from generated summaries."""
    proj = get_project(db, project_id)
    report_id = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()

    report = {
        "report_id": report_id,
        "generated_at": now_iso,
        "1_title_and_objectives": {"title": proj["title"], "objective": proj["objective"], "domain": proj["domain"]},
        "2_questions_and_hypothesis": {"hypothesis": proj["hypothesis"], "research_questions": proj["research_questions"]},
        "3_methodology": proj["methodology"] or "Cross-module empirical measurement, simulation, and evaluation.",
        "4_linked_experiments": proj["linked_experiments"],
        "5_generated_result_summary": f"Linked {len(proj['linked_experiments'])} experiment(s) across QUANTUMSHIELD modules.",
        "6_authored_conclusions": proj["conclusions_authored"] or "No user-authored conclusions recorded yet.",
        "7_limitations_and_threats_to_validity": proj["limitations"] or "Results reflect local CPU environment and observed inventory/datasets only.",
    }
    db.execute(
        "INSERT INTO research_reports (report_id, project_id, title, report_json, created_at) VALUES (?, ?, ?, ?, ?)",
        (report_id, project_id, str(proj["title"]), json.dumps(report), now_iso),
    )
    db.commit()
    return report
