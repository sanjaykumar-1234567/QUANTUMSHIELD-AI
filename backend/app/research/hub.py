"""Unified Experiment Registry, Dataset Provenance, Reproducibility, Comparison & Evidence Engine."""

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
import uuid

from app.api.routers.benchmark import execute_benchmark
from app.benchmark.schemas import BenchmarkRequest
from app.protocol.protoguard import execute_protocol_kex
from app.side_channel.datasets import get_dataset_catalog
from app.side_channel.ml_dl import train_side_channel_model

VALID_DOMAINS = {
    "post_quantum_cryptography",
    "cryptographic_benchmarking",
    "hybrid_protocol_intelligence",
    "enterprise_crypto_agility",
    "digital_integrity",
    "side_channel_leakage",
    "ai_ml_dl_research",
    "cross_domain",
}


def create_project(
    db: sqlite3.Connection,
    *,
    title: str,
    objective: str,
    domain: str = "cross_domain",
    hypothesis: str = "",
    research_questions: list[str] | None = None,
    methodology: str = "",
    conclusions_authored: str = "",
    limitations: str = "",
) -> dict[str, object]:
    if domain not in VALID_DOMAINS:
        raise ValueError(f"Invalid research domain '{domain}'.")
    pid = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()
    rqs = research_questions or []
    db.execute(
        """
        INSERT INTO research_projects (
            project_id, title, objective, domain, hypothesis, research_questions_json,
            methodology, conclusions_authored, limitations, status, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (pid, title, objective, domain, hypothesis, json.dumps(rqs), methodology, conclusions_authored, limitations, "active", now_iso, now_iso),
    )
    db.commit()
    return get_project(db, pid)


def update_project(
    db: sqlite3.Connection,
    project_id: str,
    *,
    status: str | None = None,
    conclusions_authored: str | None = None,
    limitations: str | None = None,
) -> dict[str, object]:
    row = db.execute("SELECT * FROM research_projects WHERE project_id = ?", (project_id,)).fetchone()
    if row is None:
        raise ValueError(f"Research project '{project_id}' not found.")
    now_iso = datetime.now(timezone.utc).isoformat()
    db.execute(
        """
        UPDATE research_projects
        SET status = ?, conclusions_authored = ?, limitations = ?, updated_at = ?
        WHERE project_id = ?
        """,
        (
            status if status is not None else row["status"],
            conclusions_authored if conclusions_authored is not None else row["conclusions_authored"],
            limitations if limitations is not None else row["limitations"],
            now_iso,
            project_id,
        ),
    )
    db.commit()
    return get_project(db, project_id)


def get_project(db: sqlite3.Connection, project_id: str) -> dict[str, object]:
    row = db.execute("SELECT * FROM research_projects WHERE project_id = ?", (project_id,)).fetchone()
    if row is None:
        raise ValueError(f"Research project '{project_id}' not found.")
    links = db.execute(
        "SELECT experiment_id, module, created_at FROM research_project_links WHERE project_id = ? ORDER BY created_at DESC",
        (project_id,),
    ).fetchall()
    return {
        **dict(row),
        "research_questions": json.loads(row["research_questions_json"]),
        "linked_experiments": [dict(l) for l in links],
    }


def list_projects(db: sqlite3.Connection) -> list[dict[str, object]]:
    rows = db.execute("SELECT * FROM research_projects ORDER BY updated_at DESC LIMIT 50").fetchall()
    out = []
    for r in rows:
        cnt = db.execute("SELECT COUNT(*) FROM research_project_links WHERE project_id = ?", (r["project_id"],)).fetchone()[0]
        out.append({**dict(r), "research_questions": json.loads(r["research_questions_json"]), "experiment_count": cnt})
    return out


def link_experiment_to_project(db: sqlite3.Connection, project_id: str, experiment_id: str, module: str) -> dict[str, object]:
    if db.execute("SELECT 1 FROM research_projects WHERE project_id = ?", (project_id,)).fetchone() is None:
        raise ValueError(f"Research project '{project_id}' not found.")
    lid = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()
    db.execute(
        "INSERT INTO research_project_links (link_id, project_id, experiment_id, module, created_at) VALUES (?, ?, ?, ?, ?)",
        (lid, project_id, experiment_id, module, now_iso),
    )
    db.execute("UPDATE research_projects SET updated_at = ? WHERE project_id = ?", (now_iso, project_id))
    db.commit()
    return get_project(db, project_id)


def list_unified_experiments(
    db: sqlite3.Connection,
    *,
    module: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> dict[str, object]:
    """Discover existing experiments across all QUANTUMSHIELD modules without duplicating records."""
    links_map: dict[str, list[str]] = {}
    for l in db.execute("SELECT experiment_id, project_id FROM research_project_links").fetchall():
        links_map.setdefault(l["experiment_id"], []).append(l["project_id"])

    repro_map: dict[str, str] = {}
    for rr in db.execute("SELECT source_experiment_id, repro_status FROM research_reproducibility_runs ORDER BY created_at DESC").fetchall():
        repro_map.setdefault(rr["source_experiment_id"], rr["repro_status"])

    items: list[dict[str, object]] = []

    if module in (None, "benchmark"):
        for r in db.execute("SELECT run_id, created_at, data_origin, liboqs_version, repetitions, warmup_iterations, environment_json FROM bench_runs ORDER BY created_at DESC LIMIT 50").fetchall():
            meas = db.execute("SELECT algorithm, operation, mean_ms FROM bench_measurements WHERE run_id = ? AND supported = 1", (r["run_id"],)).fetchall()
            items.append({
                "experiment_id": r["run_id"],
                "module": "benchmark",
                "experiment_type": "crypto_benchmark",
                "algorithm": meas[0]["algorithm"] if meas else "multi_algorithm",
                "dataset_id": None,
                "model_id": None,
                "metrics": {"operations_measured": len(meas), "sample_mean_ms": meas[0]["mean_ms"] if meas else None},
                "provenance": r["data_origin"],
                "environment": json.loads(r["environment_json"]),
                "project_ids": links_map.get(r["run_id"], []),
                "reproducibility_status": repro_map.get(r["run_id"], "not_tested"),
                "created_at": r["created_at"],
            })

    if module in (None, "ai"):
        for r in db.execute("SELECT * FROM ai_experiments ORDER BY created_at DESC LIMIT 50").fetchall():
            items.append({
                "experiment_id": r["experiment_id"],
                "module": "ai",
                "experiment_type": r["task_name"],
                "algorithm": r["model_family"],
                "dataset_id": r["dataset_source"],
                "model_id": None,
                "metrics": json.loads(r["metrics_json"]),
                "provenance": "trained_ml_dl_experiment",
                "random_seed": r["random_seed"],
                "project_ids": links_map.get(r["experiment_id"], []),
                "reproducibility_status": repro_map.get(r["experiment_id"], "not_tested"),
                "created_at": r["created_at"],
            })

    if module in (None, "decision"):
        for r in db.execute("SELECT * FROM decision_recommendations ORDER BY created_at DESC LIMIT 40").fetchall():
            items.append({
                "experiment_id": r["recommendation_id"],
                "module": "decision",
                "experiment_type": f"recommendation:{r['operation_category']}",
                "algorithm": r["recommended_algorithm"] or "none",
                "dataset_id": None,
                "model_id": None,
                "metrics": {"preference": r["preference"]},
                "provenance": r["evidence_level"],
                "project_ids": links_map.get(r["recommendation_id"], []),
                "reproducibility_status": repro_map.get(r["recommendation_id"], "not_tested"),
                "created_at": r["created_at"],
            })

    if module in (None, "protoguard"):
        for r in db.execute("SELECT * FROM protocol_experiments ORDER BY created_at DESC LIMIT 40").fetchall():
            items.append({
                "experiment_id": r["experiment_id"],
                "module": "protoguard",
                "experiment_type": "key_establishment",
                "algorithm": r["mode"],
                "dataset_id": None,
                "model_id": None,
                "metrics": {"crypto_latency_ms": r["crypto_latency_ms"], "verified": bool(r["shared_secret_verified"]), "tamper_rejected": bool(r["tamper_rejected"])},
                "provenance": "actual_crypto_operation",
                "project_ids": links_map.get(r["experiment_id"], []),
                "reproducibility_status": repro_map.get(r["experiment_id"], "not_tested"),
                "created_at": r["created_at"],
            })

    if module in (None, "signsentry"):
        for r in db.execute("SELECT envelope_id, signature_algorithm, artifact_size, verified, provenance, created_at FROM signsentry_envelopes ORDER BY created_at DESC LIMIT 40").fetchall():
            items.append({
                "experiment_id": r["envelope_id"],
                "module": "signsentry",
                "experiment_type": "detached_signature",
                "algorithm": r["signature_algorithm"],
                "dataset_id": None,
                "model_id": None,
                "metrics": {"artifact_size": r["artifact_size"], "verified": bool(r["verified"])},
                "provenance": r["provenance"],
                "project_ids": links_map.get(r["envelope_id"], []),
                "reproducibility_status": repro_map.get(r["envelope_id"], "not_tested"),
                "created_at": r["created_at"],
            })

    if module in (None, "leaklab"):
        for r in db.execute("SELECT * FROM side_channel_experiments ORDER BY created_at DESC LIMIT 40").fetchall():
            ls = json.loads(r["leakage_summary_json"])
            items.append({
                "experiment_id": r["experiment_id"],
                "module": "leaklab",
                "experiment_type": "side_channel_model",
                "algorithm": r["method"],
                "dataset_id": r["dataset_id"],
                "model_id": ls.get("model_id"),
                "metrics": json.loads(r["metrics_json"]),
                "provenance": ls.get("split_strategy", "side_channel_experiment"),
                "project_ids": links_map.get(r["experiment_id"], []),
                "reproducibility_status": repro_map.get(r["experiment_id"], "not_tested"),
                "created_at": r["created_at"],
            })

    if module in (None, "migration"):
        for r in db.execute("SELECT * FROM migration_scenarios ORDER BY created_at DESC LIMIT 30").fetchall():
            items.append({
                "experiment_id": r["scenario_id"],
                "module": "migration",
                "experiment_type": f"migration:{r['strategy']}",
                "algorithm": r["strategy"],
                "dataset_id": None,
                "model_id": None,
                "metrics": {"asset_count": r["asset_count"], "estimated_effort_days": r["estimated_effort_days"], "residual_risk_score": r["residual_risk_score"]},
                "provenance": "simulated_migration",
                "project_ids": links_map.get(r["scenario_id"], []),
                "reproducibility_status": repro_map.get(r["scenario_id"], "not_tested"),
                "created_at": r["created_at"],
            })

    # Deduplicate strictly by (module, experiment_id) so linked records never inflate counts
    seen_keys: set[tuple[str, str]] = set()
    unique_items: list[dict[str, object]] = []
    for item in items:
        k = (str(item["module"]), str(item["experiment_id"]))
        if k not in seen_keys:
            seen_keys.add(k)
            unique_items.append(item)

    unique_items.sort(key=lambda x: str(x["created_at"]), reverse=True)
    sliced = unique_items[offset : offset + limit]
    return {"total": len(unique_items), "count": len(sliced), "experiments": sliced}


def get_unified_experiment(db: sqlite3.Connection, experiment_id: str) -> dict[str, object] | None:
    all_exps = list_unified_experiments(db, limit=500)["experiments"]  # type: ignore[index]
    for e in all_exps:
        if e["experiment_id"] == experiment_id:
            return e
    return None


def get_unified_datasets_and_readiness(db: sqlite3.Connection) -> dict[str, object]:
    """Unify dataset_manifests, side_channel_datasets, and public catalog status honestly."""
    manifests = [dict(r) for r in db.execute("SELECT * FROM dataset_manifests ORDER BY validated_at DESC").fetchall()]
    sca_ds = [
        {**dict(r), "summary": json.loads(r["summary_json"])}
        for r in db.execute("SELECT * FROM side_channel_datasets ORDER BY created_at DESC").fetchall()
    ]
    catalog = get_dataset_catalog()
    catalog_status = []
    for c in catalog:
        present = bool(c["present_locally"])
        status = "registered_and_usable" if present else (
            "download_blocked" if int(c["approx_size_mb"]) > 500 else "official_source_identified"
        )
        catalog_status.append({
            "dataset_key": c["dataset_key"],
            "name": c["name"],
            "source": c["source"],
            "license": c["license"],
            "approx_size_mb": c["approx_size_mb"],
            "acquisition_status": status,
            "acquired": present,
            "limitations": c["limitations"],
        })

    real_exps = db.execute("SELECT COUNT(*) FROM bench_runs").fetchone()[0]
    synth_sca = sum(1 for d in sca_ds if "synthetic" in str(d["provenance"]).lower())
    return {
        "manifests": manifests,
        "side_channel_datasets": sca_ds,
        "public_catalog_readiness": catalog_status,
        "readiness_summary": {
            "real_benchmark_runs": real_exps,
            "registered_sca_datasets": len(sca_ds),
            "synthetic_fixture_sca_datasets": synth_sca,
            "ascad_v1_acquired": any(c["dataset_key"] == "ascad_v1_fixed" and c["acquired"] for c in catalog_status),
        },
    }


def save_config_snapshot(db: sqlite3.Connection, *, experiment_id: str, module: str, config: dict[str, object]) -> dict[str, object]:
    sid = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()
    env = {"module": module, "captured_at": now_iso}
    db.execute(
        "INSERT INTO research_config_snapshots (snapshot_id, experiment_id, module, config_json, env_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (sid, experiment_id, module, json.dumps(config), json.dumps(env), now_iso),
    )
    db.commit()
    return {"snapshot_id": sid, "experiment_id": experiment_id, "module": module, "config": config, "created_at": now_iso}


def reproduce_experiment(db: sqlite3.Connection, *, experiment_id: str) -> dict[str, object]:
    """Rerun a supported experiment into a NEW record without overwriting the original."""
    exp = get_unified_experiment(db, experiment_id)
    if exp is None:
        raise ValueError(f"Experiment '{experiment_id}' not found in unified registry.")

    module = str(exp["module"])
    repro_id = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()
    rerun_id: str | None = None
    checksum_verified: bool | None = None
    repro_status = "configuration_reproduced"
    notes = ""

    if module == "benchmark":
        alg = str(exp["algorithm"])
        res = execute_benchmark(BenchmarkRequest(algorithms=[alg], repetitions=5, warmup_iterations=1), db)
        rerun_id = str(res.run_id)
        repro_status = "execution_successfully_rerun"
        notes = "Crypto execution rerun; latency varies with CPU load (not bit-for-bit deterministic)."
    elif module == "protoguard":
        alg = str(exp["algorithm"])
        res = execute_protocol_kex(db, alg)
        rerun_id = str(res["experiment_id"])
        repro_status = "results_numerically_consistent" if res.get("shared_secret_verified") else "execution_successfully_rerun"
        notes = "Ephemeral KEX rerun; shared-secret agreement verified."
    elif module == "leaklab" and exp.get("dataset_id"):
        ds = db.execute("SELECT source_path FROM side_channel_datasets WHERE dataset_id = ?", (exp["dataset_id"],)).fetchone()
        if ds and Path(ds["source_path"]).exists():
            res = train_side_channel_model(db, dataset_id=str(exp["dataset_id"]), model_family=str(exp["algorithm"]), epochs=10)
            rerun_id = str(res["experiment_id"])
            repro_status = "execution_successfully_rerun"
            notes = "Rerun with fixed seed and identical dataset."
        else:
            repro_status = "results_not_directly_comparable"
            notes = "Source trace file no longer present on disk."
    else:
        repro_status = "results_not_directly_comparable"
        notes = f"Automated rerun is not supported for module '{module}'; configuration lineage preserved."

    if exp.get("model_id"):
        m_row = db.execute("SELECT artifact_path, sha256 FROM ai_models WHERE model_id = ?", (exp["model_id"],)).fetchone()
        if m_row and Path(m_row["artifact_path"]).exists():
            actual = hashlib.sha256(Path(m_row["artifact_path"]).read_bytes()).hexdigest()
            checksum_verified = actual == m_row["sha256"]

    db.execute(
        """
        INSERT INTO research_reproducibility_runs (
            repro_id, source_experiment_id, rerun_experiment_id, module,
            repro_status, checksum_verified, comparison_notes, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (repro_id, experiment_id, rerun_id, module, repro_status, 1 if checksum_verified else (0 if checksum_verified is False else None), notes, now_iso),
    )
    db.commit()
    return {
        "repro_id": repro_id,
        "source_experiment_id": experiment_id,
        "rerun_experiment_id": rerun_id,
        "module": module,
        "repro_status": repro_status,
        "checksum_verified": checksum_verified,
        "notes": notes,
        "created_at": now_iso,
    }


def compare_experiments(db: sqlite3.Connection, *, experiment_ids: list[str], title: str = "Cross-Experiment Comparison") -> dict[str, object]:
    """Compare experiments only when modules and evaluation conditions are scientifically compatible."""
    if len(experiment_ids) < 2:
        raise ValueError("At least 2 experiment_ids are required for comparison.")

    exps = [get_unified_experiment(db, eid) for eid in experiment_ids]
    if any(e is None for e in exps):
        raise ValueError("One or more experiment_ids were not found.")

    modules = {str(e["module"]) for e in exps if e}
    datasets = {str(e.get("dataset_id")) for e in exps if e and e.get("dataset_id")}
    reasons: list[str] = []
    if len(modules) > 1:
        reasons.append(f"Incompatible modules {sorted(modules)}; metrics across distinct domains are not directly comparable.")
    if "leaklab" in modules and len(datasets) > 1:
        reasons.append(f"Side-channel experiments used different datasets ({sorted(datasets)}).")

    compatible = len(reasons) == 0
    cid = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()
    payload = {
        "comparison_id": cid,
        "title": title,
        "module_scope": ",".join(sorted(modules)),
        "compatible": compatible,
        "incompatibility_reasons": reasons,
        "experiments": exps,
        "created_at": now_iso,
    }
    db.execute(
        """
        INSERT INTO research_comparisons (
            comparison_id, title, module_scope, compatible, incompatibility_reasons_json, result_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (cid, title, payload["module_scope"], 1 if compatible else 0, json.dumps(reasons), json.dumps(payload), now_iso),
    )
    db.commit()
    return payload


def assess_scientific_evidence(db: sqlite3.Connection, *, experiment_id: str) -> dict[str, object]:
    """Assess evidence completeness, warnings, missing items, and limitations without arbitrary scores."""
    exp = get_unified_experiment(db, experiment_id)
    if exp is None:
        raise ValueError(f"Experiment '{experiment_id}' not found.")

    warnings: list[str] = []
    missing: list[str] = []
    is_simulated = "simulated" in str(exp.get("provenance", ""))
    is_synthetic = "synthetic" in str(exp.get("dataset_id") or "").lower()
    if exp["module"] == "leaklab" and exp.get("dataset_id"):
        ds_row = db.execute("SELECT provenance FROM side_channel_datasets WHERE dataset_id = ?", (exp["dataset_id"],)).fetchone()
        if ds_row and "synthetic" in str(ds_row["provenance"]).lower():
            is_synthetic = True

    checks = {
        "has_provenance": bool(exp.get("provenance")),
        "has_metrics": bool(exp.get("metrics")),
        "has_dataset_or_target": bool(exp.get("dataset_id") or exp["module"] in {"benchmark", "protoguard", "signsentry", "decision"}),
        "has_reproducibility_check": exp.get("reproducibility_status") != "not_tested",
        "has_project_link": bool(exp.get("project_ids")),
        "uses_real_measured_evidence": not (is_simulated or is_synthetic),
    }
    if not checks["has_reproducibility_check"]:
        missing.append("No reproducibility rerun recorded yet.")
    if not checks["has_project_link"]:
        missing.append("Not yet associated with a Research Project.")
    if is_simulated:
        warnings.append("Result derives from simulation, not direct hardware/network measurement.")
    if is_synthetic:
        warnings.append("Uses synthetic test fixture rather than public research traces.")

    completeness = round(sum(1 for v in checks.values() if v) / len(checks), 2)
    aid = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()
    res = {
        "assessment_id": aid,
        "experiment_id": experiment_id,
        "module": exp["module"],
        "completeness_ratio": completeness,
        "checks": checks,
        "warnings": warnings,
        "missing_information": missing,
        "reproducibility_status": exp.get("reproducibility_status", "not_tested"),
        "limitations": "Evidence completeness reflects recorded metadata only; large sample counts or completeness do not prove generalization.",
        "created_at": now_iso,
    }
    db.execute(
        """
        INSERT INTO research_evidence_assessments (
            assessment_id, experiment_id, module, completeness_ratio, warnings_json,
            missing_json, reproducibility_status, result_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (aid, experiment_id, exp["module"], completeness, json.dumps(warnings), json.dumps(missing), res["reproducibility_status"], json.dumps(res), now_iso),
    )
    db.commit()
    return res


def get_unified_models(db: sqlite3.Connection) -> dict[str, object]:
    rows = db.execute("SELECT * FROM ai_models ORDER BY created_at DESC LIMIT 60").fetchall()
    models = []
    for r in rows:
        metrics = json.loads(r["metrics_json"])
        p = Path(r["artifact_path"])
        chk_ok = hashlib.sha256(p.read_bytes()).hexdigest() == r["sha256"] if p.exists() else False
        models.append({
            "model_id": r["model_id"],
            "model_name": r["model_name"],
            "model_family": r["model_family"],
            "task_name": r["task_name"],
            "version": r["version"],
            "status": r["status"],
            "dataset_provenance": r["dataset_provenance"],
            "metrics": metrics,
            "checksum_verified": chk_ok,
            "created_at": r["created_at"],
        })
    return {"count": len(models), "models": models}


def get_research_analytics(db: sqlite3.Connection) -> dict[str, object]:
    exps = list_unified_experiments(db, limit=500)["experiments"]  # type: ignore[index]
    by_module: dict[str, int] = {}
    by_provenance: dict[str, int] = {}
    by_repro: dict[str, int] = {}
    for e in exps:
        m = str(e["module"])
        p = str(e["provenance"])
        r = str(e["reproducibility_status"])
        by_module[m] = by_module.get(m, 0) + 1
        by_provenance[p] = by_provenance.get(p, 0) + 1
        by_repro[r] = by_repro.get(r, 0) + 1

    return {
        "total_projects": db.execute("SELECT COUNT(*) FROM research_projects").fetchone()[0],
        "total_experiments": len(exps),
        "total_models": db.execute("SELECT COUNT(*) FROM ai_models").fetchone()[0],
        "total_workflows": db.execute("SELECT COUNT(*) FROM research_workflows").fetchone()[0],
        "experiments_by_module": [{"module": k, "count": v} for k, v in sorted(by_module.items())],
        "experiments_by_provenance": [{"provenance": k, "count": v} for k, v in sorted(by_provenance.items())],
        "reproducibility_distribution": [{"status": k, "count": v} for k, v in sorted(by_repro.items())],
    }
