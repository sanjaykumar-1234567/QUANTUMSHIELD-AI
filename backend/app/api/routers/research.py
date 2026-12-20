"""QUANTUMSHIELD RESEARCH HUB API endpoints."""

import csv
from datetime import datetime, timezone
import io
import json
import sqlite3
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel

from app.api.routers.reports import _build_minimal_pdf
from app.database.session import get_db
from app.research.hub import (
    assess_scientific_evidence,
    compare_experiments,
    create_project,
    get_project,
    get_research_analytics,
    get_unified_datasets_and_readiness,
    get_unified_experiment,
    get_unified_models,
    link_experiment_to_project,
    list_projects,
    list_unified_experiments,
    reproduce_experiment,
    save_config_snapshot,
    update_project,
)
from app.research.workflows import (
    WORKFLOW_TEMPLATES,
    compile_project_report,
    execute_workflow_sync,
    retry_workflow,
    start_workflow_async,
)

router = APIRouter(prefix="/research", tags=["research"])


class ProjectCreateRequest(BaseModel):
    title: str
    objective: str
    domain: str = "cross_domain"
    hypothesis: str = ""
    research_questions: list[str] = []
    methodology: str = ""
    conclusions_authored: str = ""
    limitations: str = ""


class ProjectUpdateRequest(BaseModel):
    status: str | None = None
    conclusions_authored: str | None = None
    limitations: str | None = None


class LinkExperimentRequest(BaseModel):
    experiment_id: str
    module: str


class ConfigSnapshotRequest(BaseModel):
    experiment_id: str
    module: str
    config: dict[str, object]


class ReproduceRequest(BaseModel):
    experiment_id: str


class CompareRequest(BaseModel):
    experiment_ids: list[str]
    title: str = "Cross-Experiment Comparison"


class WorkflowExecuteRequest(BaseModel):
    project_id: str | None = None
    async_job: bool = False


class EvidenceAssessRequest(BaseModel):
    experiment_id: str


class ReportRequest(BaseModel):
    project_id: str


@router.get("/overview")
def research_overview(db: sqlite3.Connection = Depends(get_db)):
    return {
        "analytics": get_research_analytics(db),
        "datasets": get_unified_datasets_and_readiness(db)["readiness_summary"],
        "workflows_available": WORKFLOW_TEMPLATES,
    }


@router.get("/projects")
def get_research_projects(db: sqlite3.Connection = Depends(get_db)):
    items = list_projects(db)
    return {"count": len(items), "projects": items}


@router.post("/projects")
def create_research_project(req: ProjectCreateRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return create_project(
            db,
            title=req.title,
            objective=req.objective,
            domain=req.domain,
            hypothesis=req.hypothesis,
            research_questions=req.research_questions,
            methodology=req.methodology,
            conclusions_authored=req.conclusions_authored,
            limitations=req.limitations,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/projects/{project_id}")
def get_research_project(project_id: str, db: sqlite3.Connection = Depends(get_db)):
    try:
        return get_project(db, project_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.patch("/projects/{project_id}")
def patch_research_project(project_id: str, req: ProjectUpdateRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return update_project(
            db,
            project_id,
            status=req.status,
            conclusions_authored=req.conclusions_authored,
            limitations=req.limitations,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/projects/{project_id}/experiments")
def attach_experiment(project_id: str, req: LinkExperimentRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return link_experiment_to_project(db, project_id, req.experiment_id, req.module)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/experiments")
def unified_experiments(
    module: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: sqlite3.Connection = Depends(get_db),
):
    return list_unified_experiments(db, module=module, limit=limit, offset=offset)


@router.get("/experiments/{experiment_id}")
def unified_experiment_detail(experiment_id: str, db: sqlite3.Connection = Depends(get_db)):
    exp = get_unified_experiment(db, experiment_id)
    if exp is None:
        raise HTTPException(status_code=404, detail=f"Experiment '{experiment_id}' not found.")
    return exp


@router.get("/datasets")
@router.get("/datasets/readiness")
def unified_datasets(db: sqlite3.Connection = Depends(get_db)):
    return get_unified_datasets_and_readiness(db)


@router.get("/configurations")
def list_configurations(limit: int = Query(default=30, ge=1, le=100), db: sqlite3.Connection = Depends(get_db)):
    rows = db.execute("SELECT * FROM research_config_snapshots ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
    return {
        "count": len(rows),
        "snapshots": [{**dict(r), "config": json.loads(r["config_json"]), "env": json.loads(r["env_json"])} for r in rows],
    }


@router.post("/configurations")
def create_configuration(req: ConfigSnapshotRequest, db: sqlite3.Connection = Depends(get_db)):
    return save_config_snapshot(db, experiment_id=req.experiment_id, module=req.module, config=req.config)


@router.post("/reproduce")
def reproduce(req: ReproduceRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return reproduce_experiment(db, experiment_id=req.experiment_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/compare")
def compare(req: CompareRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return compare_experiments(db, experiment_ids=req.experiment_ids, title=req.title)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/workflows")
def list_workflows(db: sqlite3.Connection = Depends(get_db)):
    rows = db.execute("SELECT * FROM research_workflows ORDER BY created_at DESC LIMIT 30").fetchall()
    return {
        "templates": WORKFLOW_TEMPLATES,
        "runs": [{**dict(r), "steps": json.loads(r["steps_json"])} for r in rows],
    }


@router.post("/workflows/{workflow_type}/execute")
def run_workflow(workflow_type: str, req: WorkflowExecuteRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        if req.async_job:
            return start_workflow_async(db, workflow_type=workflow_type, project_id=req.project_id)
        return execute_workflow_sync(db, workflow_type=workflow_type, project_id=req.project_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/workflows/{workflow_id}/status")
def workflow_status(workflow_id: str, db: sqlite3.Connection = Depends(get_db)):
    row = db.execute("SELECT * FROM research_workflows WHERE workflow_id = ?", (workflow_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail=f"Workflow '{workflow_id}' not found.")
    return {**dict(row), "steps": json.loads(row["steps_json"])}


@router.post("/workflows/{workflow_id}/retry")
def workflow_retry(workflow_id: str, db: sqlite3.Connection = Depends(get_db)):
    try:
        return retry_workflow(db, workflow_id=workflow_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/evidence/assess")
def assess_evidence(req: EvidenceAssessRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return assess_scientific_evidence(db, experiment_id=req.experiment_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/models")
def unified_models(db: sqlite3.Connection = Depends(get_db)):
    return get_unified_models(db)


@router.get("/analytics")
def research_analytics(db: sqlite3.Connection = Depends(get_db)):
    return get_research_analytics(db)


@router.post("/reports")
def generate_project_report(req: ReportRequest, db: sqlite3.Connection = Depends(get_db)):
    try:
        return compile_project_report(db, project_id=req.project_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/reports/export.csv")
def export_research_csv(db: sqlite3.Connection = Depends(get_db)):
    exps = list_unified_experiments(db, limit=200)["experiments"]  # type: ignore[index]
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["experiment_id", "module", "experiment_type", "algorithm", "provenance", "reproducibility_status", "created_at"])
    for e in exps:
        writer.writerow([e["experiment_id"], e["module"], e["experiment_type"], e["algorithm"], e["provenance"], e["reproducibility_status"], e["created_at"]])
    return Response(content=out.getvalue(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=research-hub-experiments.csv"})


@router.get("/reports/export.pdf")
def export_research_hub_pdf(db: sqlite3.Connection = Depends(get_db)):
    an = get_research_analytics(db)
    ds = get_unified_datasets_and_readiness(db)["readiness_summary"]
    lines = [
        "QUANTUMSHIELD RESEARCH HUB - CONSOLIDATED EVIDENCE REPORT",
        f"Generated At (UTC): {datetime.now(timezone.utc).isoformat()}",
        f"Projects: {an['total_projects']} | Unified Experiments: {an['total_experiments']} | Models: {an['total_models']} | Workflows: {an['total_workflows']}",
        f"Dataset Readiness: real_benchmarks={ds['real_benchmark_runs']} | sca_datasets={ds['registered_sca_datasets']} | ascad_v1_acquired={ds['ascad_v1_acquired']}",
        "--------------------------------------------------------------------------------",
        "1. EXPERIMENTS BY MODULE",
    ]
    for m in an["experiments_by_module"]:
        lines.append(f"   {m['module']}: {m['count']}")
    lines.append("--------------------------------------------------------------------------------")
    lines.append("2. REPRODUCIBILITY STATUS")
    for r in an["reproducibility_distribution"]:
        lines.append(f"   {r['status']}: {r['count']}")
    return Response(content=_build_minimal_pdf(lines), media_type="application/pdf", headers={"Content-Disposition": "attachment; filename=research-hub-report.pdf"})
