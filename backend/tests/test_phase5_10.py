"""Phase 5.10 tests: QUANTUMSHIELD RESEARCH HUB Unified Experiments, Reproducibility & Evidence."""

from fastapi.testclient import TestClient

from app.main import app


def test_research_hub_projects_workflows_reproducibility_compare_and_reports():
    with TestClient(app) as client:
        # 1. Create & update research project
        proj = client.post(
            "/api/v1/research/projects",
            json={
                "title": "PQC Signature & Integrity Evaluation",
                "objective": "Evaluate classical vs PQC signing and migration impact.",
                "domain": "post_quantum_cryptography",
                "hypothesis": "ML-DSA-65 provides quantum-safe signing with manageable overhead.",
                "research_questions": ["What is the measured signing latency?"],
                "conclusions_authored": "Preliminary local CPU measurements only.",
            },
        )
        assert proj.status_code == 200
        pid = proj.json()["project_id"]

        # 2. Execute Workflow A and Workflow C linked to project
        wfa = client.post(
            "/api/v1/research/workflows/workflow_a_pqc_to_migration/execute",
            json={"project_id": pid, "async_job": False},
        )
        assert wfa.status_code == 200
        assert wfa.json()["status"] == "completed"
        bench_id = wfa.json()["steps"][0]["ref_id"]
        dec_id = wfa.json()["steps"][1]["ref_id"]

        wfc = client.post(
            "/api/v1/research/workflows/workflow_c_signsentry_integrity/execute",
            json={"project_id": pid, "async_job": False},
        )
        assert wfc.status_code == 200
        assert wfc.json()["status"] == "completed"

        # 3. Unified experiment discovery & config snapshot & rerun
        exps = client.get("/api/v1/research/experiments")
        assert exps.status_code == 200
        assert exps.json()["total"] >= 2

        snap = client.post(
            "/api/v1/research/configurations",
            json={"experiment_id": bench_id, "module": "benchmark", "config": {"repetitions": 5}},
        )
        assert snap.status_code == 200

        repro = client.post("/api/v1/research/reproduce", json={"experiment_id": bench_id})
        assert repro.status_code == 200
        assert repro.json()["rerun_experiment_id"] != bench_id
        assert repro.json()["repro_status"] == "execution_successfully_rerun"

        # 4. Compatible vs Incompatible comparison
        incompat = client.post(
            "/api/v1/research/compare",
            json={"experiment_ids": [bench_id, dec_id], "title": "Cross-module check"},
        )
        assert incompat.status_code == 200
        assert incompat.json()["compatible"] is False
        assert len(incompat.json()["incompatibility_reasons"]) >= 1

        compat = client.post(
            "/api/v1/research/compare",
            json={"experiment_ids": [bench_id, repro.json()["rerun_experiment_id"]], "title": "Benchmark rerun check"},
        )
        assert compat.status_code == 200
        assert compat.json()["compatible"] is True

        # 5. Evidence assessment
        ev = client.post("/api/v1/research/evidence/assess", json={"experiment_id": bench_id})
        assert ev.status_code == 200
        assert 0.0 <= ev.json()["completeness_ratio"] <= 1.0

        # 6. Dataset readiness (ASCADv1 must NOT be marked acquired)
        ds = client.get("/api/v1/research/datasets/readiness")
        assert ds.status_code == 200
        assert ds.json()["readiness_summary"]["ascad_v1_acquired"] is False

        # 7. Overview, models, analytics, project report, CSV & PDF exports
        assert client.get("/api/v1/research/overview").status_code == 200
        assert client.get("/api/v1/research/models").status_code == 200
        assert client.get("/api/v1/research/analytics").status_code == 200

        rep = client.post("/api/v1/research/reports", json={"project_id": pid})
        assert rep.status_code == 200
        assert rep.json()["6_authored_conclusions"] == "Preliminary local CPU measurements only."

        assert "experiment_id,module,experiment_type" in client.get("/api/v1/research/reports/export.csv").text
        assert client.get("/api/v1/research/reports/export.pdf").content.startswith(b"%PDF-")
