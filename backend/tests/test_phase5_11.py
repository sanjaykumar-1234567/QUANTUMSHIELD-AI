"""Phase 5.11 tests: AES_HD Catalog, Subsets, Enterprise Command Center, Risk Correlation & Workflow Recovery."""

import numpy as np
from fastapi.testclient import TestClient

from app.main import app


def test_phase5_11_enterprise_command_center_risk_and_aes_hd_catalog(tmp_path):
    with TestClient(app) as client:
        # 1. Verify AES_HD verified Zenodo entry & 500 MB confirmation gate
        cat = client.get("/api/v1/side-channel/catalog").json()["catalog"]
        aes_hd = next(c for c in cat if c["dataset_key"] == "aes_hd_zenodo")
        assert aes_hd["approx_size_mb"] == 519.2
        assert aes_hd["exact_size_bytes"] == 519200506
        assert aes_hd["download_url"] == "https://zenodo.org/records/19627220/files/aes_hd.npz?download=1"
        assert aes_hd["license"] == "CC-BY-4.0"

        acq = client.post(
            "/api/v1/side-channel/datasets/acquire",
            json={"dataset_key": "aes_hd_zenodo", "confirm_download": True, "allow_large_download": False},
        )
        assert acq.status_code == 200
        assert acq.json()["status"] in {"confirmation_required", "already_present"}
        if acq.json()["status"] == "confirmation_required":
            assert acq.json()["exceeds_limit"] is True

        # Other large datasets must remain blocked even if allow_large_download=True
        ascad_block = client.post(
            "/api/v1/side-channel/datasets/acquire",
            json={"dataset_key": "ascad_v1_fixed", "confirm_download": True, "allow_large_download": True},
        )
        assert ascad_block.status_code == 200
        assert ascad_block.json()["status"] in {"blocked_large_archive", "already_present"}

        # 2. Subset creation & Workflow D & Evidence realism
        rng = np.random.default_rng(11)
        traces = rng.normal(0.0, 0.5, size=(60, 40)).astype(np.float32)
        labels = np.array([i % 2 for i in range(60)])
        traces[labels == 1, 5:10] += 2.0
        npz_path = tmp_path / "temp_subset_source.npz"
        np.savez(npz_path, traces=traces, labels=labels)

        ds_id = client.post(
            "/api/v1/side-channel/datasets/register",
            json={"file_path": str(npz_path), "provenance": "unit_test_synthetic_fixture"},
        ).json()["dataset_id"]

        sub = client.post(
            f"/api/v1/side-channel/datasets/{ds_id}/subset",
            json={"subset_traces": 50, "random_seed": 42},
        )
        assert sub.status_code == 200
        assert sub.json()["trace_count"] == 50
        assert sub.json()["original_sha256"] != sub.json()["subset_sha256"]

        wfd = client.post(
            "/api/v1/research/workflows/workflow_d_side_channel_research/execute",
            json={"async_job": False},
        )
        assert wfd.status_code == 200
        assert wfd.json()["status"] == "completed"
        sca_exp_id = wfd.json()["steps"][1]["ref_id"]

        # Retry already-completed workflow returns idempotent status
        retry_ok = client.post(f"/api/v1/research/workflows/{wfd.json()['workflow_id']}/retry")
        assert retry_ok.status_code == 200
        assert retry_ok.json()["status"] == "already_completed"

        # Evidence assessment on synthetic fixture must NOT report 1.0 completeness
        ev = client.post("/api/v1/research/evidence/assess", json={"experiment_id": sca_exp_id})
        assert ev.status_code == 200
        assert ev.json()["completeness_ratio"] < 1.0
        assert ev.json()["checks"]["uses_real_measured_evidence"] is False

        # Unified Enterprise Command Center & Risk Correlation
        cmd = client.get("/api/v1/enterprise/command-center")
        assert cmd.status_code == 200
        assert "inventory" in cmd.json()

        risk = client.post("/api/v1/enterprise/risks/correlate")
        assert risk.status_code == 200
        assert "findings" in risk.json()

        # Deduplicated unified experiment count check
        exps = client.get("/api/v1/research/experiments?limit=500").json()["experiments"]
        keys = [(e["module"], e["experiment_id"]) for e in exps]
        assert len(keys) == len(set(keys))
