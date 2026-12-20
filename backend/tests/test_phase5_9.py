"""Phase 5.9 tests: LEAKLAB AI Dataset Catalog, TVLA/SNR/NICV, Preprocessing, ML/DL & Assessments."""

import time
import numpy as np
from fastapi.testclient import TestClient

from app.main import app


def test_leaklab_catalog_acquisition_validation_and_stats(tmp_path):
    # Explicitly labelled temporary synthetic fixture for unit testing statistical & ML math only
    rng = np.random.default_rng(42)
    n_traces, n_samples = 60, 80
    traces = rng.normal(0.0, 0.5, size=(n_traces, n_samples)).astype(np.float32)
    labels = np.array([0] * 30 + [1] * 30)
    groups = np.array([i // 10 for i in range(n_traces)])
    # Inject deterministic signal at sample 20..24 for class 1
    traces[labels == 1, 20:25] += 2.5
    # Inject 1 NaN & 1 duplicate row to test cleaning/reporting
    traces[0, 0] = np.nan
    traces[1] = traces[2]

    npz_path = tmp_path / "synthetic_test_traces.npz"
    np.savez(npz_path, traces=traces, labels=labels, groups=groups)

    bad_path = tmp_path / "bad.txt"
    bad_path.write_text("not traces", encoding="utf-8")

    with TestClient(app) as client:
        cat = client.get("/api/v1/side-channel/catalog")
        assert cat.status_code == 200
        assert len(cat.json()["catalog"]) >= 4

        acq = client.post(
            "/api/v1/side-channel/datasets/acquire",
            json={"dataset_key": "ascad_v1_fixed", "confirm_download": False},
        )
        assert acq.status_code == 200
        assert acq.json()["status"] in {"confirmation_required", "already_present"}

        acq_block = client.post(
            "/api/v1/side-channel/datasets/acquire",
            json={"dataset_key": "ascad_v1_fixed", "confirm_download": True, "allow_large_download": False},
        )
        assert acq_block.status_code == 200
        assert acq_block.json()["status"] in {"blocked_large_archive", "already_present"}

        bad_reg = client.post("/api/v1/side-channel/datasets/register", json={"file_path": str(bad_path)})
        assert bad_reg.status_code == 400

        reg = client.post(
            "/api/v1/side-channel/datasets/register",
            json={"file_path": str(npz_path), "provenance": "unit_test_synthetic_fixture", "license_name": "test"},
        )
        assert reg.status_code == 200
        ds = reg.json()
        assert ds["summary"]["nan_replaced_count"] == 1
        assert ds["summary"]["duplicate_trace_count"] >= 1
        assert ds["summary"]["has_group_metadata"] is True
        ds_id = ds["dataset_id"]

        for method in ("tvla", "snr", "nicv"):
            st = client.post(f"/api/v1/side-channel/analysis/{method}", json={"dataset_id": ds_id})
            assert st.status_code == 200
            assert st.json()["max_score"] > 0
            assert st.json()["leakage_points_count"] >= 1


def test_leaklab_ml_dl_jobs_assessments_and_reports(tmp_path):
    rng = np.random.default_rng(7)
    traces = rng.normal(0.0, 0.4, size=(48, 40)).astype(np.float32)
    labels = np.array([i % 2 for i in range(48)])
    groups = np.array([i // 8 for i in range(48)])
    traces[labels == 1, 10:15] += 2.0
    npz_path = tmp_path / "synthetic_ml_traces.npz"
    np.savez(npz_path, traces=traces, labels=labels, groups=groups)

    with TestClient(app) as client:
        ds_id = client.post(
            "/api/v1/side-channel/datasets/register",
            json={"file_path": str(npz_path), "provenance": "unit_test_synthetic_fixture"},
        ).json()["dataset_id"]

        # Classical ML
        for fam in ("nearest_centroid", "logistic_regression"):
            tr = client.post(
                "/api/v1/side-channel/experiments/train",
                json={"dataset_id": ds_id, "model_family": fam, "epochs": 15},
            )
            assert tr.status_code == 200
            assert tr.json()["split_strategy"] == "group_aware_holdout"
            assert tr.json()["model_id"] is not None

        # PyTorch DL (inside Docker where torch is installed)
        dl_caps = client.get("/api/v1/ai/dl/capabilities").json()
        if dl_caps.get("available"):
            for fam in ("1d_cnn", "autoencoder"):
                tr = client.post(
                    "/api/v1/side-channel/experiments/train",
                    json={"dataset_id": ds_id, "model_family": fam, "epochs": 6},
                )
                assert tr.status_code == 200
                assert tr.json()["model_id"] is not None

        # Async background job
        job = client.post(
            "/api/v1/side-channel/experiments/train",
            json={"dataset_id": ds_id, "model_family": "nearest_centroid", "async_job": True},
        )
        assert job.status_code == 200
        jid = job.json()["job_id"]
        for _ in range(20):
            st = client.get(f"/api/v1/side-channel/jobs/{jid}").json()
            if st["status"] in {"completed", "failed"}:
                break
            time.sleep(0.1)
        assert st["status"] == "completed"

        # Assessment & Reports
        assess = client.post("/api/v1/side-channel/assessments", json={"dataset_id": ds_id})
        assert assess.status_code == 200
        assert len(assess.json()["remediations"]) >= 2

        assert client.get("/api/v1/side-channel/reports.json").status_code == 200
        assert client.get("/api/v1/side-channel/reports.pdf").content.startswith(b"%PDF-")
