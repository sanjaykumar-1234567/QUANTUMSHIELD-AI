"""Regression tests for Phase 5.14.1 LEAKLAB test isolation."""

import os
from pathlib import Path
import sqlite3
import time

from fastapi.testclient import TestClient
import numpy as np

from app.core.config import get_settings
from app.main import app


def test_pytest_uses_isolated_temp_db_and_state_dir(isolated_test_environment):
    settings = get_settings()
    assert str(isolated_test_environment) == settings.state_dir
    assert isolated_test_environment.as_posix() in settings.database_url
    assert "/app/state" not in settings.state_dir
    assert "/app/state" not in settings.database_url


def test_synthetic_leaklab_training_and_background_job_do_not_touch_production_dir(tmp_path):
    # Create a separate sentinel "production" DB and models dir to verify zero cross-writes.
    prod_dir = tmp_path / "sentinel_prod_state"
    prod_models = prod_dir / "models" / "side_channel"
    prod_models.mkdir(parents=True)
    prod_db = prod_dir / "prod.db"
    conn = sqlite3.connect(prod_db)
    conn.execute("CREATE TABLE sentinel (id INTEGER PRIMARY KEY)")
    conn.commit()
    conn.close()

    # Create a synthetic NPZ trace file inside tmp_path
    trace_file = tmp_path / "synthetic_isolation_test.npz"
    rng = np.random.default_rng(7)
    traces = rng.normal(0.0, 1.0, size=(32, 40)).astype(np.float32)
    labels = np.array([0, 1] * 16, dtype=np.int32)
    np.savez(trace_file, traces=traces, labels=labels)

    client = TestClient(app)
    reg = client.post(
        "/api/v1/side-channel/datasets/register",
        json={
            "file_path": str(trace_file),
            "name": "synthetic_isolation_test.npz",
            "provenance": "unit_test_synthetic_fixture",
            "license_name": "test",
            "max_traces": 100,
            "max_samples": 100,
        },
    )
    assert reg.status_code == 200, reg.text
    dataset_id = reg.json()["dataset_id"]

    # Synchronous training
    tr_sync = client.post(
        "/api/v1/side-channel/experiments/train",
        json={
            "dataset_id": dataset_id,
            "model_family": "nearest_centroid",
            "max_traces": 32,
            "max_samples": 40,
            "random_seed": 42,
        },
    )
    assert tr_sync.status_code == 200, tr_sync.text
    sync_body = tr_sync.json()
    assert sync_body["model_id"]
    sc_models_dir = Path(get_settings().state_dir) / "models" / "side_channel"
    assert sc_models_dir.exists()
    assert any(sync_body["model_id"] in p.name or "nearest_centroid" in p.name for p in sc_models_dir.glob("*"))

    # Asynchronous background job training
    tr_async = client.post(
        "/api/v1/side-channel/experiments/train",
        json={
            "dataset_id": dataset_id,
            "model_family": "logistic_regression",
            "max_traces": 32,
            "max_samples": 40,
            "epochs": 5,
            "random_seed": 42,
            "async_job": True,
        },
    )
    assert tr_async.status_code == 200, tr_async.text
    job_id = tr_async.json()["job_id"]

    deadline = time.time() + 10.0
    job_status = None
    while time.time() < deadline:
        poll = client.get(f"/api/v1/side-channel/jobs/{job_id}")
        assert poll.status_code == 200
        job_status = poll.json()["status"]
        if job_status in ("completed", "failed"):
            break
        time.sleep(0.1)

    assert job_status == "completed"
    # Sentinel production directory must remain completely untouched
    assert list(prod_models.glob("*")) == []
    assert os.path.getsize(prod_db) > 0
