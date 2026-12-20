"""Tests for Phase 5.12 AES_HD Scientific Validation & Audit endpoint."""

import json
from fastapi.testclient import TestClient

from app.core.config import get_settings
from app.main import app
from app.side_channel.aes_hd_audit import load_aes_hd_audit_report


def test_aes_hd_audit_missing_artifact_does_not_fabricate(tmp_path, monkeypatch):
    monkeypatch.setenv("STATE_DIR", str(tmp_path))
    get_settings.cache_clear()
    res = load_aes_hd_audit_report()
    assert res["available"] is False
    assert "detail" in res
    get_settings.cache_clear()


def test_aes_hd_audit_loads_persisted_artifact_and_endpoint(tmp_path, monkeypatch):
    artifact = tmp_path / "aes_hd_phase5_12_audit.json"
    artifact.write_text(
        json.dumps(
            {
                "dataset_id": "5bff6017-0b7c-408f-b1d6-4859aa6aa841",
                "dataset_integrity_50k": {"aes_128_verified_ok": 50000, "aes_128_verified_fail": 0},
                "pqc_disclaimer": "AES_HD does not generalize to ML-KEM, ML-DSA, or SLH-DSA.",
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("STATE_DIR", str(tmp_path))
    get_settings.cache_clear()

    client = TestClient(app)
    resp = client.get("/api/v1/side-channel/aes-hd/audit")
    assert resp.status_code == 200
    body = resp.json()
    assert body["available"] is True
    assert body["dataset_integrity_50k"]["aes_128_verified_ok"] == 50000
    assert "ML-KEM" in body["pqc_disclaimer"]
    get_settings.cache_clear()
