"""Tests for Phase 5.16 fixes and deferred innovation completions."""

from fastapi.testclient import TestClient

from app.main import app


def test_cbom_generator_metadata_version_5_16():
    client = TestClient(app)
    res = client.post("/api/v1/cbom/generate", json={"version_tag": "5.16-test", "source": "test"})
    assert res.status_code == 200
    tools = res.json()["bom"]["metadata"]["tools"]
    assert tools[0]["version"] == "5.16"


def test_cryptographic_attack_simulation_lab():
    client = TestClient(app)
    for sc in ("hndl", "shor", "grover", "downgrade_tamper"):
        resp = client.post("/api/v1/protocol/threat-simulate", json={"scenario": sc})
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["scenario"] == sc
        assert body["mitigated_risk_score"] < body["baseline_risk_score"]
        assert "disclaimer" in body

    bad = client.post("/api/v1/protocol/threat-simulate", json={"scenario": "invalid"})
    assert bad.status_code == 400


def test_pqc_interoperability_and_conformance_lab():
    client = TestClient(app)
    resp = client.post("/api/v1/protocol/conformance-check", json={})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["total_checked"] >= 5
    assert "NOT formal NIST CAVP" in body["disclaimer"]
