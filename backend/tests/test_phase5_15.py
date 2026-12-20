"""Comprehensive tests for Phase 5.15: Digital Twin, CBOM, and Crypto-Agility Policy Engine."""

from fastapi.testclient import TestClient

from app.database.session import get_connection
from app.main import app


def _seed_sample_inventory():
    conn = get_connection()
    try:
        conn.execute(
            """
            INSERT OR IGNORE INTO enterprise_assets (
                asset_id, asset_name, asset_category, discovery_source, algorithm, algorithm_family, key_size, associated_app, evidence_provenance, assessment_status, discovered_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            ("twin-asset-1", "edge-tls-rsa", "tls_cert", "test_seed", "RSA-1024", "RSA", 1024, "payments-api", "observed", "assessed", "2026-12-20T00:00:00+00:00"),
        )
        conn.execute(
            """
            INSERT OR IGNORE INTO enterprise_assets (
                asset_id, asset_name, asset_category, discovery_source, algorithm, algorithm_family, key_size, associated_app, evidence_provenance, assessment_status, discovered_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            ("twin-asset-2", "kex-gateway", "key_exchange", "test_seed", "X25519", "ECC", 256, "payments-api", "observed", "assessed", "2026-12-20T00:00:00+00:00"),
        )
        conn.commit()
    finally:
        conn.close()


def test_digital_twin_state_scenarios_and_comparison():
    _seed_sample_inventory()
    client = TestClient(app)

    state = client.get("/api/v1/digital-twin/state")
    assert state.status_code == 200
    assert state.json()["asset_count"] >= 2
    assert state.json()["node_count"] >= 2

    s1 = client.post(
        "/api/v1/digital-twin/scenarios",
        json={"name": "Hybrid Plan", "strategy": "hybrid", "kex_algorithm": "ML-KEM-768", "sig_algorithm": "ML-DSA-65"},
    )
    assert s1.status_code == 200, s1.text
    s1_id = s1.json()["scenario_id"]
    assert s1.json()["impact"]["hybrid_coverage_pct"] > 0

    s2 = client.post(
        "/api/v1/digital-twin/scenarios",
        json={"name": "Full PQC Plan", "strategy": "full_pqc", "kex_algorithm": "ML-KEM-1024", "sig_algorithm": "ML-DSA-87"},
    )
    assert s2.status_code == 200, s2.text
    s2_id = s2.json()["scenario_id"]

    cmp = client.post("/api/v1/digital-twin/compare", json={"scenario_ids": [s1_id, s2_id]})
    assert cmp.status_code == 200
    assert cmp.json()["count"] == 2

    bad = client.post("/api/v1/digital-twin/scenarios", json={"name": "Bad", "strategy": "invalid_strategy"})
    assert bad.status_code == 400


def test_cbom_generation_validation_import_export_and_diff():
    _seed_sample_inventory()
    client = TestClient(app)

    gen1 = client.post("/api/v1/cbom/generate", json={"version_tag": "1.0.0", "source": "test"})
    assert gen1.status_code == 200, gen1.text
    id1 = gen1.json()["snapshot_id"]
    assert gen1.json()["validation"]["valid"] is True

    exp = client.get(f"/api/v1/cbom/snapshots/{id1}/export")
    assert exp.status_code == 200
    assert exp.json()["bomFormat"] == "CycloneDX"

    # Invalid CBOM rejection
    inv = client.post("/api/v1/cbom/validate", json={"bom": {"bomFormat": "Other", "components": []}})
    assert inv.status_code == 200
    assert inv.json()["valid"] is False

    bad_imp = client.post("/api/v1/cbom/import", json={"version_tag": "bad", "bom": {"bomFormat": "Other"}})
    assert bad_imp.status_code == 400

    # Valid import & diff
    valid_bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [
            {
                "bom-ref": "ext-1",
                "type": "cryptographic-asset",
                "name": "external-ml-kem-768",
                "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "ML-KEM-768"}},
            }
        ],
    }
    imp = client.post("/api/v1/cbom/import", json={"version_tag": "ext-1.0", "bom": valid_bom})
    assert imp.status_code == 200, imp.text
    id2 = imp.json()["snapshot_id"]

    diff = client.post("/api/v1/cbom/diff", json={"base_snapshot_id": id1, "target_snapshot_id": id2})
    assert diff.status_code == 200
    assert diff.json()["added_count"] >= 1


def test_policy_engine_versioning_evaluation_and_what_if_isolation():
    _seed_sample_inventory()
    client = TestClient(app)

    tpls = client.get("/api/v1/policies/templates")
    assert tpls.status_code == 200
    assert len(tpls.json()["templates"]) >= 2

    created = client.post(
        "/api/v1/policies",
        json={
            "name": "Phase515 Test Policy",
            "environment": "test",
            "rules": {"prohibited_algorithms": ["RSA-1024"], "min_rsa_bits": 2048, "require_hybrid_kex": True},
        },
    )
    assert created.status_code == 200, created.text
    pid = created.json()["policy_id"]
    assert created.json()["version"] == 1

    patched = client.patch(
        f"/api/v1/policies/{pid}",
        json={"rules": {"prohibited_algorithms": ["RSA-1024"], "min_rsa_bits": 3072, "require_hybrid_kex": True}},
    )
    assert patched.status_code == 200
    assert patched.json()["version"] == 2

    ev = client.post(f"/api/v1/policies/{pid}/evaluate")
    assert ev.status_code == 200
    assert ev.json()["violation_count"] >= 1

    sim = client.post(
        "/api/v1/policies/simulate",
        json={
            "name": "Strict What-If",
            "base_policy_id": pid,
            "proposed_rules": {"prohibited_algorithms": ["RSA-1024", "X25519"], "min_rsa_bits": 3072, "require_hybrid_kex": True},
        },
    )
    assert sim.status_code == 200
    assert "proposed_compliance_pct" in sim.json()["comparison"]

    # Active policy version must remain 2 (what-if did not mutate it)
    pols = client.get("/api/v1/policies").json()["policies"]
    target = [p for p in pols if p["policy_id"] == pid][0]
    assert target["version"] == 2
