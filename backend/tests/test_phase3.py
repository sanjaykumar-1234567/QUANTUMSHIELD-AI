"""Phase 3 verification tests for QUANTUMSHIELD AI."""

from pathlib import Path
import sys
import tempfile

from fastapi.testclient import TestClient
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.benchmark.runner import get_pqc_capabilities  # noqa: E402
from app.integrity.merkle import build_merkle_tree, verify_merkle_proof  # noqa: E402
from app.main import app  # noqa: E402


def test_protocol_hybrid_kex_and_compare():
    with TestClient(app) as client:
        resp = client.post("/api/v1/protocol/compare?simulated_rtt_ms=20")
        assert resp.status_code == 200
        comps = {c["mode"]: c for c in resp.json()["comparisons"]}
        assert comps["classical_x25519"]["supported"] is True
        assert comps["classical_x25519"]["shared_secret_verified"] is True
        assert comps["classical_x25519"]["tamper_rejected"] is True

        caps = get_pqc_capabilities()
        if caps["available"]:
            assert comps["pqc_mlkem768"]["supported"] is True
            assert comps["pqc_mlkem768"]["shared_secret_verified"] is True
            assert comps["hybrid_x25519_mlkem768"]["supported"] is True
            assert comps["hybrid_x25519_mlkem768"]["shared_secret_verified"] is True
            assert comps["hybrid_x25519_mlkem768"]["tamper_rejected"] is True
        else:
            assert comps["hybrid_x25519_mlkem768"]["supported"] is False


def test_merkle_tree_and_tamper_detection():
    data = b"A" * 2500
    tree = build_merkle_tree(data, chunk_size=1024)
    assert tree["chunk_count"] == 3
    assert tree["proof_verified"] is True
    # Tampered chunk must fail proof verification
    assert verify_merkle_proof(b"B" * 1024, tree["proof_for_chunk_0"], tree["merkle_root_hex"]) is False


def test_artifact_signing_classical_and_pqc_if_available():
    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/integrity/sign-artifact",
            json={
                "filename": "test_release.bin",
                "content_text": "quantumshield-phase3-artifact",
                "algorithm": "ECDSA-P256",
                "run_tamper_test": True,
            },
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["supported"] is True
        assert body["verified"] is True
        assert body["tamper_rejected"] is True
        assert "PRIVATE KEY" not in str(body)

        caps = get_pqc_capabilities()
        if caps["available"]:
            for pqc_alg in ("ML-DSA-65", "SLH-DSA-SHA2-128s"):
                p_resp = client.post(
                    "/api/v1/integrity/sign-artifact",
                    json={
                        "filename": "test_release.bin",
                        "content_text": "quantumshield-phase3-artifact",
                        "algorithm": pqc_alg,
                        "run_tamper_test": True,
                    },
                )
                assert p_resp.status_code == 200
                pb = p_resp.json()
                assert pb["supported"] is True
                assert pb["verified"] is True
                assert pb["tamper_rejected"] is True


def test_migration_simulator_and_priority_ai():
    custom_assets = [
        {"asset_name": "gw/tls.conf", "algorithm": "X25519", "criticality": "critical", "dependencies_count": 4},
        {"asset_name": "api/auth.py", "algorithm": "RSA", "criticality": "high", "dependencies_count": 3},
        {"asset_name": "sdk/sign.py", "algorithm": "ECC/ECDSA", "criticality": "high", "dependencies_count": 2},
        {"asset_name": "db/aes.py", "algorithm": "AES-128", "criticality": "medium", "dependencies_count": 1},
    ]
    with TestClient(app) as client:
        resp = client.post("/api/v1/migration/compare", json=custom_assets)
        assert resp.status_code == 200
        scenarios = resp.json()["scenarios"]
        assert len(scenarios) == 4
        assert scenarios[0]["data_origin"] == "simulated"

        ai_resp = client.post("/api/v1/ai/experiments/migration-priority?random_seed=42")
        assert ai_resp.status_code == 200
        assert ai_resp.json()["status"] == "trained"
        assert "mae_score" in ai_resp.json()["metrics"]


def test_side_channel_bounded_analysis_and_missing_file():
    with TestClient(app) as client:
        missing = client.post("/api/v1/side-channel/analyze", json={"file_path": "nonexistent_traces.npz"})
        assert missing.status_code == 400

        with tempfile.TemporaryDirectory() as tmp:
            npz_path = Path(tmp) / "test_traces.npz"
            rng = np.random.default_rng(42)
            traces = rng.normal(0.0, 1.0, size=(40, 64)).astype(np.float32)
            labels = np.array([0] * 20 + [1] * 20)
            traces[20:, 10] += 3.0  # Inject synthetic leakage at sample 10 in test fixture only
            np.savez(npz_path, traces=traces, labels=labels)

            resp = client.post("/api/v1/side-channel/analyze", json={"file_path": str(npz_path)})
            assert resp.status_code == 200
            body = resp.json()
            assert body["trace_count"] == 40
            assert body["summary"]["max_abs_t"] > 4.5
            assert body["experiment"]["status"] == "evaluated"
