"""Phase 5.2 verification tests: persistent model registry, .ubj serialization, checksums, and inference."""

from pathlib import Path
import sys

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.database.session import get_connection, init_db  # noqa: E402
from app.intelligence.registry import load_booster_verified  # noqa: E402
from app.main import app  # noqa: E402


def test_model_registry_serialization_versioning_and_inference():
    init_db()
    with TestClient(app) as client:
        # Ensure sufficient benchmark data
        client.post(
            "/api/v1/benchmark/run",
            json={"algorithms": ["RSA-2048", "ECDSA-P256", "X25519", "AES-256-GCM"], "repetitions": 3, "warmup_iterations": 1},
        )
        client.post(
            "/api/v1/benchmark/run",
            json={"algorithms": ["RSA-2048", "ECDSA-P256", "X25519", "AES-256-GCM"], "repetitions": 3, "warmup_iterations": 1},
        )

        # Train v1 and v2 to verify non-overwriting version increment
        r1 = client.post("/api/v1/ai/experiments/latency?random_seed=42")
        assert r1.status_code == 200
        b1 = r1.json()
        assert b1["status"] == "trained"
        assert "model_id" in b1
        v1 = b1["model_version"]

        r2 = client.post("/api/v1/ai/experiments/latency?random_seed=43")
        assert r2.status_code == 200
        b2 = r2.json()
        assert b2["model_version"] == v1 + 1

        # Verify model listing and detail endpoint
        models_resp = client.get("/api/v1/ai/models")
        assert models_resp.status_code == 200
        models = models_resp.json()["models"]
        assert len(models) >= 2
        m_v2 = next(m for m in models if m["model_id"] == b2["model_id"])
        assert m_v2["status"] == "active"
        assert Path(m_v2["artifact_path"]).exists()
        assert Path(m_v2["metadata_path"]).exists()
        assert Path(m_v2["manifest_path"]).exists()

        detail_resp = client.get(f"/api/v1/ai/models/{b2['model_id']}")
        assert detail_resp.status_code == 200
        assert detail_resp.json()["sha256"] == b2["artifact_sha256"]

        # Valid latency inference + TreeSHAP reconstruction check
        pred_resp = client.post(
            "/api/v1/ai/predict",
            json={
                "task_name": "benchmark_latency_regression",
                "feature_schema_version": "latency_v1",
                "features": {
                    "primitive_type_code": 0,
                    "operation_code": 3,
                    "public_key_bytes": 1184,
                    "private_key_bytes": 2400,
                    "artifact_bytes": 1088,
                },
            },
        )
        assert pred_resp.status_code == 200
        pb = pred_resp.json()
        assert pb["explanation"]["shap_consistent"] is True
        assert pb["model_provenance"]["model_id"] == b2["model_id"]

        # Prediction history persisted
        hist = client.get("/api/v1/ai/predictions")
        assert hist.status_code == 200
        assert any(p["prediction_id"] == pb["prediction_id"] for p in hist.json()["predictions"])

        # Invalid schema / missing features / unknown task
        bad_schema = client.post(
            "/api/v1/ai/predict",
            json={
                "task_name": "benchmark_latency_regression",
                "feature_schema_version": "wrong_schema",
                "features": {
                    "primitive_type_code": 0,
                    "operation_code": 3,
                    "public_key_bytes": 1184,
                    "private_key_bytes": 2400,
                    "artifact_bytes": 1088,
                },
            },
        )
        assert bad_schema.status_code == 400

        bad_feats = client.post(
            "/api/v1/ai/predict",
            json={"task_name": "benchmark_latency_regression", "features": {"primitive_type_code": 0}},
        )
        assert bad_feats.status_code == 400

        bad_task = client.post(
            "/api/v1/ai/predict",
            json={"task_name": "nonexistent_task", "features": {"x": 1}},
        )
        assert bad_task.status_code == 400


def test_checksum_tamper_detection():
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT model_id, sha256 FROM ai_models ORDER BY created_at DESC LIMIT 1"
        ).fetchone()
        assert row is not None
        # Temporarily corrupt sha256 in DB to verify load_booster_verified rejects mismatch
        conn.execute("UPDATE ai_models SET sha256 = '0000deadbeef' WHERE model_id = ?", (row["model_id"],))
        conn.commit()
        try:
            load_booster_verified(conn, model_id=row["model_id"])
            assert False, "Checksum mismatch must raise ValueError"
        except ValueError as exc:
            assert "checksum mismatch" in str(exc).lower()
        finally:
            conn.execute("UPDATE ai_models SET sha256 = ? WHERE model_id = ?", (row["sha256"], row["model_id"]))
            conn.commit()
    finally:
        conn.close()
