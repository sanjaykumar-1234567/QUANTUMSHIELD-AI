"""Phase 5.4 verification tests: PyTorch CPU MLP, Autoencoder, .pt checksums & 1D-CNN readiness."""

from pathlib import Path
import sys

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.database.session import get_connection, init_db  # noqa: E402
from app.intelligence.dl_models import get_dl_capabilities  # noqa: E402
from app.intelligence.registry import load_torch_checkpoint_verified  # noqa: E402
from app.main import app  # noqa: E402


def test_dl_capabilities_and_1d_cnn_readiness():
    init_db()
    with TestClient(app) as client:
        caps = client.get("/api/v1/ai/dl/capabilities")
        assert caps.status_code == 200
        assert "available" in caps.json()

        cnn = client.get("/api/v1/ai/dl/side-channel-readiness")
        assert cnn.status_code == 200
        assert cnn.json()["status"] in {"deferred_no_real_traces", "ready"}


def test_dl_mlp_and_autoencoder_end_to_end():
    caps = get_dl_capabilities()
    with TestClient(app) as client:
        if not caps["available"]:
            # On Windows without torch, verify graceful 503 response
            r = client.post("/api/v1/ai/dl/mlp/train")
            assert r.status_code == 503
            return

        # Ensure sufficient distinct groups in SQLite
        client.post(
            "/api/v1/benchmark/run",
            json={"algorithms": ["RSA-2048", "ECDSA-P256", "X25519", "AES-256-GCM", "ML-KEM-768", "ML-DSA-65"], "repetitions": 3, "warmup_iterations": 1},
        )

        # Train MLP
        mlp_resp = client.post("/api/v1/ai/dl/mlp/train?epochs=40&patience=10&random_seed=42")
        assert mlp_resp.status_code == 200
        mb = mlp_resp.json()
        assert mb["status"] == "trained"
        assert len(mb["train_loss_history"]) >= 1
        assert len(mb["val_loss_history"]) == len(mb["train_loss_history"])
        assert "mae_ms" in mb["metrics"]

        # MLP Inference
        pred_resp = client.post(
            "/api/v1/ai/dl/mlp/predict",
            json={
                "features": {
                    "primitive_type_code": 0,
                    "operation_code": 3,
                    "public_key_bytes": 1184,
                    "private_key_bytes": 2400,
                    "artifact_bytes": 1088,
                }
            },
        )
        assert pred_resp.status_code == 200
        assert "predicted_value" in pred_resp.json()

        # Invalid feature schema rejected
        bad_pred = client.post("/api/v1/ai/dl/mlp/predict", json={"features": {"primitive_type_code": 0}})
        assert bad_pred.status_code == 400

        # Train Autoencoder
        ae_resp = client.post("/api/v1/ai/dl/autoencoder/train?contamination=0.1&epochs=30&random_seed=42")
        assert ae_resp.status_code == 200
        ab = ae_resp.json()
        assert ab["status"] == "evaluated"
        assert "threshold_mse" in ab["metrics"]
        assert len(ab["distribution"]) >= 1

        # DL Models & Experiments endpoints
        dl_mods = client.get("/api/v1/ai/dl/models")
        assert dl_mods.status_code == 200
        assert dl_mods.json()["count"] >= 2

        dl_exps = client.get("/api/v1/ai/dl/experiments")
        assert dl_exps.status_code == 200
        assert dl_exps.json()["count"] >= 2

        # Checksum tamper check for .pt artifact
        conn = get_connection()
        try:
            row = conn.execute(
                "SELECT model_id, sha256 FROM ai_models WHERE model_name = 'benchmark_latency_mlp' ORDER BY version DESC LIMIT 1"
            ).fetchone()
            assert row is not None
            conn.execute("UPDATE ai_models SET sha256 = 'deadbeef0000' WHERE model_id = ?", (row["model_id"],))
            conn.commit()
            try:
                load_torch_checkpoint_verified(conn, model_name="benchmark_latency_mlp")
                assert False, "Tampered .pt checksum must raise ValueError"
            except ValueError as exc:
                assert "checksum mismatch" in str(exc).lower()
            finally:
                conn.execute("UPDATE ai_models SET sha256 = ? WHERE model_id = ?", (row["sha256"], row["model_id"]))
                conn.commit()
        finally:
            conn.close()
