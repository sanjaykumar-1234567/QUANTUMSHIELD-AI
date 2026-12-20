"""Phase 5.3 verification tests: Random Forest, Isolation Forest, and side-by-side comparison."""

from pathlib import Path
import sys

from fastapi.testclient import TestClient
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.intelligence.classical_models import PureNumpyIsolationForest, PureNumpyRandomForestRegressor  # noqa: E402
from app.main import app  # noqa: E402


def test_pure_numpy_rf_and_iforest_controlled_datasets():
    rng = np.random.default_rng(42)
    X = rng.uniform(-2.0, 2.0, size=(80, 3))
    y = 2.5 * X[:, 0] + 1.5 * (X[:, 1] ** 2)
    rf = PureNumpyRandomForestRegressor(n_estimators=20, max_depth=5, random_seed=42).fit(X[:60], y[:60])
    preds = rf.predict(X[60:])
    ss_res = float(np.sum((y[60:] - preds) ** 2))
    ss_tot = float(np.sum((y[60:] - np.mean(y[60:])) ** 2))
    assert (1.0 - ss_res / ss_tot) > 0.75

    rf_rt = PureNumpyRandomForestRegressor.from_dict(rf.to_dict())
    assert np.allclose(rf.predict(X[60:]), rf_rt.predict(X[60:]))

    # Controlled outlier test for Isolation Forest
    inliers = rng.normal(0.0, 0.3, size=(50, 3))
    outlier = np.array([[8.0, 8.0, 8.0]])
    data = np.vstack([inliers, outlier])
    iforest = PureNumpyIsolationForest(n_estimators=40, contamination=0.05, random_seed=42).fit(data)
    scores, flags = iforest.predict(data)
    assert scores[-1] > float(np.mean(scores[:-1]))
    assert bool(flags[-1]) is True

    if_rt = PureNumpyIsolationForest.from_dict(iforest.to_dict())
    scores2, _ = if_rt.predict(data)
    assert np.allclose(scores, scores2)


def test_rf_iforest_compare_and_inference_endpoints():
    with TestClient(app) as client:
        client.post(
            "/api/v1/benchmark/run",
            json={"algorithms": ["RSA-2048", "ECDSA-P256", "X25519", "AES-256-GCM"], "repetitions": 3, "warmup_iterations": 1},
        )
        client.post(
            "/api/v1/benchmark/run",
            json={"algorithms": ["RSA-2048", "ECDSA-P256", "X25519", "AES-256-GCM"], "repetitions": 3, "warmup_iterations": 1},
        )

        # Side-by-side comparison
        cmp_resp = client.post("/api/v1/ai/compare?random_seed=42")
        assert cmp_resp.status_code == 200
        cb = cmp_resp.json()
        assert cb["status"] == "compared"
        names = [m["model_name"] for m in cb["models"]]
        assert names == ["XGBoost", "Random Forest", "Ridge Regression", "Mean Baseline"]

        # Random Forest inference through /api/v1/ai/predict
        rf_pred = client.post(
            "/api/v1/ai/predict",
            json={
                "task_name": "benchmark_latency_regression",
                "model_family": "random_forest",
                "features": {
                    "primitive_type_code": 0,
                    "operation_code": 3,
                    "public_key_bytes": 1184,
                    "private_key_bytes": 2400,
                    "artifact_bytes": 1088,
                },
            },
        )
        assert rf_pred.status_code == 200
        assert "feature_importances_global" in rf_pred.json()["explanation"]

        # Isolation Forest anomaly detection + history
        if_resp = client.post("/api/v1/ai/experiments/isolation-forest?contamination=0.1&random_seed=42")
        assert if_resp.status_code == 200
        assert if_resp.json()["status"] == "evaluated"

        hist = client.get("/api/v1/ai/anomalies/history")
        assert hist.status_code == 200
        assert hist.json()["count"] >= 1
