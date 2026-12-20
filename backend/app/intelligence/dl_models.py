"""PyTorch CPU Deep Learning Research Engine (MLP, Autoencoder, and 1D-CNN readiness).

Gracefully reports `available=False` on hosts without PyTorch (e.g. Windows WDAC environments).
"""

from datetime import datetime, timezone
import json
import sqlite3
import time
import uuid

import numpy as np

from app.intelligence.experiments import (
    FEATURE_NAMES,
    _extract_features_from_measurements,
    _group_split_indices,
    _ridge_fit_predict,
)
from app.intelligence.registry import load_torch_checkpoint_verified, register_and_save_torch_model


def _try_load_torch():
    try:
        import torch  # type: ignore
        import torch.nn as nn  # type: ignore

        return torch, nn, None
    except Exception as exc:
        return None, None, f"{type(exc).__name__}: {exc}"


def get_dl_capabilities() -> dict[str, object]:
    torch, _, err = _try_load_torch()
    if torch is None:
        return {"available": False, "torch_version": None, "device": "cpu", "error": err}
    return {"available": True, "torch_version": str(torch.__version__), "device": "cpu", "error": None}


def _build_mlp(nn, input_dim: int):
    class BenchmarkMLP(nn.Module):
        def __init__(self, in_d: int):
            super().__init__()
            self.net = nn.Sequential(
                nn.Linear(in_d, 32),
                nn.ReLU(),
                nn.Dropout(0.1),
                nn.Linear(32, 16),
                nn.ReLU(),
                nn.Linear(16, 1),
            )

        def forward(self, x):
            return self.net(x).squeeze(-1)

    return BenchmarkMLP(input_dim)


def _build_autoencoder(nn, input_dim: int):
    class BenchmarkAutoencoder(nn.Module):
        def __init__(self, in_d: int):
            super().__init__()
            self.encoder = nn.Sequential(nn.Linear(in_d, 8), nn.ReLU(), nn.Linear(8, 2))
            self.decoder = nn.Sequential(nn.Linear(2, 8), nn.ReLU(), nn.Linear(8, in_d))

        def forward(self, x):
            return self.decoder(self.encoder(x))

    return BenchmarkAutoencoder(input_dim)


def run_mlp_latency_experiment(
    db: sqlite3.Connection,
    *,
    random_seed: int = 42,
    epochs: int = 120,
    patience: int = 15,
    lr: float = 0.01,
) -> dict[str, object]:
    """Train & evaluate a PyTorch CPU MLP on group-split benchmark measurements (zero scaling leakage)."""
    torch, nn, err = _try_load_torch()
    if torch is None or nn is None:
        raise RuntimeError(f"PyTorch is unavailable in this environment: {err}")

    rows = db.execute(
        "SELECT * FROM bench_measurements WHERE supported = 1 AND mean_ms IS NOT NULL"
    ).fetchall()
    if len(rows) < 16:
        return {
            "status": "insufficient_data",
            "task_name": "benchmark_latency_dl_mlp",
            "record_count": len(rows),
            "required_minimum": 16,
            "message": "Need at least 16 supported benchmark operations before training PyTorch MLP.",
        }

    X, y, groups = _extract_features_from_measurements(rows)
    n_groups = len(set(groups))
    if n_groups < 6:
        return {
            "status": "insufficient_data",
            "task_name": "benchmark_latency_dl_mlp",
            "distinct_groups": n_groups,
            "message": "Need at least 6 distinct (algorithm, operation) groups for leak-free DL evaluation.",
        }

    train_idx, test_idx = _group_split_indices(groups, 0.25, random_seed)
    X_train_full, y_train_full = X[train_idx], y[train_idx]
    X_test, y_test = X[test_idx], y[test_idx]

    # Validation sub-split strictly inside training partition for early stopping
    rng = np.random.default_rng(random_seed)
    perm = rng.permutation(len(X_train_full))
    n_val = max(2, int(len(X_train_full) * 0.2))
    val_sub, tr_sub = perm[:n_val], perm[n_val:]
    X_tr, y_tr = X_train_full[tr_sub], y_train_full[tr_sub]
    X_va, y_va = X_train_full[val_sub], y_train_full[val_sub]

    # Fit scaler strictly on training subset (zero leakage)
    scaler_mean = np.mean(X_tr, axis=0)
    scaler_std = np.std(X_tr, axis=0) + 1e-6

    X_tr_s = torch.tensor((X_tr - scaler_mean) / scaler_std, dtype=torch.float32)
    y_tr_t = torch.tensor(y_tr, dtype=torch.float32)
    X_va_s = torch.tensor((X_va - scaler_mean) / scaler_std, dtype=torch.float32)
    y_va_t = torch.tensor(y_va, dtype=torch.float32)
    X_te_s = torch.tensor((X_test - scaler_mean) / scaler_std, dtype=torch.float32)

    torch.manual_seed(random_seed)
    model = _build_mlp(nn, X.shape[1])
    optimizer = torch.optim.Adam(model.parameters(), lr=lr, weight_decay=1e-4)
    loss_fn = nn.MSELoss()

    train_losses: list[float] = []
    val_losses: list[float] = []
    best_val = float("inf")
    best_state = None
    wait = 0
    stopped_epoch = epochs

    t0 = time.perf_counter_ns()
    for ep in range(1, epochs + 1):
        model.train()
        optimizer.zero_grad()
        out = model(X_tr_s)
        loss = loss_fn(out, y_tr_t)
        loss.backward()
        optimizer.step()

        model.eval()
        with torch.no_grad():
            v_loss = float(loss_fn(model(X_va_s), y_va_t).item())

        train_losses.append(round(float(loss.item()), 4))
        val_losses.append(round(v_loss, 4))

        if v_loss < best_val - 1e-5:
            best_val = v_loss
            best_state = {k: v.clone() for k, v in model.state_dict().items()}
            wait = 0
        else:
            wait += 1
            if wait >= patience:
                stopped_epoch = ep
                break
    train_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 3)

    if best_state is not None:
        model.load_state_dict(best_state)

    model.eval()
    t1 = time.perf_counter_ns()
    with torch.no_grad():
        preds = model(X_te_s).numpy()
    inference_ms = round((time.perf_counter_ns() - t1) / 1_000_000.0, 4)

    mae = float(np.mean(np.abs(y_test - preds)))
    rmse = float(np.sqrt(np.mean((y_test - preds) ** 2)))
    ss_res = float(np.sum((y_test - preds) ** 2))
    ss_tot = float(np.sum((y_test - np.mean(y_test)) ** 2))
    r2 = round(1.0 - (ss_res / ss_tot), 4) if ss_tot > 1e-9 else 0.0

    mean_mae = float(np.mean(np.abs(y_test - np.mean(y_tr))))
    ridge_mae = float(np.mean(np.abs(y_test - _ridge_fit_predict(X_train_full, y_train_full, X_test))))

    metrics = {
        "mae_ms": round(mae, 6),
        "rmse_ms": round(rmse, 6),
        "r2": r2,
        "baseline_mean_mae_ms": round(mean_mae, 6),
        "baseline_ridge_mae_ms": round(ridge_mae, 6),
        "best_val_mse": round(best_val, 4),
        "stopped_epoch": stopped_epoch,
        "train_ms": train_ms,
        "inference_ms": inference_ms,
    }
    size_warning = (
        f"DL Small-Sample Warning: {len(rows)} rows ({n_groups} groups) is small for neural networks; "
        "MLP results are experimental and should not be assumed superior to tabular trees."
        if len(rows) < 500
        else None
    )
    limitations = (
        "PyTorch CPU MLP with training-only standardization & group-split by (algorithm, operation). "
        "Does not generalize across CPU architectures and does NOT measure cryptographic security."
    )

    exp_id = str(uuid.uuid4())
    created_at = datetime.now(timezone.utc).isoformat()
    db.execute(
        """
        INSERT INTO ai_experiments (
            experiment_id, task_name, model_family, dataset_source, random_seed,
            train_size, test_size, metrics_json, feature_importance_json,
            shap_summary_json, limitations, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            exp_id,
            "benchmark_latency_dl_mlp",
            "PyTorch MLP (CPU)",
            "sqlite:bench_measurements(supported=1)",
            random_seed,
            len(X_tr),
            len(X_test),
            json.dumps(metrics),
            json.dumps({"train_loss_history": train_losses, "val_loss_history": val_losses}),
            None,
            limitations,
            created_at,
        ),
    )
    db.commit()

    reg = register_and_save_torch_model(
        db,
        state_dict=model.state_dict(),
        experiment_id=exp_id,
        model_name="benchmark_latency_mlp",
        model_family="PyTorch MLP (CPU)",
        task_name="benchmark_latency_dl_mlp",
        dataset_provenance="sqlite:bench_measurements(supported=1)",
        feature_schema_version="latency_v1",
        feature_names=FEATURE_NAMES,
        preprocessing={"scaler_mean": [float(v) for v in scaler_mean], "scaler_std": [float(v) for v in scaler_std]},
        training_config={"epochs": epochs, "patience": patience, "lr": lr, "stopped_epoch": stopped_epoch, "random_seed": random_seed},
        sample_counts={"total": len(rows), "train": len(X_tr), "val": len(X_va), "test": len(X_test), "groups": n_groups},
        metrics=metrics,
        random_seed=random_seed,
        methodology="Group-split (75/25) + internal train/val early stopping + train-only StandardScaler",
    )

    return {
        "status": "trained",
        "experiment_id": exp_id,
        "model_id": reg["model_id"],
        "model_version": reg["version"],
        "artifact_sha256": reg["sha256"],
        "manifest_path": reg["manifest_path"],
        "task_name": "benchmark_latency_dl_mlp",
        "model_family": "PyTorch MLP (CPU)",
        "distinct_groups": n_groups,
        "train_size": len(X_tr),
        "val_size": len(X_va),
        "test_size": len(X_test),
        "metrics": metrics,
        "train_loss_history": train_losses,
        "val_loss_history": val_losses,
        "dataset_size_warning": size_warning,
        "limitations": limitations,
        "created_at": created_at,
    }


def predict_with_mlp(
    db: sqlite3.Connection,
    *,
    features: dict[str, float],
    version: int | None = None,
    target_entity: str = "dl_interactive_query",
) -> dict[str, object]:
    """Run verified PyTorch MLP inference with training-fitted StandardScaler."""
    torch, nn, err = _try_load_torch()
    if torch is None or nn is None:
        raise RuntimeError(f"PyTorch is unavailable in this environment: {err}")

    missing = [f for f in FEATURE_NAMES if f not in features]
    extra = [f for f in features if f not in FEATURE_NAMES]
    if missing or extra:
        raise ValueError(f"Feature keys mismatch. Missing={missing}, Unexpected={extra}")

    state_dict, meta = load_torch_checkpoint_verified(
        db,
        model_name="benchmark_latency_mlp",
        version=version,
    )
    prep = meta["sidecar"]["preprocessing"]
    mean = np.array(prep["scaler_mean"], dtype=np.float32)
    std = np.array(prep["scaler_std"], dtype=np.float32)

    vec = np.array([[float(features[k]) for k in FEATURE_NAMES]], dtype=np.float32)
    vec_s = torch.tensor((vec - mean) / std, dtype=torch.float32)

    model = _build_mlp(nn, len(FEATURE_NAMES))
    model.load_state_dict(state_dict)
    model.eval()

    t0 = time.perf_counter_ns()
    with torch.no_grad():
        pred_val = float(model(vec_s).item())
    exec_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 4)

    exp_row = db.execute(
        "SELECT experiment_id FROM ai_experiments WHERE task_name = 'benchmark_latency_dl_mlp' ORDER BY created_at DESC LIMIT 1"
    ).fetchone()
    if exp_row is None:
        raise LookupError("No parent ai_experiments row found for benchmark_latency_dl_mlp.")

    pred_id = str(uuid.uuid4())
    created_at = datetime.now(timezone.utc).isoformat()
    explanation = {
        "feature_schema_version": "latency_v1",
        "inputs": features,
        "preprocessing": "StandardScaler fitted on training partition only",
        "attribution_notice": "PyTorch MLP prediction; neural outputs are empirical latency estimates, not security guarantees.",
    }
    db.execute(
        """
        INSERT INTO ai_predictions (
            prediction_id, experiment_id, model_id, model_version, execution_ms,
            target_entity, predicted_value, confidence, explanation_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            pred_id,
            exp_row["experiment_id"],
            meta["model_id"],
            meta["version"],
            exec_ms,
            target_entity,
            str(round(pred_val, 6)),
            None,
            json.dumps(explanation),
            created_at,
        ),
    )
    db.commit()

    return {
        "prediction_id": pred_id,
        "task_name": "benchmark_latency_dl_mlp",
        "unit": "ms",
        "predicted_value": round(pred_val, 6),
        "execution_ms": exec_ms,
        "model_provenance": {
            "model_id": meta["model_id"],
            "model_name": meta["model_name"],
            "model_family": meta["model_family"],
            "version": meta["version"],
            "sha256": meta["sha256"],
        },
        "explanation": explanation,
        "created_at": created_at,
    }


def run_autoencoder_anomaly_experiment(
    db: sqlite3.Connection,
    *,
    contamination: float = 0.1,
    epochs: int = 80,
    random_seed: int = 42,
) -> dict[str, object]:
    """Train a PyTorch Autoencoder on training partition and detect reconstruction anomalies."""
    torch, nn, err = _try_load_torch()
    if torch is None or nn is None:
        raise RuntimeError(f"PyTorch is unavailable in this environment: {err}")

    rows = db.execute(
        """
        SELECT id, algorithm, operation, mean_ms, std_ms, ops_per_sec, peak_memory_kb,
               signature_bytes, ciphertext_bytes
        FROM bench_measurements
        WHERE supported = 1 AND mean_ms IS NOT NULL
        """
    ).fetchall()
    if len(rows) < 12:
        return {
            "status": "insufficient_data",
            "task_name": "benchmark_dl_autoencoder_anomaly",
            "record_count": len(rows),
            "required_minimum": 12,
        }

    feat_names = ["mean_ms", "std_ms", "ops_per_sec", "peak_memory_kb", "artifact_bytes"]
    X = np.array(
        [
            [
                float(r["mean_ms"] or 0.0),
                float(r["std_ms"] or 0.0),
                float(r["ops_per_sec"] or 0.0),
                float(r["peak_memory_kb"] or 0.0),
                float(r["signature_bytes"] or r["ciphertext_bytes"] or 0.0),
            ]
            for r in rows
        ],
        dtype=np.float32,
    )

    rng = np.random.default_rng(random_seed)
    perm = rng.permutation(len(X))
    split = max(3, int(len(X) * 0.25))
    val_idx, tr_idx = perm[:split], perm[split:]

    scaler_mean = np.mean(X[tr_idx], axis=0)
    scaler_std = np.std(X[tr_idx], axis=0) + 1e-6
    X_tr_s = torch.tensor((X[tr_idx] - scaler_mean) / scaler_std, dtype=torch.float32)
    X_all_s = torch.tensor((X - scaler_mean) / scaler_std, dtype=torch.float32)

    torch.manual_seed(random_seed)
    ae = _build_autoencoder(nn, len(feat_names))
    opt = torch.optim.Adam(ae.parameters(), lr=0.01)
    loss_fn = nn.MSELoss()

    t0 = time.perf_counter_ns()
    ae.train()
    for _ in range(epochs):
        opt.zero_grad()
        recon = ae(X_tr_s)
        loss = loss_fn(recon, X_tr_s)
        loss.backward()
        opt.step()
    train_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 3)

    ae.eval()
    with torch.no_grad():
        tr_err = torch.mean((ae(X_tr_s) - X_tr_s) ** 2, dim=1).numpy()
        all_recon = ae(X_all_s)
        per_feat_err = ((all_recon - X_all_s) ** 2).numpy()
        all_err = np.mean(per_feat_err, axis=1)

    # Threshold established exclusively on training partition
    threshold = float(np.quantile(tr_err, max(0.5, min(0.99, 1.0 - contamination))))

    flagged = []
    distribution = []
    for i, (r, err_val) in enumerate(zip(rows, all_err)):
        is_anom = bool(err_val > threshold)
        distribution.append(
            {
                "label": f"{r['algorithm']} ({r['operation']})",
                "reconstruction_error": round(float(err_val), 4),
                "is_anomaly": is_anom,
            }
        )
        if is_anom:
            flagged.append(
                {
                    "measurement_id": r["id"],
                    "algorithm": r["algorithm"],
                    "operation": r["operation"],
                    "mean_ms": round(float(r["mean_ms"]), 4),
                    "reconstruction_error": round(float(err_val), 4),
                    "feature_errors": {
                        name: round(float(fe), 4) for name, fe in zip(feat_names, per_feat_err[i])
                    },
                }
            )
    flagged.sort(key=lambda x: float(x["reconstruction_error"]), reverse=True)

    metrics = {
        "records_evaluated": len(rows),
        "train_size": len(tr_idx),
        "val_size": len(val_idx),
        "anomalies_flagged": len(flagged),
        "threshold_mse": round(threshold, 4),
        "contamination": contamination,
        "train_ms": train_ms,
    }
    limitations = (
        "PyTorch Autoencoder trained on training partition only. High reconstruction error indicates "
        "statistical telemetry novelty (e.g., SLH-DSA / RSA keygen), NOT a cryptographic vulnerability."
    )

    exp_id = str(uuid.uuid4())
    created_at = datetime.now(timezone.utc).isoformat()
    db.execute(
        """
        INSERT INTO ai_experiments (
            experiment_id, task_name, model_family, dataset_source, random_seed,
            train_size, test_size, metrics_json, feature_importance_json,
            shap_summary_json, limitations, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            exp_id,
            "benchmark_dl_autoencoder_anomaly",
            "PyTorch Autoencoder (CPU)",
            "sqlite:bench_measurements(supported=1)",
            random_seed,
            len(tr_idx),
            len(val_idx),
            json.dumps(metrics),
            json.dumps({"flagged_top": flagged[:10], "distribution": distribution[:25]}),
            None,
            limitations,
            created_at,
        ),
    )
    db.commit()

    reg = register_and_save_torch_model(
        db,
        state_dict=ae.state_dict(),
        experiment_id=exp_id,
        model_name="benchmark_autoencoder",
        model_family="PyTorch Autoencoder (CPU)",
        task_name="benchmark_dl_autoencoder_anomaly",
        dataset_provenance="sqlite:bench_measurements(supported=1)",
        feature_schema_version="anomaly_v1",
        feature_names=feat_names,
        preprocessing={"scaler_mean": [float(v) for v in scaler_mean], "scaler_std": [float(v) for v in scaler_std], "threshold_mse": threshold},
        training_config={"epochs": epochs, "contamination": contamination, "random_seed": random_seed},
        sample_counts={"total": len(rows), "train": len(tr_idx), "val": len(val_idx), "flagged": len(flagged)},
        metrics=metrics,
        random_seed=random_seed,
        methodology="Train-only Autoencoder reconstruction MSE with train-quantile threshold",
    )

    return {
        "status": "evaluated",
        "experiment_id": exp_id,
        "model_id": reg["model_id"],
        "model_version": reg["version"],
        "artifact_sha256": reg["sha256"],
        "task_name": "benchmark_dl_autoencoder_anomaly",
        "model_family": "PyTorch Autoencoder (CPU)",
        "metrics": metrics,
        "flagged": flagged[:15],
        "distribution": distribution[:25],
        "limitations": limitations,
        "created_at": created_at,
    }


def check_1d_cnn_side_channel_readiness(db: sqlite3.Connection) -> dict[str, object]:
    """Check whether real side-channel trace datasets exist to justify 1D-CNN training."""
    caps = get_dl_capabilities()
    real_traces = db.execute(
        "SELECT dataset_id, name, format, trace_count, trace_length, provenance FROM side_channel_datasets WHERE provenance != 'local_user_import' AND trace_count >= 500"
    ).fetchall()

    return {
        "status": "ready" if (caps["available"] and len(real_traces) > 0) else "deferred_no_real_traces",
        "torch_available": caps["available"],
        "suitable_datasets_found": len(real_traces),
        "architecture_spec": "Conv1d(1->16, k=5) -> ReLU -> MaxPool1d(2) -> AdaptiveAvgPool1d(8) -> Linear(128, n_classes)",
        "requirement": (
            "1D-CNN training is intentionally deferred until >=500 real labeled traces (e.g. ASCAD .h5 or ML-KEM/ML-DSA hardware traces) "
            "are imported into data/raw/ascad/ or data/raw/pqc_sca/. Synthetic traces are never fabricated."
        ),
    }
