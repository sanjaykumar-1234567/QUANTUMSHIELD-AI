"""LEAKLAB AI Classical ML, PyTorch Deep Learning, Explainability & Defensive Assessment.

Reuses app.intelligence.dl_models._try_load_torch() and app.intelligence.registry.
Prevents trace-level leakage via group-aware splitting and train-only scaler fitting.
"""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
import time
import uuid

import numpy as np

from app.core.config import get_settings
from app.database.session import get_connection
from app.intelligence.dl_models import _try_load_torch
from app.side_channel.datasets import load_traces_and_metadata
from app.side_channel.stats import preprocess_traces

_EXECUTOR = ThreadPoolExecutor(max_workers=1)


def _group_or_block_split(
    n: int,
    labels: np.ndarray,
    groups: np.ndarray | None,
    test_ratio: float = 0.25,
) -> tuple[np.ndarray, np.ndarray, str, list[str]]:
    """Split by independent group IDs when present; otherwise use contiguous block split with explicit warning."""
    warnings: list[str] = []
    if groups is not None and len(np.unique(groups)) >= 2:
        uniq = np.unique(groups)
        n_test_g = max(1, int(len(uniq) * test_ratio))
        test_g = set(uniq[-n_test_g:].tolist())
        test_idx = np.array([i for i, g in enumerate(groups) if g in test_g], dtype=int)
        train_idx = np.array([i for i, g in enumerate(groups) if g not in test_g], dtype=int)
        if len(train_idx) >= 4 and len(test_idx) >= 2:
            return train_idx, test_idx, "group_aware_holdout", warnings

    warnings.append(
        "No independent acquisition-group metadata found; using contiguous block split rather than random shuffling to limit trace-level leakage."
    )
    split = max(4, int(n * (1.0 - test_ratio)))
    split = min(n - 2, split)
    return np.arange(0, split), np.arange(split, n), "contiguous_block_split", warnings


def _classification_metrics(y_true: np.ndarray, y_pred: np.ndarray) -> dict[str, object]:
    classes = sorted(set(y_true.tolist()) | set(y_pred.tolist()))
    acc = float(np.mean(y_true == y_pred))
    recalls = []
    precisions = []
    f1s = []
    for c in classes:
        tp = int(np.sum((y_true == c) & (y_pred == c)))
        fp = int(np.sum((y_true != c) & (y_pred == c)))
        fn = int(np.sum((y_true == c) & (y_pred != c)))
        prec = tp / max(1, tp + fp)
        rec = tp / max(1, tp + fn)
        f1 = 2 * prec * rec / max(1e-9, prec + rec) if (prec + rec) > 0 else 0.0
        precisions.append(prec)
        recalls.append(rec)
        f1s.append(f1)

    cm = [[int(np.sum((y_true == r) & (y_pred == c))) for c in classes] for r in classes]
    return {
        "accuracy": round(acc, 4),
        "balanced_accuracy": round(float(np.mean(recalls)), 4),
        "precision_macro": round(float(np.mean(precisions)), 4),
        "recall_macro": round(float(np.mean(recalls)), 4),
        "f1_macro": round(float(np.mean(f1s)), 4),
        "classes": [int(c) for c in classes],
        "confusion_matrix": cm,
    }


def _register_side_channel_artifact(
    db: sqlite3.Connection,
    *,
    model_name: str,
    model_family: str,
    dataset_provenance: str,
    metrics: dict[str, object],
    payload_bytes: bytes,
    ext: str,
) -> tuple[str, str, str]:
    models_dir = Path(get_settings().state_dir) / "models" / "side_channel"
    models_dir.mkdir(parents=True, exist_ok=True)
    row = db.execute("SELECT COALESCE(MAX(version), 0) FROM ai_models WHERE model_name = ?", (model_name,)).fetchone()
    version = int(row[0]) + 1
    model_id = f"{model_name}_v{version}"
    art_path = models_dir / f"{model_id}.{ext}"
    art_path.write_bytes(payload_bytes)
    sha256 = hashlib.sha256(payload_bytes).hexdigest()
    now_iso = datetime.now(timezone.utc).isoformat()
    meta_path = models_dir / f"{model_id}.meta.json"
    meta_path.write_text(json.dumps({"model_id": model_id, "metrics": metrics, "sha256": sha256}, indent=2), encoding="utf-8")

    db.execute("UPDATE ai_models SET status = 'deprecated' WHERE model_name = ? AND status = 'active'", (model_name,))
    db.execute(
        """
        INSERT INTO ai_models (
            model_id, model_name, model_family, task_name, version, status, training_status,
            dataset_provenance, feature_schema_version, feature_names_json, metrics_json,
            artifact_path, metadata_path, manifest_path, sha256, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            model_id,
            model_name,
            model_family,
            "side_channel_leakage_classification",
            version,
            "active",
            "trained",
            dataset_provenance,
            "sca_trace_v1",
            "[]",
            json.dumps(metrics),
            str(art_path),
            str(meta_path),
            str(meta_path),
            sha256,
            now_iso,
        ),
    )
    return model_id, str(art_path), sha256


def train_side_channel_model(
    db: sqlite3.Connection,
    *,
    dataset_id: str,
    model_family: str = "nearest_centroid",
    max_traces: int = 1000,
    max_samples: int = 400,
    epochs: int = 20,
    batch_size: int = 32,
    random_seed: int = 42,
    window_start: int = 0,
    window_end: int | None = None,
    downsample_step: int = 1,
) -> dict[str, object]:
    """Train and evaluate classical ML or CPU PyTorch DL model with leak-free train-only scaling."""
    supported_families = {"nearest_centroid", "logistic_regression", "mlp", "1d_cnn", "autoencoder"}
    if model_family not in supported_families:
        raise ValueError(f"Unsupported model_family '{model_family}'. Choose from {sorted(supported_families)}.")

    ds = db.execute("SELECT * FROM side_channel_datasets WHERE dataset_id = ?", (dataset_id,)).fetchone()
    if ds is None:
        raise ValueError(f"Dataset '{dataset_id}' not found.")

    loaded = load_traces_and_metadata(Path(ds["source_path"]), max_traces=max_traces, max_samples=max_samples)
    traces: np.ndarray = loaded["traces"]  # type: ignore[assignment]
    labels: np.ndarray | None = loaded["labels"]  # type: ignore[assignment]
    groups: np.ndarray | None = loaded["groups"]  # type: ignore[assignment]

    if model_family != "autoencoder" and (labels is None or len(np.unique(labels)) < 2):
        raise ValueError(f"{model_family} requires >= 2 distinct label classes in the dataset.")

    y_raw = labels.astype(int) if labels is not None else np.zeros(traces.shape[0], dtype=int)
    uniq_classes = sorted(set(y_raw.tolist()))
    class_map = {c: i for i, c in enumerate(uniq_classes)}
    y = np.array([class_map[int(v)] for v in y_raw], dtype=int)

    train_idx, test_idx, split_strategy, warnings = _group_or_block_split(len(traces), y, groups)

    # Train-only preprocessing fit (prevents scaling leakage)
    X_tr_raw, tr_meta = preprocess_traces(
        traces[train_idx],
        window_start=window_start,
        window_end=window_end,
        downsample_step=downsample_step,
        standardize=True,
    )
    X_te, _ = preprocess_traces(
        traces[test_idx],
        window_start=window_start,
        window_end=window_end,
        downsample_step=downsample_step,
        standardize=True,
        fit_mean=tr_meta["fit_mean"],  # type: ignore[arg-type]
        fit_std=tr_meta["fit_std"],  # type: ignore[arg-type]
    )
    y_tr, y_te = y[train_idx], y[test_idx]
    n_features = X_tr_raw.shape[1]
    n_classes = len(uniq_classes)

    t0 = time.perf_counter_ns()
    loss_history: list[float] = []
    attribution_scores: list[float] = []
    model_id: str | None = None
    art_path = ""
    sha256 = ""

    if model_family == "nearest_centroid":
        centroids = np.array([np.mean(X_tr_raw[y_tr == c], axis=0) for c in range(n_classes)], dtype=np.float32)
        t_inf0 = time.perf_counter_ns()
        dists = np.linalg.norm(X_te[:, None, :] - centroids[None, :, :], axis=2)
        y_pred = np.argmin(dists, axis=1)
        inf_ms = round((time.perf_counter_ns() - t_inf0) / 1e6, 4)
        metrics = _classification_metrics(y_te, y_pred)
        metrics["inference_ms"] = inf_ms
        # Attribution: L2 spread across class centroids per sample point
        attr = np.std(centroids, axis=0)
        attribution_scores = [round(float(v), 5) for v in attr[:150]]
        payload = json.dumps({"centroids": centroids.tolist(), "fit_mean": tr_meta["fit_mean"].tolist(), "fit_std": tr_meta["fit_std"].tolist()}).encode("utf-8")  # type: ignore[union-attr]
        model_id, art_path, sha256 = _register_side_channel_artifact(
            db,
            model_name=f"leaklab_{model_family}",
            model_family=model_family,
            dataset_provenance=ds["provenance"],
            metrics=metrics,
            payload_bytes=payload,
            ext="json",
        )

    elif model_family == "logistic_regression":
        rng = np.random.default_rng(random_seed)
        W = rng.normal(0.0, 0.01, size=(n_features, n_classes)).astype(np.float32)
        b = np.zeros(n_classes, dtype=np.float32)
        lr = 0.05
        for _ in range(max(10, min(epochs, 100))):
            logits = X_tr_raw @ W + b
            logits -= np.max(logits, axis=1, keepdims=True)
            probs = np.exp(logits) / np.sum(np.exp(logits), axis=1, keepdims=True)
            onehot = np.eye(n_classes)[y_tr]
            loss = float(-np.mean(np.sum(onehot * np.log(probs + 1e-9), axis=1)))
            loss_history.append(round(loss, 4))
            grad = (probs - onehot) / len(X_tr_raw)
            W -= lr * (X_tr_raw.T @ grad + 0.001 * W)
            b -= lr * np.sum(grad, axis=0)

        t_inf0 = time.perf_counter_ns()
        y_pred = np.argmax(X_te @ W + b, axis=1)
        inf_ms = round((time.perf_counter_ns() - t_inf0) / 1e6, 4)
        metrics = _classification_metrics(y_te, y_pred)
        metrics["inference_ms"] = inf_ms
        attr = np.max(np.abs(W), axis=1)
        attribution_scores = [round(float(v), 5) for v in attr[:150]]
        payload = json.dumps({"W": W.tolist(), "b": b.tolist()}).encode("utf-8")
        model_id, art_path, sha256 = _register_side_channel_artifact(
            db,
            model_name=f"leaklab_{model_family}",
            model_family=model_family,
            dataset_provenance=ds["provenance"],
            metrics=metrics,
            payload_bytes=payload,
            ext="json",
        )

    else:
        torch, nn, err = _try_load_torch()
        if torch is None or nn is None:
            raise RuntimeError(f"PyTorch is unavailable for {model_family}: {err}")
        torch.manual_seed(random_seed)

        X_tr_t = torch.tensor(X_tr_raw, dtype=torch.float32)
        X_te_t = torch.tensor(X_te, dtype=torch.float32)
        y_tr_t = torch.tensor(y_tr, dtype=torch.long)

        if model_family == "mlp":
            net = nn.Sequential(nn.Linear(n_features, 64), nn.ReLU(), nn.Dropout(0.2), nn.Linear(64, n_classes))
        elif model_family == "1d_cnn":
            class TraceCNN(nn.Module):
                def __init__(self, n_cls: int):
                    super().__init__()
                    self.conv = nn.Sequential(
                        nn.Conv1d(1, 8, kernel_size=5, padding=2),
                        nn.ReLU(),
                        nn.AdaptiveAvgPool1d(16),
                    )
                    self.fc = nn.Linear(8 * 16, n_cls)

                def forward(self, x):
                    return self.fc(self.conv(x.unsqueeze(1)).flatten(1))

            net = TraceCNN(n_classes)
        else:  # autoencoder
            net = nn.Sequential(
                nn.Linear(n_features, 32),
                nn.ReLU(),
                nn.Linear(32, 8),
                nn.ReLU(),
                nn.Linear(8, 32),
                nn.ReLU(),
                nn.Linear(32, n_features),
            )

        opt = torch.optim.Adam(net.parameters(), lr=1e-3)
        loss_fn = nn.MSELoss() if model_family == "autoencoder" else nn.CrossEntropyLoss()

        for _ in range(max(5, min(epochs, 40))):
            net.train()
            perm = torch.randperm(len(X_tr_t))
            ep_loss = 0.0
            batches = 0
            for start in range(0, len(X_tr_t), batch_size):
                idx_b = perm[start : start + batch_size]
                xb = X_tr_t[idx_b]
                opt.zero_grad()
                out = net(xb)
                loss = loss_fn(out, xb if model_family == "autoencoder" else y_tr_t[idx_b])
                loss.backward()
                opt.step()
                ep_loss += float(loss.item())
                batches += 1
            loss_history.append(round(ep_loss / max(1, batches), 5))

        net.eval()
        t_inf0 = time.perf_counter_ns()
        if model_family == "autoencoder":
            with torch.no_grad():
                recon_tr = net(X_tr_t)
                recon_te = net(X_te_t)
                tr_err = torch.mean((recon_tr - X_tr_t) ** 2, dim=1).numpy()
                te_err = torch.mean((recon_te - X_te_t) ** 2, dim=1).numpy()
                feat_err = torch.mean((recon_te - X_te_t) ** 2, dim=0).numpy()
            inf_ms = round((time.perf_counter_ns() - t_inf0) / 1e6, 4)
            thresh = float(np.percentile(tr_err, 95))
            metrics = {
                "train_mse_mean": round(float(np.mean(tr_err)), 5),
                "test_mse_mean": round(float(np.mean(te_err)), 5),
                "p95_threshold": round(thresh, 5),
                "flagged_test_fraction": round(float(np.mean(te_err > thresh)), 4),
                "inference_ms": inf_ms,
            }
            attribution_scores = [round(float(v), 5) for v in feat_err[:150]]
        else:
            X_attr = X_te_t[: min(16, len(X_te_t))].clone().detach().requires_grad_(True)
            logits_attr = net(X_attr)
            logits_attr.max(dim=1).values.sum().backward()
            grad_attr = X_attr.grad.abs().mean(dim=0).numpy() if X_attr.grad is not None else np.zeros(n_features)
            attribution_scores = [round(float(v), 5) for v in grad_attr[:150]]
            with torch.no_grad():
                y_pred = net(X_te_t).argmax(dim=1).numpy()
            inf_ms = round((time.perf_counter_ns() - t_inf0) / 1e6, 4)
            metrics = _classification_metrics(y_te, y_pred)
            metrics["inference_ms"] = inf_ms

        import io
        buf = io.BytesIO()
        torch.save({"state_dict": net.state_dict(), "n_features": n_features, "n_classes": n_classes}, buf)
        model_id, art_path, sha256 = _register_side_channel_artifact(
            db,
            model_name=f"leaklab_{model_family}",
            model_family=model_family,
            dataset_provenance=ds["provenance"],
            metrics=metrics,
            payload_bytes=buf.getvalue(),
            ext="pt",
        )

    train_ms = round((time.perf_counter_ns() - t0) / 1e6, 3)
    exp_id = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()
    leakage_summary = {
        "split_strategy": split_strategy,
        "warnings": warnings,
        "loss_history": loss_history,
        "attribution_preview": attribution_scores,
        "attribution_disclaimer": "Highlighted sample indices show statistical/gradient sensitivity, not proof of physical leakage origin.",
        "model_id": model_id,
        "artifact_path": art_path,
        "sha256": sha256,
        "train_duration_ms": train_ms,
    }
    db.execute(
        """
        INSERT INTO side_channel_experiments (
            experiment_id, dataset_id, method, train_size, val_size, metrics_json, leakage_summary_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (exp_id, dataset_id, model_family, int(len(train_idx)), int(len(test_idx)), json.dumps(metrics), json.dumps(leakage_summary), now_iso),
    )
    db.commit()

    return {
        "experiment_id": exp_id,
        "dataset_id": dataset_id,
        "model_family": model_family,
        "model_id": model_id,
        "sha256": sha256,
        "split_strategy": split_strategy,
        "train_size": int(len(train_idx)),
        "test_size": int(len(test_idx)),
        "train_duration_ms": train_ms,
        "metrics": metrics,
        "loss_history": loss_history,
        "attribution_preview": attribution_scores,
        "warnings": warnings,
        "created_at": now_iso,
    }


def start_background_training_job(
    db: sqlite3.Connection,
    *,
    dataset_id: str,
    model_family: str,
    max_traces: int = 1000,
    max_samples: int = 400,
    epochs: int = 20,
    random_seed: int = 42,
) -> dict[str, object]:
    """Queue an isolated background training job so API endpoints remain responsive."""
    if db.execute("SELECT 1 FROM side_channel_datasets WHERE dataset_id = ?", (dataset_id,)).fetchone() is None:
        raise ValueError(f"Dataset '{dataset_id}' not found.")

    job_id = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()
    db.execute(
        """
        INSERT INTO leaklab_training_jobs (
            job_id, dataset_id, model_family, status, progress, created_at
        ) VALUES (?, ?, ?, ?, ?, ?)
        """,
        (job_id, dataset_id, model_family, "queued", 0.1, now_iso),
    )
    db.commit()

    import sqlite3 as _sqlite3

    db_list_row = db.execute("PRAGMA database_list").fetchone()
    bound_db_file = db_list_row[2] if db_list_row and len(db_list_row) > 2 else ""

    def _worker():
        if bound_db_file:
            conn = _sqlite3.connect(bound_db_file, check_same_thread=False)
            conn.row_factory = _sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON;")
        else:
            conn = get_connection()
        try:
            conn.execute("UPDATE leaklab_training_jobs SET status = 'running', progress = 0.4 WHERE job_id = ?", (job_id,))
            conn.commit()
            res = train_side_channel_model(
                conn,
                dataset_id=dataset_id,
                model_family=model_family,
                max_traces=max_traces,
                max_samples=max_samples,
                epochs=epochs,
                random_seed=random_seed,
            )
            conn.execute(
                """
                UPDATE leaklab_training_jobs
                SET status = 'completed', progress = 1.0, experiment_id = ?, model_id = ?, result_json = ?, completed_at = ?
                WHERE job_id = ?
                """,
                (res["experiment_id"], res["model_id"], json.dumps(res), datetime.now(timezone.utc).isoformat(), job_id),
            )
            conn.commit()
        except Exception as exc:
            conn.execute(
                "UPDATE leaklab_training_jobs SET status = 'failed', progress = 1.0, error_message = ?, completed_at = ? WHERE job_id = ?",
                (str(exc), datetime.now(timezone.utc).isoformat(), job_id),
            )
            conn.commit()
        finally:
            conn.close()

    _EXECUTOR.submit(_worker)
    return {"job_id": job_id, "dataset_id": dataset_id, "model_family": model_family, "status": "queued"}


def create_defensive_assessment(
    db: sqlite3.Connection,
    *,
    dataset_id: str,
    enterprise_asset_id: str | None = None,
) -> dict[str, object]:
    """Compile defensive leakage findings and remediation guidance without claiming security certification."""
    ds = db.execute("SELECT * FROM side_channel_datasets WHERE dataset_id = ?", (dataset_id,)).fetchone()
    if ds is None:
        raise ValueError(f"Dataset '{dataset_id}' not found.")

    if enterprise_asset_id:
        if db.execute("SELECT 1 FROM enterprise_assets WHERE asset_id = ?", (enterprise_asset_id,)).fetchone() is None:
            raise ValueError(f"Enterprise asset '{enterprise_asset_id}' not found.")

    stats = db.execute(
        "SELECT method, max_score, leakage_points_count, threshold FROM leaklab_statistical_analyses WHERE dataset_id = ? ORDER BY created_at DESC LIMIT 5",
        (dataset_id,),
    ).fetchall()
    exps = db.execute(
        "SELECT method, metrics_json FROM side_channel_experiments WHERE dataset_id = ? ORDER BY created_at DESC LIMIT 5",
        (dataset_id,),
    ).fetchall()

    findings = {
        "dataset_name": ds["name"],
        "provenance": ds["provenance"],
        "trace_count": ds["trace_count"],
        "statistical_runs": [dict(s) for s in stats],
        "model_runs": [{"method": e["method"], "metrics": json.loads(e["metrics_json"])} for e in exps],
        "enterprise_scope_note": (
            f"Linked to enterprise asset {enterprise_asset_id} for tracking; public dataset results do not prove a production vulnerability."
            if enterprise_asset_id
            else "Research dataset evaluation only."
        ),
    }
    remediations = [
        "Review secret-dependent branches and memory indexing for constant-time execution.",
        "Evaluate masking, blinding, and noise/shuffling countermeasures on hardware/firmware targets.",
        "Re-run TVLA and SNR after hardening; statistical non-significance does not constitute formal certification.",
    ]

    aid = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()
    db.execute(
        """
        INSERT INTO leaklab_assessments (assessment_id, dataset_id, enterprise_asset_id, findings_json, remediations_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (aid, dataset_id, enterprise_asset_id, json.dumps(findings), json.dumps(remediations), now_iso),
    )
    db.commit()
    return {
        "assessment_id": aid,
        "dataset_id": dataset_id,
        "enterprise_asset_id": enterprise_asset_id,
        "findings": findings,
        "remediations": remediations,
        "created_at": now_iso,
    }
