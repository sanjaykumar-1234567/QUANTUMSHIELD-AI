"""Reproducible, explainable AI experiments with group-aware splits, baselines, CV, and SHAP consistency."""

from datetime import datetime, timezone
import json
import sqlite3
import time
import uuid

import numpy as np
import xgboost as xgb

from app.intelligence.classical_models import PureNumpyIsolationForest, PureNumpyRandomForestRegressor
from app.intelligence.registry import register_and_save_json_model, register_and_save_xgboost_model

PRIMITIVE_MAP = {"kem_or_kex": 0, "signature": 1, "symmetric_aead": 2, "pke": 3}
OP_MAP = {
    "keygen": 0,
    "sign": 1,
    "verify": 2,
    "encaps": 3,
    "decaps": 4,
    "shared_secret": 5,
    "encrypt": 6,
    "decrypt": 7,
}
FEATURE_NAMES = [
    "primitive_type_code",
    "operation_code",
    "public_key_bytes",
    "private_key_bytes",
    "artifact_bytes",
]


def _ridge_fit_predict(X_train: np.ndarray, y_train: np.ndarray, X_test: np.ndarray, alpha: float = 1.0) -> np.ndarray:
    """Pure-NumPy Ridge Regression baseline with feature standardization."""
    mu = np.mean(X_train, axis=0)
    sigma = np.std(X_train, axis=0) + 1e-6
    Xtr = np.hstack([np.ones((len(X_train), 1)), (X_train - mu) / sigma])
    Xte = np.hstack([np.ones((len(X_test), 1)), (X_test - mu) / sigma])
    reg = np.eye(Xtr.shape[1]) * alpha
    reg[0, 0] = 0.0  # Do not regularize intercept
    weights = np.linalg.solve(Xtr.T @ Xtr + reg, Xtr.T @ y_train)
    return Xte @ weights


def _group_split_indices(groups: list[str], test_fraction: float, seed: int) -> tuple[np.ndarray, np.ndarray]:
    """Split indices by group so identical groups never appear in both train and test."""
    unique_groups = sorted(set(groups))
    rng = np.random.default_rng(seed)
    perm = rng.permutation(len(unique_groups))
    n_test_groups = max(1, int(round(len(unique_groups) * test_fraction)))
    if len(unique_groups) > 1 and n_test_groups >= len(unique_groups):
        n_test_groups = len(unique_groups) - 1
    test_group_set = {unique_groups[i] for i in perm[:n_test_groups]}

    train_idx = np.array([i for i, g in enumerate(groups) if g not in test_group_set], dtype=int)
    test_idx = np.array([i for i, g in enumerate(groups) if g in test_group_set], dtype=int)
    return train_idx, test_idx


def _group_kfold_cv(
    X: np.ndarray,
    y: np.ndarray,
    groups: list[str],
    feature_names: list[str],
    xgb_params: dict[str, object],
    num_rounds: int,
    seed: int,
) -> dict[str, object]:
    unique_groups = sorted(set(groups))
    k = min(5, len(unique_groups))
    if k < 3:
        return {"folds": 0, "note": "Fewer than 3 distinct groups; CV skipped."}

    rng = np.random.default_rng(seed)
    shuffled = [unique_groups[i] for i in rng.permutation(len(unique_groups))]
    fold_maes: list[float] = []
    fold_rmses: list[float] = []

    for f in range(k):
        val_groups = set(shuffled[f::k])
        val_idx = np.array([i for i, g in enumerate(groups) if g in val_groups], dtype=int)
        tr_idx = np.array([i for i, g in enumerate(groups) if g not in val_groups], dtype=int)
        if len(val_idx) == 0 or len(tr_idx) == 0:
            continue
        dtr = xgb.DMatrix(X[tr_idx], label=y[tr_idx], feature_names=feature_names)
        dva = xgb.DMatrix(X[val_idx], label=y[val_idx], feature_names=feature_names)
        bst = xgb.train(xgb_params, dtr, num_boost_round=num_rounds)
        preds = bst.predict(dva)
        fold_maes.append(float(np.mean(np.abs(y[val_idx] - preds))))
        fold_rmses.append(float(np.sqrt(np.mean((y[val_idx] - preds) ** 2))))

    if not fold_maes:
        return {"folds": 0, "note": "Unable to form non-empty CV folds."}

    mae_mean = float(np.mean(fold_maes))
    mae_std = float(np.std(fold_maes, ddof=1)) if len(fold_maes) > 1 else 0.0
    ci95 = 1.96 * mae_std / np.sqrt(len(fold_maes))
    return {
        "folds": len(fold_maes),
        "cv_mae_mean": round(mae_mean, 4),
        "cv_mae_std": round(mae_std, 4),
        "cv_mae_ci95": [round(max(0.0, mae_mean - ci95), 4), round(mae_mean + ci95, 4)],
        "cv_rmse_mean": round(float(np.mean(fold_rmses)), 4),
    }


def _extract_features_from_measurements(rows: list[sqlite3.Row]) -> tuple[np.ndarray, np.ndarray, list[str]]:
    X_list: list[list[float]] = []
    y_list: list[float] = []
    groups: list[str] = []
    for r in rows:
        artifact = r["signature_bytes"] or r["ciphertext_bytes"] or 0
        X_list.append(
            [
                float(PRIMITIVE_MAP.get(r["primitive_type"], 3)),
                float(OP_MAP.get(r["operation"], 0)),
                float(r["public_key_bytes"] or 0),
                float(r["private_key_bytes"] or 0),
                float(artifact),
            ]
        )
        y_list.append(float(r["mean_ms"]))
        groups.append(f"{r['algorithm']}::{r['operation']}")
    return np.array(X_list, dtype=np.float32), np.array(y_list, dtype=np.float32), groups


def run_latency_regression_experiment(
    db: sqlite3.Connection,
    random_seed: int = 42,
) -> dict[str, object]:
    """Train & evaluate XGBoost vs Mean/Ridge baselines using group-aware (algorithm::op) splits & CV."""
    rows = db.execute(
        "SELECT * FROM bench_measurements WHERE supported = 1 AND mean_ms IS NOT NULL"
    ).fetchall()

    if len(rows) < 12:
        return {
            "status": "insufficient_data",
            "task_name": "benchmark_latency_regression",
            "model_family": "XGBRegressor",
            "record_count": len(rows),
            "required_minimum": 12,
            "message": "Run at least 12 supported benchmark operations before training a regression baseline.",
        }

    X, y, groups = _extract_features_from_measurements(rows)
    n_groups = len(set(groups))
    if n_groups < 4:
        return {
            "status": "insufficient_data",
            "task_name": "benchmark_latency_regression",
            "record_count": len(rows),
            "distinct_groups": n_groups,
            "message": "Need at least 4 distinct (algorithm, operation) groups for leak-free evaluation.",
        }

    train_idx, test_idx = _group_split_indices(groups, 0.25, random_seed)
    X_train, y_train = X[train_idx], y[train_idx]
    X_test, y_test = X[test_idx], y[test_idx]

    params = {
        "objective": "reg:squarederror",
        "max_depth": 3,
        "eta": 0.1,
        "colsample_bytree": 0.8,
        "subsample": 0.8,
        "lambda": 1.0,
        "seed": random_seed,
        "nthread": 1,
    }
    dtrain = xgb.DMatrix(X_train, label=y_train, feature_names=FEATURE_NAMES)
    dtest = xgb.DMatrix(X_test, label=y_test, feature_names=FEATURE_NAMES)
    booster = xgb.train(params, dtrain, num_boost_round=40)
    preds = booster.predict(dtest)

    # Baselines
    mean_preds = np.full_like(y_test, float(np.mean(y_train)))
    ridge_preds = _ridge_fit_predict(X_train, y_train, X_test, alpha=1.0)

    mae = float(np.mean(np.abs(y_test - preds)))
    rmse = float(np.sqrt(np.mean((y_test - preds) ** 2)))
    mean_mae = float(np.mean(np.abs(y_test - mean_preds)))
    ridge_mae = float(np.mean(np.abs(y_test - ridge_preds)))
    ss_res = float(np.sum((y_test - preds) ** 2))
    ss_tot = float(np.sum((y_test - np.mean(y_test)) ** 2))
    r2 = round(1.0 - (ss_res / ss_tot), 4) if ss_tot > 1e-9 else 0.0

    # Per-regime breakdown (fast <10ms vs heavy >=10ms)
    fast_mask = y_test < 10.0
    heavy_mask = y_test >= 10.0
    regime_breakdown = {
        "fast_ops_lt_10ms": {
            "count": int(np.sum(fast_mask)),
            "mae_ms": round(float(np.mean(np.abs(y_test[fast_mask] - preds[fast_mask]))), 4) if np.any(fast_mask) else None,
        },
        "heavy_ops_ge_10ms": {
            "count": int(np.sum(heavy_mask)),
            "mae_ms": round(float(np.mean(np.abs(y_test[heavy_mask] - preds[heavy_mask]))), 4) if np.any(heavy_mask) else None,
        },
    }

    cv_summary = _group_kfold_cv(X, y, groups, FEATURE_NAMES, params, 40, random_seed)

    # Native TreeSHAP + mathematical consistency verification
    contribs = booster.predict(dtest, pred_contribs=True)
    shap_max_residual = float(np.max(np.abs(np.sum(contribs, axis=1) - preds)))
    shap_summary = {
        name: round(float(val), 6)
        for name, val in zip(FEATURE_NAMES, np.mean(np.abs(contribs[:, :-1]), axis=0))
    }

    raw_gains = booster.get_score(importance_type="gain")
    total_gain = sum(raw_gains.values()) or 1.0
    importances = {
        name: round(float(raw_gains.get(name, 0.0)) / total_gain, 4)
        for name in FEATURE_NAMES
    }

    metrics = {
        "mae_ms": round(mae, 6),
        "rmse_ms": round(rmse, 6),
        "r2": r2,
        "baseline_mean_mae_ms": round(mean_mae, 6),
        "baseline_ridge_mae_ms": round(ridge_mae, 6),
    }
    size_warning = (
        f"Small-sample warning: {len(rows)} rows across {n_groups} distinct (algorithm, operation) groups; "
        "results are preliminary and sensitive to heavy-tailed hash/RSA keygen outliers."
        if len(rows) < 60 or n_groups < 12
        else None
    )
    limitations = (
        "Group-split by (algorithm, operation) to prevent run-to-run leakage. "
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
            "benchmark_latency_regression",
            "XGBRegressor (Group-Split + CV)",
            "sqlite:bench_measurements(supported=1)",
            random_seed,
            len(X_train),
            len(X_test),
            json.dumps(metrics),
            json.dumps(importances),
            json.dumps(shap_summary),
            limitations,
            created_at,
        ),
    )
    db.commit()

    reg = register_and_save_xgboost_model(
        db,
        booster=booster,
        experiment_id=exp_id,
        model_name="benchmark_latency_xgb",
        model_family="XGBRegressor (Group-Split + CV)",
        task_name="benchmark_latency_regression",
        dataset_provenance="sqlite:bench_measurements(supported=1)",
        feature_schema_version="latency_v1",
        feature_names=FEATURE_NAMES,
        training_config=params,
        sample_counts={"total": len(rows), "train": len(X_train), "test": len(X_test), "groups": n_groups},
        metrics=metrics,
        random_seed=random_seed,
        methodology="Group-split (75/25) by (algorithm, operation) + Group K-Fold CV",
    )

    return {
        "status": "trained",
        "experiment_id": exp_id,
        "model_id": reg["model_id"],
        "model_version": reg["version"],
        "artifact_sha256": reg["sha256"],
        "manifest_path": reg["manifest_path"],
        "task_name": "benchmark_latency_regression",
        "model_family": "XGBRegressor (Group-Split + CV)",
        "dataset_source": "sqlite:bench_measurements(supported=1)",
        "random_seed": random_seed,
        "distinct_groups": n_groups,
        "train_size": len(X_train),
        "test_size": len(X_test),
        "metrics": metrics,
        "cv_summary": cv_summary,
        "regime_breakdown": regime_breakdown,
        "dataset_size_warning": size_warning,
        "feature_importance": importances,
        "shap_mean_abs": shap_summary,
        "shap_consistent": shap_max_residual < 1e-3,
        "shap_max_residual": round(shap_max_residual, 8),
        "limitations": limitations,
        "created_at": created_at,
    }


def run_random_forest_latency_experiment(
    db: sqlite3.Connection,
    random_seed: int = 42,
    n_estimators: int = 25,
    max_depth: int = 5,
) -> dict[str, object]:
    """Train & evaluate PureNumpyRandomForestRegressor on identical group-aware split & CV."""
    rows = db.execute(
        "SELECT * FROM bench_measurements WHERE supported = 1 AND mean_ms IS NOT NULL"
    ).fetchall()
    if len(rows) < 12:
        return {
            "status": "insufficient_data",
            "task_name": "benchmark_latency_regression",
            "model_family": "RandomForestRegressor",
            "record_count": len(rows),
            "required_minimum": 12,
        }

    X, y, groups = _extract_features_from_measurements(rows)
    n_groups = len(set(groups))
    if n_groups < 4:
        return {
            "status": "insufficient_data",
            "task_name": "benchmark_latency_regression",
            "model_family": "RandomForestRegressor",
            "distinct_groups": n_groups,
        }

    train_idx, test_idx = _group_split_indices(groups, 0.25, random_seed)
    X_train, y_train = X[train_idx], y[train_idx]
    X_test, y_test = X[test_idx], y[test_idx]

    t0 = time.perf_counter_ns()
    rf = PureNumpyRandomForestRegressor(
        n_estimators=n_estimators,
        max_depth=max_depth,
        random_seed=random_seed,
    ).fit(X_train, y_train)
    train_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 3)

    t1 = time.perf_counter_ns()
    preds = rf.predict(X_test)
    inference_ms = round((time.perf_counter_ns() - t1) / 1_000_000.0, 3)

    mae = float(np.mean(np.abs(y_test - preds)))
    rmse = float(np.sqrt(np.mean((y_test - preds) ** 2)))
    ss_res = float(np.sum((y_test - preds) ** 2))
    ss_tot = float(np.sum((y_test - np.mean(y_test)) ** 2))
    r2 = round(1.0 - (ss_res / ss_tot), 4) if ss_tot > 1e-9 else 0.0

    # Group K-Fold CV for Random Forest
    unique_groups = sorted(set(groups))
    k = min(5, len(unique_groups))
    cv_summary: dict[str, object] = {"folds": 0}
    if k >= 3:
        rng = np.random.default_rng(random_seed)
        shuffled = [unique_groups[i] for i in rng.permutation(len(unique_groups))]
        fold_maes: list[float] = []
        for f in range(k):
            val_groups = set(shuffled[f::k])
            v_idx = np.array([i for i, g in enumerate(groups) if g in val_groups], dtype=int)
            tr_idx = np.array([i for i, g in enumerate(groups) if g not in val_groups], dtype=int)
            if len(v_idx) == 0 or len(tr_idx) == 0:
                continue
            m_cv = PureNumpyRandomForestRegressor(n_estimators=n_estimators, max_depth=max_depth, random_seed=random_seed).fit(X[tr_idx], y[tr_idx])
            p_cv = m_cv.predict(X[v_idx])
            fold_maes.append(float(np.mean(np.abs(y[v_idx] - p_cv))))
        if fold_maes:
            m_mean = float(np.mean(fold_maes))
            m_std = float(np.std(fold_maes, ddof=1)) if len(fold_maes) > 1 else 0.0
            cv_summary = {"folds": len(fold_maes), "cv_mae_mean": round(m_mean, 4), "cv_mae_std": round(m_std, 4)}

    importances = {name: round(float(val), 4) for name, val in zip(FEATURE_NAMES, rf.feature_importances_)}
    metrics = {
        "mae_ms": round(mae, 6),
        "rmse_ms": round(rmse, 6),
        "r2": r2,
        "train_ms": train_ms,
        "inference_ms": inference_ms,
    }
    limitations = (
        "Pure-NumPy Random Forest Regressor with group-split by (algorithm, operation). "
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
            "benchmark_latency_regression",
            "RandomForestRegressor (Pure-NumPy Group-Split)",
            "sqlite:bench_measurements(supported=1)",
            random_seed,
            len(X_train),
            len(X_test),
            json.dumps(metrics),
            json.dumps(importances),
            None,
            limitations,
            created_at,
        ),
    )
    db.commit()

    reg = register_and_save_json_model(
        db,
        model_payload=rf.to_dict(),
        experiment_id=exp_id,
        model_name="benchmark_latency_rf",
        model_family="RandomForestRegressor (Pure-NumPy)",
        task_name="benchmark_latency_regression",
        dataset_provenance="sqlite:bench_measurements(supported=1)",
        feature_schema_version="latency_v1",
        feature_names=FEATURE_NAMES,
        training_config={"n_estimators": n_estimators, "max_depth": max_depth, "random_seed": random_seed},
        sample_counts={"total": len(rows), "train": len(X_train), "test": len(X_test), "groups": n_groups},
        metrics=metrics,
        random_seed=random_seed,
        methodology="Group-split (75/25) by (algorithm, operation) + Group K-Fold CV",
    )

    return {
        "status": "trained",
        "experiment_id": exp_id,
        "model_id": reg["model_id"],
        "model_version": reg["version"],
        "artifact_sha256": reg["sha256"],
        "manifest_path": reg["manifest_path"],
        "task_name": "benchmark_latency_regression",
        "model_family": "RandomForestRegressor (Pure-NumPy)",
        "train_size": len(X_train),
        "test_size": len(X_test),
        "distinct_groups": n_groups,
        "metrics": metrics,
        "cv_summary": cv_summary,
        "feature_importance": importances,
        "limitations": limitations,
        "created_at": created_at,
    }


def run_isolation_forest_experiment(
    db: sqlite3.Connection,
    contamination: float = 0.1,
    random_seed: int = 42,
) -> dict[str, object]:
    """Train & evaluate PureNumpyIsolationForest for defensive benchmark telemetry anomaly detection."""
    rows = db.execute(
        """
        SELECT id, algorithm, operation, mean_ms, std_ms, ops_per_sec, peak_memory_kb,
               signature_bytes, ciphertext_bytes
        FROM bench_measurements
        WHERE supported = 1 AND mean_ms IS NOT NULL
        """
    ).fetchall()

    if len(rows) < 8:
        return {
            "status": "insufficient_data",
            "task_name": "benchmark_anomaly_detection",
            "record_count": len(rows),
            "required_minimum": 8,
            "message": "Run at least 8 supported benchmark operations before fitting Isolation Forest.",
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
        dtype=np.float64,
    )

    t0 = time.perf_counter_ns()
    iforest = PureNumpyIsolationForest(
        n_estimators=50,
        max_samples=min(256, len(X)),
        contamination=contamination,
        random_seed=random_seed,
    ).fit(X)
    train_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 3)

    scores, is_anom = iforest.predict(X)
    anomalies = []
    for i, (r, sc, flag) in enumerate(zip(rows, scores, is_anom)):
        if flag:
            anomalies.append(
                {
                    "measurement_id": r["id"],
                    "algorithm": r["algorithm"],
                    "operation": r["operation"],
                    "mean_ms": round(float(r["mean_ms"]), 4),
                    "anomaly_score": round(float(sc), 4),
                    "feature_z_contributions": iforest.explain_row(X[i], feat_names),
                }
            )
    anomalies.sort(key=lambda a: float(a["anomaly_score"]), reverse=True)

    metrics = {
        "records_evaluated": len(rows),
        "anomalies_flagged": len(anomalies),
        "contamination_setting": contamination,
        "score_threshold": round(iforest.threshold_, 4),
        "train_ms": train_ms,
    }
    limitations = (
        "Unsupervised statistical anomaly detection on benchmark telemetry. "
        "Statistical outliers (e.g., SLH-DSA slow signing) are NOT confirmed cryptographic vulnerabilities."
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
            "benchmark_anomaly_detection",
            "IsolationForest (Pure-NumPy)",
            "sqlite:bench_measurements(supported=1)",
            random_seed,
            len(X),
            0,
            json.dumps(metrics),
            json.dumps({"anomalies_top": anomalies[:10]}),
            None,
            limitations,
            created_at,
        ),
    )
    db.commit()

    reg = register_and_save_json_model(
        db,
        model_payload=iforest.to_dict(),
        experiment_id=exp_id,
        model_name="benchmark_iforest",
        model_family="IsolationForest (Pure-NumPy)",
        task_name="benchmark_anomaly_detection",
        dataset_provenance="sqlite:bench_measurements(supported=1)",
        feature_schema_version="anomaly_v1",
        feature_names=feat_names,
        training_config={"n_estimators": 50, "contamination": contamination, "random_seed": random_seed},
        sample_counts={"total": len(X), "anomalies": len(anomalies)},
        metrics=metrics,
        random_seed=random_seed,
        methodology=f"Unsupervised Isolation Forest (contamination={contamination})",
    )

    return {
        "status": "evaluated",
        "experiment_id": exp_id,
        "model_id": reg["model_id"],
        "model_version": reg["version"],
        "artifact_sha256": reg["sha256"],
        "task_name": "benchmark_anomaly_detection",
        "model_family": "IsolationForest (Pure-NumPy)",
        "metrics": metrics,
        "anomalies": anomalies[:15],
        "limitations": limitations,
        "created_at": created_at,
    }


def run_model_comparison(db: sqlite3.Connection, random_seed: int = 42) -> dict[str, object]:
    """Compare XGBoost, Random Forest, Ridge Regression, and Mean Baseline on identical group-aware splits."""
    rows = db.execute(
        "SELECT * FROM bench_measurements WHERE supported = 1 AND mean_ms IS NOT NULL"
    ).fetchall()
    if len(rows) < 12:
        return {"status": "insufficient_data", "record_count": len(rows), "required_minimum": 12, "models": []}

    X, y, groups = _extract_features_from_measurements(rows)
    n_groups = len(set(groups))
    if n_groups < 4:
        return {"status": "insufficient_data", "distinct_groups": n_groups, "models": []}

    xgb_res = run_latency_regression_experiment(db, random_seed=random_seed)
    rf_res = run_random_forest_latency_experiment(db, random_seed=random_seed)

    train_idx, test_idx = _group_split_indices(groups, 0.25, random_seed)
    X_train, y_train = X[train_idx], y[train_idx]
    X_test, y_test = X[test_idx], y[test_idx]

    # Mean Baseline
    t0 = time.perf_counter_ns()
    mean_val = float(np.mean(y_train))
    mean_preds = np.full_like(y_test, mean_val)
    mean_inf_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 4)
    mean_mae = round(float(np.mean(np.abs(y_test - mean_preds))), 6)
    mean_rmse = round(float(np.sqrt(np.mean((y_test - mean_preds) ** 2))), 6)

    # Ridge Baseline
    t1 = time.perf_counter_ns()
    ridge_preds = _ridge_fit_predict(X_train, y_train, X_test, alpha=1.0)
    ridge_inf_ms = round((time.perf_counter_ns() - t1) / 1_000_000.0, 4)
    ridge_mae = round(float(np.mean(np.abs(y_test - ridge_preds))), 6)
    ridge_rmse = round(float(np.sqrt(np.mean((y_test - ridge_preds) ** 2))), 6)
    ss_tot = float(np.sum((y_test - np.mean(y_test)) ** 2))
    ridge_r2 = round(1.0 - float(np.sum((y_test - ridge_preds) ** 2)) / ss_tot, 4) if ss_tot > 1e-9 else 0.0

    comparison_rows = [
        {
            "model_name": "XGBoost",
            "version": f"v{xgb_res['model_version']}",
            "mae_ms": xgb_res["metrics"]["mae_ms"],  # type: ignore[index]
            "rmse_ms": xgb_res["metrics"]["rmse_ms"],  # type: ignore[index]
            "r2": xgb_res["metrics"]["r2"],  # type: ignore[index]
            "cv_mae_mean": xgb_res["cv_summary"].get("cv_mae_mean"),  # type: ignore[union-attr]
            "train_ms": None,
            "inference_ms": None,
            "dataset_size": len(rows),
            "feature_importance": xgb_res["feature_importance"],
        },
        {
            "model_name": "Random Forest",
            "version": f"v{rf_res['model_version']}",
            "mae_ms": rf_res["metrics"]["mae_ms"],  # type: ignore[index]
            "rmse_ms": rf_res["metrics"]["rmse_ms"],  # type: ignore[index]
            "r2": rf_res["metrics"]["r2"],  # type: ignore[index]
            "cv_mae_mean": rf_res["cv_summary"].get("cv_mae_mean"),  # type: ignore[union-attr]
            "train_ms": rf_res["metrics"]["train_ms"],  # type: ignore[index]
            "inference_ms": rf_res["metrics"]["inference_ms"],  # type: ignore[index]
            "dataset_size": len(rows),
            "feature_importance": rf_res["feature_importance"],
        },
        {
            "model_name": "Ridge Regression",
            "version": "baseline",
            "mae_ms": ridge_mae,
            "rmse_ms": ridge_rmse,
            "r2": ridge_r2,
            "cv_mae_mean": None,
            "train_ms": ridge_inf_ms,
            "inference_ms": ridge_inf_ms,
            "dataset_size": len(rows),
            "feature_importance": None,
        },
        {
            "model_name": "Mean Baseline",
            "version": "baseline",
            "mae_ms": mean_mae,
            "rmse_ms": mean_rmse,
            "r2": 0.0,
            "cv_mae_mean": None,
            "train_ms": 0.0,
            "inference_ms": mean_inf_ms,
            "dataset_size": len(rows),
            "feature_importance": None,
        },
    ]

    return {
        "status": "compared",
        "random_seed": random_seed,
        "dataset_size": len(rows),
        "distinct_groups": n_groups,
        "train_size": len(X_train),
        "test_size": len(X_test),
        "dataset_size_warning": xgb_res.get("dataset_size_warning"),
        "models": comparison_rows,
    }


def run_performance_anomaly_detection(db: sqlite3.Connection) -> dict[str, object]:
    """Detect unusual cryptographic timing observations using robust Modified Z-Score (MAD)."""
    rows = db.execute(
        "SELECT id, algorithm, operation, mean_ms, std_ms FROM bench_measurements WHERE supported = 1 AND mean_ms IS NOT NULL"
    ).fetchall()

    if len(rows) < 6:
        return {
            "status": "insufficient_data",
            "task_name": "performance_anomaly_detection",
            "record_count": len(rows),
            "required_minimum": 6,
            "anomalies": [],
        }

    values = np.array([float(r["mean_ms"]) for r in rows], dtype=np.float64)
    med = float(np.median(values))
    mad = float(np.median(np.abs(values - med))) or 1e-6

    anomalies = []
    for r, val in zip(rows, values):
        mod_z = 0.6745 * abs(val - med) / mad
        if mod_z > 3.5:
            anomalies.append(
                {
                    "measurement_id": r["id"],
                    "algorithm": r["algorithm"],
                    "operation": r["operation"],
                    "mean_ms": round(val, 4),
                    "modified_z_score": round(float(mod_z), 2),
                }
            )

    return {
        "status": "evaluated",
        "task_name": "performance_anomaly_detection",
        "method": "Robust Modified Z-Score (MAD)",
        "record_count": len(rows),
        "median_ms": round(med, 4),
        "anomalies_detected": len(anomalies),
        "anomalies": anomalies,
    }


def run_migration_priority_experiment(
    db: sqlite3.Connection,
    random_seed: int = 42,
) -> dict[str, object]:
    """Train XGBRegressor vs Mean/Ridge baselines using asset-grouped splits (no duplicate-row leakage)."""
    rows = db.execute("SELECT roadmap_json FROM migration_scenarios").fetchall()
    raw_items: list[dict[str, object]] = []
    for r in rows:
        raw_items.extend(json.loads(r["roadmap_json"]))

    # Deduplicate exact (asset_name, current_algorithm, criticality, dependencies_count) records
    # so repeated strategy runs do not artificially inflate sample count.
    seen: set[tuple[str, str, str, int]] = set()
    items: list[dict[str, object]] = []
    for it in raw_items:
        key = (
            str(it.get("asset_name", "")),
            str(it.get("current_algorithm", "")),
            str(it.get("criticality", "medium")).lower(),
            int(it.get("dependencies_count", 1)),
        )
        if key not in seen:
            seen.add(key)
            items.append(it)

    if len(items) < 4:
        return {
            "status": "insufficient_data",
            "task_name": "migration_priority_prediction",
            "record_count": len(items),
            "required_minimum": 4,
            "message": "Need at least 4 distinct asset records in migration_scenarios (duplicates excluded).",
        }

    crit_map = {"low": 0.0, "medium": 1.0, "high": 2.0, "critical": 3.0}
    feat_names = ["criticality_level", "dependencies_count", "before_risk_score", "estimated_effort_days"]
    X = np.array(
        [
            [
                crit_map.get(str(it.get("criticality", "medium")).lower(), 1.0),
                float(it.get("dependencies_count", 1)),
                float(it.get("before_risk_score", 50.0)),
                float(it.get("estimated_effort_days", 5.0)),
            ]
            for it in items
        ],
        dtype=np.float32,
    )
    y = np.array([float(it.get("priority_score", 50.0)) for it in items], dtype=np.float32)
    groups = [str(it.get("asset_name", i)) for i, it in enumerate(items)]

    train_idx, test_idx = _group_split_indices(groups, 0.25, random_seed)
    X_train, y_train = X[train_idx], y[train_idx]
    X_test, y_test = X[test_idx], y[test_idx]

    params = {
        "objective": "reg:squarederror",
        "max_depth": 2,
        "eta": 0.15,
        "colsample_bytree": 0.75,
        "subsample": 0.85,
        "lambda": 1.0,
        "seed": random_seed,
        "nthread": 1,
    }
    dtrain = xgb.DMatrix(X_train, label=y_train, feature_names=feat_names)
    dtest = xgb.DMatrix(X_test, label=y_test, feature_names=feat_names)
    booster = xgb.train(params, dtrain, num_boost_round=35)
    preds = booster.predict(dtest)

    mean_preds = np.full_like(y_test, float(np.mean(y_train)))
    ridge_preds = _ridge_fit_predict(X_train, y_train, X_test, alpha=1.0)

    mae = float(np.mean(np.abs(y_test - preds)))
    rmse = float(np.sqrt(np.mean((y_test - preds) ** 2)))
    mean_mae = float(np.mean(np.abs(y_test - mean_preds)))
    ridge_mae = float(np.mean(np.abs(y_test - ridge_preds)))

    cv_summary = _group_kfold_cv(X, y, groups, feat_names, params, 35, random_seed)

    contribs = booster.predict(dtest, pred_contribs=True)
    shap_max_residual = float(np.max(np.abs(np.sum(contribs, axis=1) - preds)))
    shap_summary = {
        name: round(float(val), 4)
        for name, val in zip(feat_names, np.mean(np.abs(contribs[:, :-1]), axis=0))
    }
    raw_gains = booster.get_score(importance_type="gain")
    tot = sum(raw_gains.values()) or 1.0
    importances = {name: round(float(raw_gains.get(name, 0.0)) / tot, 4) for name in feat_names}

    metrics = {
        "mae_score": round(mae, 4),
        "rmse_score": round(rmse, 4),
        "baseline_mean_mae": round(mean_mae, 4),
        "baseline_ridge_mae": round(ridge_mae, 4),
    }
    size_warning = (
        f"Small-sample warning: {len(items)} distinct assets (after deduplicating repeated strategy rows); "
        "do not interpret as generalizable enterprise accuracy."
        if len(items) < 30
        else None
    )
    limitations = (
        "Trained on deduplicated simulated migration scenario outputs with asset-grouped splitting; "
        "predicts priority ranking from asset metadata, not mathematical cryptographic strength."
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
            "migration_priority_prediction",
            "XGBRegressor (Dedup + Group-Split)",
            "sqlite:migration_scenarios(simulated,dedup)",
            random_seed,
            len(train_idx),
            len(test_idx),
            json.dumps(metrics),
            json.dumps(importances),
            json.dumps(shap_summary),
            limitations,
            created_at,
        ),
    )
    db.commit()

    reg = register_and_save_xgboost_model(
        db,
        booster=booster,
        experiment_id=exp_id,
        model_name="migration_priority_xgb",
        model_family="XGBRegressor (Dedup + Group-Split)",
        task_name="migration_priority_prediction",
        dataset_provenance="sqlite:migration_scenarios(simulated,dedup)",
        feature_schema_version="migration_v1",
        feature_names=feat_names,
        training_config=params,
        sample_counts={"total": len(items), "train": len(train_idx), "test": len(test_idx)},
        metrics=metrics,
        random_seed=random_seed,
        methodology="Deduplicated asset-grouped split (75/25) + Group K-Fold CV",
    )

    return {
        "status": "trained",
        "experiment_id": exp_id,
        "model_id": reg["model_id"],
        "model_version": reg["version"],
        "artifact_sha256": reg["sha256"],
        "manifest_path": reg["manifest_path"],
        "task_name": "migration_priority_prediction",
        "model_family": "XGBRegressor (Dedup + Group-Split)",
        "random_seed": random_seed,
        "distinct_assets": len(items),
        "train_size": len(train_idx),
        "test_size": len(test_idx),
        "metrics": metrics,
        "cv_summary": cv_summary,
        "dataset_size_warning": size_warning,
        "feature_importance": importances,
        "shap_mean_abs": shap_summary,
        "shap_consistent": shap_max_residual < 1e-3,
        "shap_max_residual": round(shap_max_residual, 8),
        "limitations": limitations,
        "created_at": created_at,
    }


def run_random_forest_latency_experiment(
    db: sqlite3.Connection,
    random_seed: int = 42,
    n_estimators: int = 25,
    max_depth: int = 5,
) -> dict[str, object]:
    """Train & evaluate PureNumpyRandomForestRegressor on identical group-aware split & CV."""
    rows = db.execute(
        "SELECT * FROM bench_measurements WHERE supported = 1 AND mean_ms IS NOT NULL"
    ).fetchall()
    if len(rows) < 12:
        return {
            "status": "insufficient_data",
            "task_name": "benchmark_latency_regression",
            "model_family": "RandomForestRegressor",
            "record_count": len(rows),
            "required_minimum": 12,
        }

    X, y, groups = _extract_features_from_measurements(rows)
    n_groups = len(set(groups))
    if n_groups < 4:
        return {
            "status": "insufficient_data",
            "task_name": "benchmark_latency_regression",
            "model_family": "RandomForestRegressor",
            "distinct_groups": n_groups,
        }

    train_idx, test_idx = _group_split_indices(groups, 0.25, random_seed)
    X_train, y_train = X[train_idx], y[train_idx]
    X_test, y_test = X[test_idx], y[test_idx]

    t0 = time.perf_counter_ns()
    rf = PureNumpyRandomForestRegressor(
        n_estimators=n_estimators,
        max_depth=max_depth,
        random_seed=random_seed,
    ).fit(X_train, y_train)
    train_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 3)

    t1 = time.perf_counter_ns()
    preds = rf.predict(X_test)
    inference_ms = round((time.perf_counter_ns() - t1) / 1_000_000.0, 3)

    mae = float(np.mean(np.abs(y_test - preds)))
    rmse = float(np.sqrt(np.mean((y_test - preds) ** 2)))
    ss_res = float(np.sum((y_test - preds) ** 2))
    ss_tot = float(np.sum((y_test - np.mean(y_test)) ** 2))
    r2 = round(1.0 - (ss_res / ss_tot), 4) if ss_tot > 1e-9 else 0.0

    # Group K-Fold CV for Random Forest
    unique_groups = sorted(set(groups))
    k = min(5, len(unique_groups))
    cv_summary: dict[str, object] = {"folds": 0}
    if k >= 3:
        rng = np.random.default_rng(random_seed)
        shuffled = [unique_groups[i] for i in rng.permutation(len(unique_groups))]
        fold_maes: list[float] = []
        for f in range(k):
            val_groups = set(shuffled[f::k])
            v_idx = np.array([i for i, g in enumerate(groups) if g in val_groups], dtype=int)
            tr_idx = np.array([i for i, g in enumerate(groups) if g not in val_groups], dtype=int)
            if len(v_idx) == 0 or len(tr_idx) == 0:
                continue
            m_cv = PureNumpyRandomForestRegressor(n_estimators=n_estimators, max_depth=max_depth, random_seed=random_seed).fit(X[tr_idx], y[tr_idx])
            p_cv = m_cv.predict(X[v_idx])
            fold_maes.append(float(np.mean(np.abs(y[v_idx] - p_cv))))
        if fold_maes:
            m_mean = float(np.mean(fold_maes))
            m_std = float(np.std(fold_maes, ddof=1)) if len(fold_maes) > 1 else 0.0
            cv_summary = {"folds": len(fold_maes), "cv_mae_mean": round(m_mean, 4), "cv_mae_std": round(m_std, 4)}

    importances = {name: round(float(val), 4) for name, val in zip(FEATURE_NAMES, rf.feature_importances_)}
    metrics = {
        "mae_ms": round(mae, 6),
        "rmse_ms": round(rmse, 6),
        "r2": r2,
        "train_ms": train_ms,
        "inference_ms": inference_ms,
    }
    limitations = (
        "Pure-NumPy Random Forest Regressor with group-split by (algorithm, operation). "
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
            "benchmark_latency_regression",
            "RandomForestRegressor (Pure-NumPy Group-Split)",
            "sqlite:bench_measurements(supported=1)",
            random_seed,
            len(X_train),
            len(X_test),
            json.dumps(metrics),
            json.dumps(importances),
            None,
            limitations,
            created_at,
        ),
    )
    db.commit()

    reg = register_and_save_json_model(
        db,
        model_payload=rf.to_dict(),
        experiment_id=exp_id,
        model_name="benchmark_latency_rf",
        model_family="RandomForestRegressor (Pure-NumPy)",
        task_name="benchmark_latency_regression",
        dataset_provenance="sqlite:bench_measurements(supported=1)",
        feature_schema_version="latency_v1",
        feature_names=FEATURE_NAMES,
        training_config={"n_estimators": n_estimators, "max_depth": max_depth, "random_seed": random_seed},
        sample_counts={"total": len(rows), "train": len(X_train), "test": len(X_test), "groups": n_groups},
        metrics=metrics,
        random_seed=random_seed,
        methodology="Group-split (75/25) by (algorithm, operation) + Group K-Fold CV",
    )

    return {
        "status": "trained",
        "experiment_id": exp_id,
        "model_id": reg["model_id"],
        "model_version": reg["version"],
        "artifact_sha256": reg["sha256"],
        "manifest_path": reg["manifest_path"],
        "task_name": "benchmark_latency_regression",
        "model_family": "RandomForestRegressor (Pure-NumPy)",
        "train_size": len(X_train),
        "test_size": len(X_test),
        "distinct_groups": n_groups,
        "metrics": metrics,
        "cv_summary": cv_summary,
        "feature_importance": importances,
        "limitations": limitations,
        "created_at": created_at,
    }


def run_isolation_forest_experiment(
    db: sqlite3.Connection,
    contamination: float = 0.1,
    random_seed: int = 42,
) -> dict[str, object]:
    """Train & evaluate PureNumpyIsolationForest for defensive benchmark telemetry anomaly detection."""
    rows = db.execute(
        """
        SELECT id, algorithm, operation, mean_ms, std_ms, ops_per_sec, peak_memory_kb,
               signature_bytes, ciphertext_bytes
        FROM bench_measurements
        WHERE supported = 1 AND mean_ms IS NOT NULL
        """
    ).fetchall()

    if len(rows) < 8:
        return {
            "status": "insufficient_data",
            "task_name": "benchmark_anomaly_detection",
            "record_count": len(rows),
            "required_minimum": 8,
            "message": "Run at least 8 supported benchmark operations before fitting Isolation Forest.",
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
        dtype=np.float64,
    )

    t0 = time.perf_counter_ns()
    iforest = PureNumpyIsolationForest(
        n_estimators=50,
        max_samples=min(256, len(X)),
        contamination=contamination,
        random_seed=random_seed,
    ).fit(X)
    train_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 3)

    scores, is_anom = iforest.predict(X)
    anomalies = []
    for i, (r, sc, flag) in enumerate(zip(rows, scores, is_anom)):
        if flag:
            anomalies.append(
                {
                    "measurement_id": r["id"],
                    "algorithm": r["algorithm"],
                    "operation": r["operation"],
                    "mean_ms": round(float(r["mean_ms"]), 4),
                    "anomaly_score": round(float(sc), 4),
                    "feature_z_contributions": iforest.explain_row(X[i], feat_names),
                }
            )
    anomalies.sort(key=lambda a: float(a["anomaly_score"]), reverse=True)

    metrics = {
        "records_evaluated": len(rows),
        "anomalies_flagged": len(anomalies),
        "contamination_setting": contamination,
        "score_threshold": round(iforest.threshold_, 4),
        "train_ms": train_ms,
    }
    limitations = (
        "Unsupervised statistical anomaly detection on benchmark telemetry. "
        "Statistical outliers (e.g., SLH-DSA slow signing) are NOT confirmed cryptographic vulnerabilities."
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
            "benchmark_anomaly_detection",
            "IsolationForest (Pure-NumPy)",
            "sqlite:bench_measurements(supported=1)",
            random_seed,
            len(X),
            0,
            json.dumps(metrics),
            json.dumps({"anomalies_top": anomalies[:10]}),
            None,
            limitations,
            created_at,
        ),
    )
    db.commit()

    reg = register_and_save_json_model(
        db,
        model_payload=iforest.to_dict(),
        experiment_id=exp_id,
        model_name="benchmark_iforest",
        model_family="IsolationForest (Pure-NumPy)",
        task_name="benchmark_anomaly_detection",
        dataset_provenance="sqlite:bench_measurements(supported=1)",
        feature_schema_version="anomaly_v1",
        feature_names=feat_names,
        training_config={"n_estimators": 50, "contamination": contamination, "random_seed": random_seed},
        sample_counts={"total": len(X), "anomalies": len(anomalies)},
        metrics=metrics,
        random_seed=random_seed,
        methodology=f"Unsupervised Isolation Forest (contamination={contamination})",
    )

    return {
        "status": "evaluated",
        "experiment_id": exp_id,
        "model_id": reg["model_id"],
        "model_version": reg["version"],
        "artifact_sha256": reg["sha256"],
        "task_name": "benchmark_anomaly_detection",
        "model_family": "IsolationForest (Pure-NumPy)",
        "metrics": metrics,
        "anomalies": anomalies[:15],
        "limitations": limitations,
        "created_at": created_at,
    }


def run_model_comparison(db: sqlite3.Connection, random_seed: int = 42) -> dict[str, object]:
    """Compare XGBoost, Random Forest, Ridge Regression, and Mean Baseline on identical group-aware splits."""
    rows = db.execute(
        "SELECT * FROM bench_measurements WHERE supported = 1 AND mean_ms IS NOT NULL"
    ).fetchall()
    if len(rows) < 12:
        return {"status": "insufficient_data", "record_count": len(rows), "required_minimum": 12, "models": []}

    X, y, groups = _extract_features_from_measurements(rows)
    n_groups = len(set(groups))
    if n_groups < 4:
        return {"status": "insufficient_data", "distinct_groups": n_groups, "models": []}

    xgb_res = run_latency_regression_experiment(db, random_seed=random_seed)
    rf_res = run_random_forest_latency_experiment(db, random_seed=random_seed)

    train_idx, test_idx = _group_split_indices(groups, 0.25, random_seed)
    X_train, y_train = X[train_idx], y[train_idx]
    X_test, y_test = X[test_idx], y[test_idx]

    # Mean Baseline
    t0 = time.perf_counter_ns()
    mean_val = float(np.mean(y_train))
    mean_preds = np.full_like(y_test, mean_val)
    mean_inf_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 4)
    mean_mae = round(float(np.mean(np.abs(y_test - mean_preds))), 6)
    mean_rmse = round(float(np.sqrt(np.mean((y_test - mean_preds) ** 2))), 6)

    # Ridge Baseline
    t1 = time.perf_counter_ns()
    ridge_preds = _ridge_fit_predict(X_train, y_train, X_test, alpha=1.0)
    ridge_inf_ms = round((time.perf_counter_ns() - t1) / 1_000_000.0, 4)
    ridge_mae = round(float(np.mean(np.abs(y_test - ridge_preds))), 6)
    ridge_rmse = round(float(np.sqrt(np.mean((y_test - ridge_preds) ** 2))), 6)
    ss_tot = float(np.sum((y_test - np.mean(y_test)) ** 2))
    ridge_r2 = round(1.0 - float(np.sum((y_test - ridge_preds) ** 2)) / ss_tot, 4) if ss_tot > 1e-9 else 0.0

    comparison_rows = [
        {
            "model_name": "XGBoost",
            "version": f"v{xgb_res['model_version']}",
            "mae_ms": xgb_res["metrics"]["mae_ms"],  # type: ignore[index]
            "rmse_ms": xgb_res["metrics"]["rmse_ms"],  # type: ignore[index]
            "r2": xgb_res["metrics"]["r2"],  # type: ignore[index]
            "cv_mae_mean": xgb_res["cv_summary"].get("cv_mae_mean"),  # type: ignore[union-attr]
            "train_ms": None,
            "inference_ms": None,
            "dataset_size": len(rows),
            "feature_importance": xgb_res["feature_importance"],
        },
        {
            "model_name": "Random Forest",
            "version": f"v{rf_res['model_version']}",
            "mae_ms": rf_res["metrics"]["mae_ms"],  # type: ignore[index]
            "rmse_ms": rf_res["metrics"]["rmse_ms"],  # type: ignore[index]
            "r2": rf_res["metrics"]["r2"],  # type: ignore[index]
            "cv_mae_mean": rf_res["cv_summary"].get("cv_mae_mean"),  # type: ignore[union-attr]
            "train_ms": rf_res["metrics"]["train_ms"],  # type: ignore[index]
            "inference_ms": rf_res["metrics"]["inference_ms"],  # type: ignore[index]
            "dataset_size": len(rows),
            "feature_importance": rf_res["feature_importance"],
        },
        {
            "model_name": "Ridge Regression",
            "version": "baseline",
            "mae_ms": ridge_mae,
            "rmse_ms": ridge_rmse,
            "r2": ridge_r2,
            "cv_mae_mean": None,
            "train_ms": ridge_inf_ms,
            "inference_ms": ridge_inf_ms,
            "dataset_size": len(rows),
            "feature_importance": None,
        },
        {
            "model_name": "Mean Baseline",
            "version": "baseline",
            "mae_ms": mean_mae,
            "rmse_ms": mean_rmse,
            "r2": 0.0,
            "cv_mae_mean": None,
            "train_ms": 0.0,
            "inference_ms": mean_inf_ms,
            "dataset_size": len(rows),
            "feature_importance": None,
        },
    ]

    return {
        "status": "compared",
        "random_seed": random_seed,
        "dataset_size": len(rows),
        "distinct_groups": n_groups,
        "train_size": len(X_train),
        "test_size": len(X_test),
        "dataset_size_warning": xgb_res.get("dataset_size_warning"),
        "models": comparison_rows,
    }
