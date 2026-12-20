"""LEAKLAB AI Signal Preprocessing & Statistical Leakage Analysis (TVLA, SNR, NICV)."""

from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import uuid

import numpy as np

from app.side_channel.datasets import load_traces_and_metadata


def preprocess_traces(
    traces: np.ndarray,
    *,
    window_start: int = 0,
    window_end: int | None = None,
    downsample_step: int = 1,
    center_mean: bool = False,
    standardize: bool = True,
    fit_mean: np.ndarray | None = None,
    fit_std: np.ndarray | None = None,
) -> tuple[np.ndarray, dict[str, object]]:
    """Apply documented deterministic preprocessing; supports train-only fit statistics."""
    end_idx = window_end if window_end is not None and window_end > window_start else traces.shape[1]
    sliced = traces[:, window_start:end_idx:max(1, downsample_step)].astype(np.float32)

    if center_mean:
        sliced = sliced - np.mean(sliced, axis=1, keepdims=True)

    used_mean = fit_mean if fit_mean is not None else np.mean(sliced, axis=0)
    used_std = fit_std if fit_std is not None else (np.std(sliced, axis=0) + 1e-6)
    out = (sliced - used_mean) / used_std if standardize else sliced

    return out, {
        "window_start": window_start,
        "window_end": end_idx,
        "downsample_step": max(1, downsample_step),
        "center_mean": center_mean,
        "standardize": standardize,
        "output_shape": list(out.shape),
        "fit_mean": used_mean,
        "fit_std": used_std,
    }


def _detect_regions(mask: np.ndarray) -> list[dict[str, int]]:
    regions: list[dict[str, int]] = []
    in_reg = False
    start = 0
    for idx, flag in enumerate(mask):
        if flag and not in_reg:
            in_reg = True
            start = idx
        elif not flag and in_reg:
            in_reg = False
            regions.append({"start_sample": start, "end_sample": idx - 1, "length": idx - start})
    if in_reg:
        regions.append({"start_sample": start, "end_sample": len(mask) - 1, "length": len(mask) - start})
    return regions[:25]


def run_statistical_analysis(
    db: sqlite3.Connection,
    *,
    dataset_id: str,
    method: str = "tvla",
    threshold: float = 4.5,
    max_traces: int = 2000,
    max_samples: int = 1000,
    window_start: int = 0,
    window_end: int | None = None,
    downsample_step: int = 1,
    center_mean: bool = False,
    standardize: bool = True,
) -> dict[str, object]:
    """Run Welch TVLA, SNR, or NICV on a registered side-channel dataset."""
    if method not in {"tvla", "snr", "nicv"}:
        raise ValueError(f"Unsupported statistical method '{method}'.")

    ds = db.execute("SELECT * FROM side_channel_datasets WHERE dataset_id = ?", (dataset_id,)).fetchone()
    if ds is None:
        raise ValueError(f"Dataset '{dataset_id}' not found.")

    loaded = load_traces_and_metadata(Path(ds["source_path"]), max_traces=max_traces, max_samples=max_samples)
    traces: np.ndarray = loaded["traces"]  # type: ignore[assignment]
    labels: np.ndarray | None = loaded["labels"]  # type: ignore[assignment]

    proc, prep_meta = preprocess_traces(
        traces,
        window_start=window_start,
        window_end=window_end,
        downsample_step=downsample_step,
        center_mean=center_mean,
        standardize=standardize,
    )

    warnings: list[str] = []
    if proc.shape[0] < 10:
        warnings.append("Low trace count (< 10); statistical estimates have high variance.")

    if method == "tvla":
        if labels is not None and len(np.unique(labels)) >= 2:
            first_cls = np.unique(labels)[0]
            g0 = proc[labels == first_cls]
            g1 = proc[labels != first_cls]
            mode = "fixed_vs_random_label_groups"
        else:
            g0 = proc[0::2]
            g1 = proc[1::2]
            mode = "split_half_sanity_check"
            warnings.append("No >=2 label classes available; running even/odd split-half check instead of fixed-vs-random.")

        if len(g0) < 2 or len(g1) < 2:
            raise ValueError("TVLA requires at least 2 traces per group.")

        m0, m1 = np.mean(g0, axis=0), np.mean(g1, axis=0)
        v0, v1 = np.var(g0, axis=0, ddof=1) + 1e-8, np.var(g1, axis=0, ddof=1) + 1e-8
        scores = (m0 - m1) / np.sqrt(v0 / len(g0) + v1 / len(g1))
        abs_scores = np.abs(scores)
        max_score = float(np.max(abs_scores))
        crossings = abs_scores > threshold
        regions = _detect_regions(crossings)
        extra = {
            "mode": mode,
            "group_0_count": int(len(g0)),
            "group_1_count": int(len(g1)),
            "mean_group_0_preview": [round(float(x), 4) for x in m0[:150]],
            "mean_group_1_preview": [round(float(x), 4) for x in m1[:150]],
            "diff_of_means_preview": [round(float(x), 4) for x in (m0 - m1)[:150]],
            "score_preview": [round(float(x), 4) for x in scores[:150]],
            "detected_regions": regions,
        }
    else:
        if labels is None or len(np.unique(labels)) < 2:
            raise ValueError(f"{method.upper()} requires at least 2 distinct label classes.")
        classes = np.unique(labels)
        total_var = np.var(proc, axis=0) + 1e-8
        class_means = []
        class_vars = []
        class_weights = []
        for c in classes:
            sub = proc[labels == c]
            class_means.append(np.mean(sub, axis=0))
            class_vars.append(np.var(sub, axis=0) if len(sub) > 1 else np.zeros(proc.shape[1], dtype=np.float32))
            class_weights.append(len(sub) / len(proc))

        overall_mean = np.mean(proc, axis=0)
        var_of_means = np.sum(
            [w * ((m - overall_mean) ** 2) for w, m in zip(class_weights, class_means)],
            axis=0,
        )
        if method == "snr":
            mean_of_vars = np.sum([w * v for w, v in zip(class_weights, class_vars)], axis=0) + 1e-8
            scores = var_of_means / mean_of_vars
        else:  # nicv
            scores = np.clip(var_of_means / total_var, 0.0, 1.0)

        max_score = float(np.max(scores))
        eff_thresh = threshold if method == "tvla" else float(np.mean(scores) + 2.0 * np.std(scores))
        crossings = scores > eff_thresh
        regions = _detect_regions(crossings)
        extra = {
            "mode": f"{method}_per_sample",
            "class_count": int(len(classes)),
            "effective_threshold": round(eff_thresh, 4),
            "score_preview": [round(float(x), 4) for x in scores[:150]],
            "detected_regions": regions,
        }

    top_peaks = np.argsort(np.abs(scores))[::-1][:10].tolist()
    leakage_points = int(np.sum(crossings))
    analysis_id = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()
    summary = {
        **extra,
        "top_peak_indices": [int(i) for i in top_peaks],
        "warnings": warnings,
        "preprocessing": {k: v for k, v in prep_meta.items() if k not in {"fit_mean", "fit_std"}},
        "disclaimer": "Statistical threshold crossings indicate correlation/distributional differences, not proof of a practical key-recovery exploit.",
    }

    db.execute(
        """
        INSERT INTO leaklab_statistical_analyses (
            analysis_id, dataset_id, method, threshold, max_score,
            leakage_points_count, sample_count, summary_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            analysis_id,
            dataset_id,
            method,
            threshold if method == "tvla" else extra["effective_threshold"],
            round(max_score, 4),
            leakage_points,
            int(proc.shape[1]),
            json.dumps(summary),
            now_iso,
        ),
    )
    db.commit()

    return {
        "analysis_id": analysis_id,
        "dataset_id": dataset_id,
        "method": method,
        "trace_count": int(proc.shape[0]),
        "sample_count": int(proc.shape[1]),
        "threshold": threshold if method == "tvla" else extra["effective_threshold"],
        "max_score": round(max_score, 4),
        "leakage_points_count": leakage_points,
        "summary": summary,
        "created_at": now_iso,
    }
