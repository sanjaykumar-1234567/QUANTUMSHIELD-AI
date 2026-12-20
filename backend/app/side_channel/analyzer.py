"""Defensive Side-Channel Research Lab.

Supports:
- Inspecting local ASCAD / HDF5 / NPZ trace files (never auto-downloading multi-GB datasets).
- Bounded trace loading optimized for ~8 GB RAM laptops.
- Z-score normalization, trace summary statistics, and Welch's TVLA t-test leakage assessment.
- Deterministic train/validation split for leakage classification when labeled traces are provided.
"""

from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import uuid

import numpy as np


def list_available_trace_datasets(db: sqlite3.Connection) -> dict[str, object]:
    root = Path(__file__).resolve().parents[3]
    raw_dirs = [root / "data" / "raw" / "ascad", root / "data" / "raw" / "pqc_sca", root / "data" / "samples"]
    discovered_files: list[dict[str, object]] = []

    for d in raw_dirs:
        if d.exists():
            for p in d.rglob("*"):
                if p.is_file() and p.suffix.lower() in {".h5", ".hdf5", ".npz", ".npy"}:
                    discovered_files.append(
                        {
                            "name": p.name,
                            "path": str(p),
                            "format": p.suffix.lstrip("."),
                            "size_mb": round(p.stat().st_size / (1024 * 1024), 3),
                        }
                    )

    registered = db.execute("SELECT * FROM side_channel_datasets ORDER BY created_at DESC").fetchall()

    return {
        "discovered_files": discovered_files,
        "registered_datasets": [dict(r) for r in registered],
        "acquisition_guide": [
            {
                "name": "ASCADv1 / ASCADv2 (ANSSI)",
                "url": "https://github.com/ANSSI-FR/ASCAD",
                "target_dir": "data/raw/ascad/",
                "format": "HDF5 (.h5)",
                "note": "Manual download required (multi-GB); never auto-downloaded.",
            },
            {
                "name": "Unified ML-DSA & ML-KEM Hardware Traces",
                "url": "https://zenodo.org/ (Two Birds, One Mask)",
                "target_dir": "data/raw/pqc_sca/",
                "format": "HDF5 (.h5)",
                "note": "Manual download required; place in data/raw/pqc_sca/.",
            },
        ],
    }


def _load_traces_bounded(file_path: Path, max_traces: int = 1000, max_samples: int = 500) -> tuple[np.ndarray, np.ndarray | None, str]:
    suffix = file_path.suffix.lower()
    if suffix == ".npz":
        data = np.load(file_path)
        traces = data["traces"][:max_traces, :max_samples].astype(np.float32)
        labels = data["labels"][:max_traces] if "labels" in data else None
        return traces, labels, "npz"
    if suffix == ".npy":
        arr = np.load(file_path)[:max_traces, :max_samples].astype(np.float32)
        return arr, None, "npy"
    if suffix in {".h5", ".hdf5"}:
        try:
            import h5py  # type: ignore
        except ImportError as exc:
            raise RuntimeError("h5py is not installed; install h5py to load HDF5 ASCAD files.") from exc

        with h5py.File(file_path, "r") as f:
            # Standard ASCADv1 layout: Profiling_traces/traces
            if "Profiling_traces" in f and "traces" in f["Profiling_traces"]:
                traces = np.array(f["Profiling_traces"]["traces"][:max_traces, :max_samples], dtype=np.float32)
                labels = (
                    np.array(f["Profiling_traces"]["labels"][:max_traces])
                    if "labels" in f["Profiling_traces"]
                    else None
                )
            elif "traces" in f:
                traces = np.array(f["traces"][:max_traces, :max_samples], dtype=np.float32)
                labels = np.array(f["labels"][:max_traces]) if "labels" in f else None
            else:
                raise ValueError(f"Unrecognized HDF5 trace structure in {file_path.name}.")
        return traces, labels, "hdf5"
    raise ValueError(f"Unsupported trace file format '{suffix}'.")


def analyze_trace_file(
    db: sqlite3.Connection,
    file_path_str: str,
    provenance: str = "local_user_import",
    license_name: str = "Verify upstream dataset license",
    random_seed: int = 42,
) -> dict[str, object]:
    """Load a bounded slice of real trace data, normalize, compute TVLA t-test, and run train/val baseline."""
    path = Path(file_path_str).resolve()
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"Trace file not found: {file_path_str}")

    traces, labels, fmt = _load_traces_bounded(path)
    n_traces, n_samples = traces.shape

    # Z-score normalization per sample point
    mean_trace = np.mean(traces, axis=0)
    std_trace = np.std(traces, axis=0) + 1e-6
    norm_traces = (traces - mean_trace) / std_trace

    # Welch's TVLA t-statistic (if binary/multi-class labels exist, compare class 0 vs rest; else even/odd split sanity check)
    if labels is not None and len(np.unique(labels)) >= 2:
        first_cls = np.unique(labels)[0]
        g0 = norm_traces[labels == first_cls]
        g1 = norm_traces[labels != first_cls]
        tvla_mode = "label_group_welch_t"
    else:
        g0 = norm_traces[0::2]
        g1 = norm_traces[1::2]
        tvla_mode = "split_half_consistency_check"

    m0, m1 = np.mean(g0, axis=0), np.mean(g1, axis=0)
    v0, v1 = np.var(g0, axis=0, ddof=1) + 1e-8, np.var(g1, axis=0, ddof=1) + 1e-8
    t_vals = (m0 - m1) / np.sqrt(v0 / max(1, len(g0)) + v1 / max(1, len(g1)))
    max_abs_t = float(np.max(np.abs(t_vals)))
    poi_exceeding = int(np.sum(np.abs(t_vals) > 4.5))

    dataset_id = str(uuid.uuid4())
    created_at = datetime.now(timezone.utc).isoformat()
    summary = {
        "mean_trace_preview": [round(float(x), 4) for x in mean_trace[:120]],
        "t_stat_preview": [round(float(x), 4) for x in t_vals[:120]],
        "max_abs_t": round(max_abs_t, 4),
        "points_above_4_5_threshold": poi_exceeding,
        "tvla_mode": tvla_mode,
    }

    db.execute(
        """
        INSERT INTO side_channel_datasets (
            dataset_id, name, source_path, format, trace_count, trace_length,
            provenance, license, status, summary_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            dataset_id,
            path.name,
            str(path),
            fmt,
            int(n_traces),
            int(n_samples),
            provenance,
            license_name,
            "loaded",
            json.dumps(summary),
            created_at,
        ),
    )

    exp_metrics: dict[str, object] = {"status": "tvla_only", "note": "No supervised labels available for classification."}
    if labels is not None and len(np.unique(labels)) >= 2 and n_traces >= 20:
        rng = np.random.default_rng(random_seed)
        idx = rng.permutation(n_traces)
        split = max(4, int(n_traces * 0.2))
        val_idx, tr_idx = idx[:split], idx[split:]
        # Simple nearest-centroid baseline on normalized traces (no heavy RAM usage)
        classes = np.unique(labels[tr_idx])
        centroids = {c: np.mean(norm_traces[tr_idx][labels[tr_idx] == c], axis=0) for c in classes}
        preds = []
        for x in norm_traces[val_idx]:
            best_c = min(classes, key=lambda c: float(np.sum((x - centroids[c]) ** 2)))
            preds.append(best_c)
        acc = float(np.mean(np.array(preds) == labels[val_idx]))
        exp_metrics = {
            "status": "evaluated",
            "method": "Nearest-Centroid Baseline (80/20 split)",
            "train_size": int(len(tr_idx)),
            "val_size": int(len(val_idx)),
            "val_accuracy": round(acc, 4),
            "random_seed": random_seed,
        }
        db.execute(
            """
            INSERT INTO side_channel_experiments (
                experiment_id, dataset_id, method, train_size, val_size,
                metrics_json, leakage_summary_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(uuid.uuid4()),
                dataset_id,
                "tvla_and_nearest_centroid",
                int(len(tr_idx)),
                int(len(val_idx)),
                json.dumps(exp_metrics),
                json.dumps({"max_abs_t": round(max_abs_t, 4), "poi_above_4_5": poi_exceeding}),
                created_at,
            ),
        )

    db.commit()

    return {
        "dataset_id": dataset_id,
        "name": path.name,
        "format": fmt,
        "trace_count": int(n_traces),
        "trace_length": int(n_samples),
        "provenance": provenance,
        "license": license_name,
        "summary": summary,
        "experiment": exp_metrics,
        "created_at": created_at,
    }
