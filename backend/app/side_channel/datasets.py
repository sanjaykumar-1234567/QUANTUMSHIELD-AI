"""LEAKLAB AI Public Side-Channel Dataset Catalog, Acquisition & Validation."""

import csv
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shutil
import sqlite3
import urllib.request
import uuid
import zipfile

import numpy as np

from app.core.config import get_settings

PUBLIC_DATASET_CATALOG: dict[str, dict[str, object]] = {
    "aes_hd_zenodo": {
        "name": "AES_HD Dataset (AISyLab / TU Delft)",
        "source": "TU Delft AISyLab via Zenodo (https://zenodo.org/records/19627220)",
        "download_url": "https://zenodo.org/records/19627220/files/aes_hd.npz?download=1",
        "license": "CC-BY-4.0",
        "format": "NPZ (.npz)",
        "exact_size_bytes": 519200506,
        "approx_size_mb": 519.2,
        "approx_size_mib": 495.15,
        "size_verified": True,
        "expected_md5": "8f88bc54c46fbb2609e1fa85c66922de",
        "traces_count": 50000,
        "samples_per_trace": 1250,
        "implementation": "Unprotected AES-128 hardware FPGA implementation (Sasebo GII)",
        "target_dir": "data/raw/aes_hd",
        "target_filename": "aes_hd.npz",
        "requires_h5py": False,
        "limitations": "AES hardware traces (519.2 MB / 519,200,506 bytes; exceeds 500 MB default cap). Results apply to AES-128 FPGA power traces only, NOT ML-KEM, ML-DSA, or SLH-DSA.",
    },
    "ches_ctf_2018": {
        "name": "CHES CTF 2018 (AISyLab Subset)",
        "source": "Riscure / TU Delft AISyLab (https://aisylabdatasets.ewi.tudelft.nl/)",
        "download_url": "https://aisylabdatasets.ewi.tudelft.nl/",
        "license": "Academic Research Use (verify upstream terms)",
        "format": "HDF5 (.h5)",
        "approx_size_mb": 450,
        "size_verified": False,
        "traces_count": 50000,
        "samples_per_trace": 2200,
        "implementation": "AES-128 first-round S-box traces (45k profiling / 5k attack)",
        "target_dir": "data/raw/ches_ctf",
        "requires_h5py": True,
        "limitations": "Approximate size (~450 MB, unverified mirror); requires h5py and manual retrieval from AISyLab.",
    },
    "ascad_v1_fixed": {
        "name": "ASCADv1 (Fixed Key)",
        "source": "ANSSI & CEA (https://github.com/ANSSI-FR/ASCAD)",
        "download_url": "https://www.data.gouv.fr/s/resources/ascad/20180530-163000/ASCAD_data.zip",
        "license": "BSD-3-Clause",
        "format": "HDF5 (.h5)",
        "approx_size_mb": 4230,
        "traces_count": 60000,
        "samples_per_trace": 700,
        "implementation": "Masked AES-128 on ATMega8515 (EM traces)",
        "target_dir": "data/raw/ascad",
        "requires_h5py": True,
        "limitations": "4.23 GB archive (~7.3 GB extracted); requires h5py and explicit user download confirmation.",
    },
    "ascad_v2": {
        "name": "ASCADv2 (Variable Key / Rescaled)",
        "source": "ANSSI & CEA (https://github.com/ANSSI-FR/ASCAD)",
        "download_url": "https://github.com/ANSSI-FR/ASCAD",
        "license": "BSD-3-Clause",
        "format": "HDF5 (.h5)",
        "approx_size_mb": 12000,
        "traces_count": 500000,
        "samples_per_trace": 15000,
        "implementation": "Protected AES-128 on STM32 (EM traces)",
        "target_dir": "data/raw/ascad",
        "requires_h5py": True,
        "limitations": "Multi-GB dataset; manual download recommended on 8 GB RAM laptops.",
    },
    "chipwhisperer_sca": {
        "name": "ChipWhisperer Public AES / Glitch Datasets",
        "source": "NewAE Technology (https://github.com/newaetech/chipwhisperer-jupyter)",
        "download_url": "https://github.com/newaetech/chipwhisperer-jupyter",
        "license": "Apache-2.0 / GPL-3.0",
        "format": "NPZ / NPY (.npz, .npy)",
        "approx_size_mb": 50,
        "traces_count": 5000,
        "samples_per_trace": 3000,
        "implementation": "Software AES-128 / ECC on STM32 / XMEGA targets",
        "target_dir": "data/raw/chipwhisperer",
        "requires_h5py": False,
        "limitations": "Tutorials use .cwp/.zarr or .npz/.npy exports; place exported .npz/.npy files in data/raw/chipwhisperer/.",
    },
    "pqc_two_birds": {
        "name": "Unified ML-DSA & ML-KEM Hardware Traces (Two Birds, One Mask)",
        "source": "Zenodo Academic Repository",
        "download_url": "https://zenodo.org/",
        "license": "CC-BY-4.0",
        "format": "HDF5 (.h5)",
        "approx_size_mb": 2500,
        "traces_count": 100000,
        "samples_per_trace": 5000,
        "implementation": "Masked hardware ML-KEM / ML-DSA implementations",
        "target_dir": "data/raw/pqc_sca",
        "requires_h5py": True,
        "limitations": "Requires manual download from Zenodo and h5py.",
    },
}


def get_dataset_catalog() -> list[dict[str, object]]:
    root = Path(__file__).resolve().parents[3]
    state_base = Path(get_settings().state_dir) / "datasets"
    out = []
    for key, spec in PUBLIC_DATASET_CATALOG.items():
        tdir = root / str(spec["target_dir"])
        sdir = state_base / key
        present_files = [
            p.name
            for d in (sdir, tdir)
            if d.exists()
            for p in d.iterdir()
            if p.is_file() and p.suffix.lower() in {".h5", ".hdf5", ".npz", ".npy", ".csv"}
        ]
        out.append({"dataset_key": key, **spec, "present_locally": len(present_files) > 0, "local_files": present_files})
    return out


def acquire_public_dataset(
    *,
    dataset_key: str,
    confirm_download: bool = False,
    allow_large_download: bool = False,
    expected_sha256: str | None = None,
) -> dict[str, object]:
    """Explicit user-confirmed dataset acquisition workflow with size & checksum guards."""
    if dataset_key not in PUBLIC_DATASET_CATALOG:
        raise ValueError(f"Unknown dataset_key '{dataset_key}'.")

    spec = PUBLIC_DATASET_CATALOG[dataset_key]
    # Persist acquired datasets inside state_dir so Docker volume quantumshield-data preserves them
    state_target = Path(get_settings().state_dir) / "datasets" / dataset_key
    state_target.mkdir(parents=True, exist_ok=True)
    root = Path(__file__).resolve().parents[3]
    repo_target = root / str(spec["target_dir"])
    local_files = [
        str(p)
        for d in (state_target, repo_target)
        if d.exists()
        for p in d.iterdir()
        if p.is_file() and p.suffix.lower() in {".h5", ".hdf5", ".npz", ".npy"}
    ]

    if local_files:
        existing_path = Path(local_files[0])
        expected_bytes = spec.get("exact_size_bytes")
        expected_md5 = spec.get("expected_md5")
        if expected_bytes and existing_path.stat().st_size == int(expected_bytes):
            md5_ok = True
            if expected_md5:
                h_md5 = hashlib.md5()
                with existing_path.open("rb") as fh:
                    while True:
                        blk = fh.read(1024 * 1024)
                        if not blk:
                            break
                        h_md5.update(blk)
                md5_ok = h_md5.hexdigest().lower() == str(expected_md5).lower()
            if md5_ok:
                return {
                    "dataset_key": dataset_key,
                    "status": "already_present",
                    "local_files": local_files,
                    "size_bytes": existing_path.stat().st_size,
                    "license": spec["license"],
                    "source": spec["source"],
                }
        elif not expected_bytes:
            return {
                "dataset_key": dataset_key,
                "status": "already_present",
                "local_files": local_files,
                "license": spec["license"],
                "source": spec["source"],
            }

    target_dir = state_target

    if not confirm_download:
        exceeds = float(spec["approx_size_mb"]) > 500.0
        return {
            "dataset_key": dataset_key,
            "status": "confirmation_required",
            "approx_size_mb": spec["approx_size_mb"],
            "exact_size_bytes": spec.get("exact_size_bytes"),
            "exceeds_limit": exceeds,
            "limit_mb": 500.0,
            "download_url": spec["download_url"],
            "license": spec["license"],
            "message": (
                f"Dataset '{dataset_key}' ({spec['approx_size_mb']} MB) exceeds the 500 MB safety limit and requires explicit one-time approval."
                if exceeds
                else "Set confirm_download=true to initiate explicit download; multi-GB archives are never auto-downloaded."
            ),
        }

    url = str(spec["download_url"])
    if not (url.endswith((".zip", ".npz", ".npy", ".h5", ".hdf5")) or url.endswith("/content") or "?download=1" in url):
        return {
            "dataset_key": dataset_key,
            "status": "manual_download_required",
            "download_url": url,
            "target_dir": str(target_dir),
            "license": spec["license"],
            "message": "Upstream repository requires manual archive/export selection; place .npz/.npy/.h5 into target_dir and register.",
        }

    if float(spec["approx_size_mb"]) > 500.0:
        if dataset_key != "aes_hd_zenodo":
            return {
                "dataset_key": dataset_key,
                "status": "blocked_large_archive",
                "approx_size_mb": spec["approx_size_mb"],
                "download_url": url,
                "message": "Global 500 MB safety cap is active; large-download exception is restricted to explicitly authorized AES_HD only.",
            }
        if not allow_large_download:
            return {
                "dataset_key": dataset_key,
                "status": "confirmation_required",
                "approx_size_mb": spec["approx_size_mb"],
                "exact_size_bytes": spec.get("exact_size_bytes"),
                "exceeds_limit": True,
                "limit_mb": 500.0,
                "download_url": url,
                "license": spec["license"],
                "message": (
                    f"Dataset '{dataset_key}' ({spec['approx_size_mb']} MB) exceeds the 500 MB safety limit "
                    "and requires a separate explicit user decision (allow_large_download=true)."
                ),
            }

    # Verify remote Content-Length via HEAD before streaming
    expected_bytes = spec.get("exact_size_bytes")
    if expected_bytes is not None:
        head_req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "QUANTUMSHIELD-Research/5.11"})
        try:
            with urllib.request.urlopen(head_req, timeout=30) as head_resp:
                remote_len = head_resp.headers.get("Content-Length")
                if remote_len is not None and int(remote_len) != int(expected_bytes):
                    return {
                        "dataset_key": dataset_key,
                        "status": "failed_remote_size_mismatch",
                        "expected_bytes": int(expected_bytes),
                        "remote_bytes": int(remote_len),
                    }
        except Exception as exc:
            return {
                "dataset_key": dataset_key,
                "status": "failed_remote_head_check",
                "error": str(exc),
            }

    free_mb = shutil.disk_usage(target_dir).free / (1024 * 1024)
    needed_mb = float(spec["approx_size_mb"]) * 2.0
    if free_mb < needed_mb:
        return {
            "dataset_key": dataset_key,
            "status": "insufficient_disk_space",
            "free_mb": round(free_mb, 1),
            "required_mb": round(needed_mb, 1),
            "message": "Insufficient disk space for safe download and validation.",
        }

    dest_name = str(spec.get("target_filename") or Path(url).name)
    dest = target_dir / dest_name
    part_dest = target_dir / f"{dest_name}.part"
    md5_hash = hashlib.md5()
    sha256_hash = hashlib.sha256()

    try:
        req = urllib.request.Request(url, headers={"User-Agent": "QUANTUMSHIELD-Research/5.11"})
        with urllib.request.urlopen(req, timeout=120) as resp, part_dest.open("wb") as out_f:
            while True:
                chunk = resp.read(1024 * 1024)
                if not chunk:
                    break
                out_f.write(chunk)
                md5_hash.update(chunk)
                sha256_hash.update(chunk)
        part_dest.replace(dest)
    except Exception as exc:
        part_dest.unlink(missing_ok=True)
        return {
            "dataset_key": dataset_key,
            "status": "download_failed",
            "download_url": url,
            "error": str(exc),
        }

    actual_bytes = part_dest.stat().st_size if part_dest.exists() else dest.stat().st_size
    if expected_bytes is not None and actual_bytes != int(expected_bytes):
        dest.unlink(missing_ok=True)
        return {
            "dataset_key": dataset_key,
            "status": "failed_size_verification",
            "expected_bytes": int(expected_bytes),
            "downloaded_bytes": actual_bytes,
        }

    actual_md5 = md5_hash.hexdigest()
    actual_sha = sha256_hash.hexdigest()
    expected_md5 = spec.get("expected_md5")
    if expected_md5 and actual_md5.lower() != str(expected_md5).lower():
        dest.unlink(missing_ok=True)
        return {
            "dataset_key": dataset_key,
            "status": "failed_md5_verification",
            "expected_md5": str(expected_md5),
            "actual_md5": actual_md5,
        }
    if expected_sha256 and actual_sha.lower() != expected_sha256.lower():
        dest.unlink(missing_ok=True)
        return {
            "dataset_key": dataset_key,
            "status": "failed_sha256_verification",
            "expected_sha256": expected_sha256,
            "actual_sha256": actual_sha,
        }

    if dest.suffix.lower() == ".zip":
        with zipfile.ZipFile(dest, "r") as zf:
            for member in zf.namelist():
                if ".." in Path(member).parts or Path(member).is_absolute():
                    raise ValueError(f"Unsafe archive member path '{member}'.")
            zf.extractall(target_dir)

    return {
        "dataset_key": dataset_key,
        "status": "acquired",
        "path": str(dest),
        "size_bytes": dest.stat().st_size,
        "size_mb": round(dest.stat().st_size / 1_000_000.0, 2),
        "md5": actual_md5,
        "sha256": actual_sha,
        "license": spec["license"],
    }


def load_traces_and_metadata(
    file_path: Path,
    *,
    max_traces: int = 2000,
    max_samples: int = 1000,
) -> dict[str, object]:
    """Memory-aware loader for .npz, .npy, .h5/.hdf5, and .csv with NaN/Inf/duplicate reporting."""
    if not file_path.exists() or not file_path.is_file():
        raise FileNotFoundError(f"Trace file not found: {file_path}")

    suffix = file_path.suffix.lower()
    labels: np.ndarray | None = None
    groups: np.ndarray | None = None
    fmt = suffix.lstrip(".")

    if suffix == ".npz":
        data = np.load(file_path, allow_pickle=False)
        if "traces" not in data:
            raise ValueError("NPZ archive must contain a 'traces' array.")
        traces = np.array(data["traces"][:max_traces, :max_samples], dtype=np.float32)
        if "labels" in data:
            labels = np.array(data["labels"][:max_traces])
        elif "data" in data:
            arr_d = np.array(data["data"][:max_traces])
            labels = (arr_d[:, 0].astype(np.uint8) & 1) if arr_d.ndim == 2 else (arr_d.astype(np.uint8) & 1)
        elif "ciphertext" in data:
            arr_c = np.array(data["ciphertext"][:max_traces])
            labels = (arr_c[:, 0].astype(np.uint8) & 1) if arr_c.ndim == 2 else (arr_c.astype(np.uint8) & 1)
        if "groups" in data:
            groups = np.array(data["groups"][:max_traces])
    elif suffix == ".npy":
        arr = np.load(file_path, allow_pickle=False)
        if arr.ndim != 2:
            raise ValueError(f"NPY traces must be 2D (traces x samples), got shape {arr.shape}.")
        traces = np.array(arr[:max_traces, :max_samples], dtype=np.float32)
    elif suffix in {".h5", ".hdf5"}:
        try:
            import h5py  # type: ignore
        except ImportError as exc:
            raise RuntimeError("h5py is not installed; install h5py to load HDF5 files.") from exc
        with h5py.File(file_path, "r") as f:
            if "Profiling_traces" in f and "traces" in f["Profiling_traces"]:
                traces = np.array(f["Profiling_traces"]["traces"][:max_traces, :max_samples], dtype=np.float32)
                if "labels" in f["Profiling_traces"]:
                    labels = np.array(f["Profiling_traces"]["labels"][:max_traces])
            elif "traces" in f:
                traces = np.array(f["traces"][:max_traces, :max_samples], dtype=np.float32)
                if "labels" in f:
                    labels = np.array(f["labels"][:max_traces])
                if "groups" in f:
                    groups = np.array(f["groups"][:max_traces])
            else:
                raise ValueError(f"Unrecognized HDF5 layout in {file_path.name}.")
    elif suffix == ".csv":
        rows_list: list[list[float]] = []
        lbl_list: list[int] = []
        with file_path.open("r", encoding="utf-8", newline="") as fh:
            reader = csv.DictReader(fh)
            if not reader.fieldnames:
                raise ValueError("Empty CSV file.")
            sample_cols = [c for c in reader.fieldnames if c not in {"label", "group"}]
            for idx, row in enumerate(reader):
                if idx >= max_traces:
                    break
                rows_list.append([float(row[c]) for c in sample_cols[:max_samples]])
                if "label" in row and row["label"] != "":
                    lbl_list.append(int(float(row["label"])))
        traces = np.array(rows_list, dtype=np.float32)
        labels = np.array(lbl_list) if len(lbl_list) == len(rows_list) else None
    else:
        raise ValueError(f"Unsupported trace format '{suffix}'. Supported: .npz, .npy, .h5, .hdf5, .csv.")

    if traces.ndim != 2 or traces.shape[0] == 0 or traces.shape[1] == 0:
        raise ValueError(f"Invalid trace matrix shape {traces.shape}.")
    if labels is not None and len(labels) != traces.shape[0]:
        raise ValueError(f"Label count ({len(labels)}) does not match trace count ({traces.shape[0]}).")

    nan_count = int(np.isnan(traces).sum())
    inf_count = int(np.isinf(traces).sum())
    if nan_count > 0 or inf_count > 0:
        traces = np.nan_to_num(traces, nan=0.0, posinf=0.0, neginf=0.0)

    # Duplicate trace detection (rounded hash of rows)
    unique_rows = len({row.tobytes() for row in traces})
    duplicate_count = int(traces.shape[0] - unique_rows)

    label_dist = (
        {str(k): int(v) for k, v in zip(*np.unique(labels, return_counts=True))}
        if labels is not None
        else {}
    )

    return {
        "traces": traces,
        "labels": labels,
        "groups": groups,
        "format": fmt,
        "trace_count": int(traces.shape[0]),
        "sample_count": int(traces.shape[1]),
        "nan_replaced_count": nan_count,
        "inf_replaced_count": inf_count,
        "duplicate_trace_count": duplicate_count,
        "label_distribution": label_dist,
        "has_group_metadata": groups is not None,
    }


def register_dataset(
    db: sqlite3.Connection,
    *,
    file_path_str: str,
    name: str | None = None,
    provenance: str = "local_user_import",
    license_name: str = "Verify upstream dataset license",
    max_traces: int = 2000,
    max_samples: int = 1000,
) -> dict[str, object]:
    """Validate and register a trace dataset in SQLite without loading entire huge files."""
    path = Path(file_path_str).resolve()
    loaded = load_traces_and_metadata(path, max_traces=max_traces, max_samples=max_samples)
    traces: np.ndarray = loaded["traces"]  # type: ignore[assignment]
    dataset_id = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()

    summary = {
        "nan_replaced_count": loaded["nan_replaced_count"],
        "inf_replaced_count": loaded["inf_replaced_count"],
        "duplicate_trace_count": loaded["duplicate_trace_count"],
        "label_distribution": loaded["label_distribution"],
        "has_group_metadata": loaded["has_group_metadata"],
        "mean_trace_preview": [round(float(x), 4) for x in np.mean(traces, axis=0)[:120]],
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
            name or path.name,
            str(path),
            loaded["format"],
            loaded["trace_count"],
            loaded["sample_count"],
            provenance,
            license_name,
            "validated",
            json.dumps(summary),
            now_iso,
        ),
    )
    db.commit()
    return {
        "dataset_id": dataset_id,
        "name": name or path.name,
        "source_path": str(path),
        "format": loaded["format"],
        "trace_count": loaded["trace_count"],
        "trace_length": loaded["sample_count"],
        "provenance": provenance,
        "license": license_name,
        "status": "validated",
        "summary": summary,
        "created_at": now_iso,
    }


def create_working_subset(
    db: sqlite3.Connection,
    *,
    dataset_id: str,
    subset_traces: int = 2000,
    random_seed: int = 42,
) -> dict[str, object]:
    """Create a reproducible bounded working subset (.npz) preserving original and subset checksums."""
    row = db.execute("SELECT * FROM side_channel_datasets WHERE dataset_id = ?", (dataset_id,)).fetchone()
    if row is None:
        raise ValueError(f"Dataset '{dataset_id}' not found.")
    src_path = Path(row["source_path"])
    if not src_path.exists():
        raise FileNotFoundError(f"Original dataset file missing: {src_path}")

    orig_sha = hashlib.sha256(src_path.read_bytes()).hexdigest()
    loaded = load_traces_and_metadata(src_path, max_traces=max(subset_traces * 2, 5000), max_samples=2000)
    traces: np.ndarray = loaded["traces"]  # type: ignore[assignment]
    labels: np.ndarray | None = loaded["labels"]  # type: ignore[assignment]

    rng = np.random.default_rng(random_seed)
    n_take = min(subset_traces, len(traces))
    idx = np.sort(rng.choice(len(traces), size=n_take, replace=False))
    sub_traces = traces[idx]
    sub_labels = labels[idx] if labels is not None else None

    out_dir = Path(__file__).resolve().parents[3] / "data" / "processed"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"subset_{dataset_id[:8]}_{n_take}_seed{random_seed}.npz"
    if sub_labels is not None:
        np.savez(out_path, traces=sub_traces, labels=sub_labels)
    else:
        np.savez(out_path, traces=sub_traces)
    sub_sha = hashlib.sha256(out_path.read_bytes()).hexdigest()

    prefix = "synthetic_subset_of" if "synthetic" in str(row["provenance"]).lower() else "subset_of"
    reg = register_dataset(
        db,
        file_path_str=str(out_path),
        name=f"subset({row['name']}, n={n_take}, seed={random_seed})",
        provenance=f"{prefix}:{dataset_id}|orig_sha256:{orig_sha[:16]}",
        license_name=row["license"],
        max_traces=n_take,
        max_samples=sub_traces.shape[1],
    )
    return {
        **reg,
        "original_dataset_id": dataset_id,
        "original_sha256": orig_sha,
        "subset_sha256": sub_sha,
        "random_seed": random_seed,
        "selection_procedure": f"Uniform random sample without replacement (seed={random_seed}), sorted chronologically.",
    }
