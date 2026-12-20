"""Persistent AI Model Registry, .ubj serialization, checksum validation, and experiment manifests."""

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import platform
import sqlite3
import uuid

import numpy as np
import xgboost as xgb

from app.core.config import get_settings


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def register_and_save_xgboost_model(
    db: sqlite3.Connection,
    *,
    booster: xgb.Booster,
    experiment_id: str,
    model_name: str,
    model_family: str,
    task_name: str,
    dataset_provenance: str,
    feature_schema_version: str,
    feature_names: list[str],
    training_config: dict[str, object],
    sample_counts: dict[str, int],
    metrics: dict[str, object],
    random_seed: int,
    methodology: str,
) -> dict[str, object]:
    """Serialize an XGBoost Booster to .ubj, write JSON sidecar & manifest, and register in SQLite."""
    settings = get_settings()
    model_dir = settings.resolved_model_dir
    manifest_dir = settings.resolved_manifest_dir
    created_at = datetime.now(timezone.utc).isoformat()

    row = db.execute(
        "SELECT COALESCE(MAX(version), 0) FROM ai_models WHERE model_name = ?",
        (model_name,),
    ).fetchone()
    next_version = int(row[0]) + 1

    model_id = str(uuid.uuid4())
    stem = f"{model_name}_v{next_version}_{model_id[:8]}"
    ubj_path = model_dir / f"{stem}.ubj"
    meta_path = model_dir / f"{stem}.meta.json"
    manifest_path = manifest_dir / f"exp_{experiment_id[:8]}_v{next_version}.manifest.json"

    # Never overwrite an existing model version
    if ubj_path.exists() or meta_path.exists():
        raise FileExistsError(f"Refusing to overwrite existing model artifact: {ubj_path}")

    booster.save_model(str(ubj_path))
    checksum = _sha256_file(ubj_path)

    sidecar = {
        "model_id": model_id,
        "model_name": model_name,
        "model_family": model_family,
        "version": next_version,
        "task_name": task_name,
        "created_at": created_at,
        "dataset_provenance": dataset_provenance,
        "feature_schema_version": feature_schema_version,
        "feature_names": feature_names,
        "training_config": training_config,
        "metrics": metrics,
        "sha256": checksum,
        "artifact_path": str(ubj_path),
    }
    meta_path.write_text(json.dumps(sidecar, indent=2), encoding="utf-8")

    manifest = {
        "experiment_id": experiment_id,
        "model_id": model_id,
        "model_name": model_name,
        "model_family": model_family,
        "version": next_version,
        "dataset_provenance": dataset_provenance,
        "sample_counts": sample_counts,
        "feature_schema_version": feature_schema_version,
        "feature_names": feature_names,
        "random_seed": random_seed,
        "methodology": methodology,
        "metrics": metrics,
        "software_versions": {
            "python": platform.python_version(),
            "xgboost": xgb.__version__,
            "numpy": np.__version__,
        },
        "artifact_sha256": checksum,
        "created_at": created_at,
    }
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    # Mark prior active versions of the same model_name as deprecated
    db.execute(
        "UPDATE ai_models SET status = 'deprecated' WHERE model_name = ? AND status = 'active'",
        (model_name,),
    )
    db.execute(
        """
        INSERT INTO ai_models (
            model_id, model_name, model_family, task_name, version, status,
            training_status, dataset_provenance, feature_schema_version,
            feature_names_json, metrics_json, artifact_path, metadata_path,
            manifest_path, sha256, created_at
        ) VALUES (?, ?, ?, ?, ?, 'active', 'trained', ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            model_id,
            model_name,
            model_family,
            task_name,
            next_version,
            dataset_provenance,
            feature_schema_version,
            json.dumps(feature_names),
            json.dumps(metrics),
            str(ubj_path),
            str(meta_path),
            str(manifest_path),
            checksum,
            created_at,
        ),
    )
    db.commit()

    return {
        "model_id": model_id,
        "model_name": model_name,
        "version": next_version,
        "artifact_path": str(ubj_path),
        "metadata_path": str(meta_path),
        "manifest_path": str(manifest_path),
        "sha256": checksum,
    }


def register_and_save_json_model(
    db: sqlite3.Connection,
    *,
    model_payload: dict[str, object],
    experiment_id: str,
    model_name: str,
    model_family: str,
    task_name: str,
    dataset_provenance: str,
    feature_schema_version: str,
    feature_names: list[str],
    training_config: dict[str, object],
    sample_counts: dict[str, int],
    metrics: dict[str, object],
    random_seed: int,
    methodology: str,
) -> dict[str, object]:
    """Serialize a JSON-native model (Random Forest / Isolation Forest) with sidecar, manifest & SHA-256."""
    settings = get_settings()
    model_dir = settings.resolved_model_dir
    manifest_dir = settings.resolved_manifest_dir
    created_at = datetime.now(timezone.utc).isoformat()

    row = db.execute(
        "SELECT COALESCE(MAX(version), 0) FROM ai_models WHERE model_name = ?",
        (model_name,),
    ).fetchone()
    next_version = int(row[0]) + 1

    model_id = str(uuid.uuid4())
    stem = f"{model_name}_v{next_version}_{model_id[:8]}"
    art_path = model_dir / f"{stem}.json"
    meta_path = model_dir / f"{stem}.meta.json"
    manifest_path = manifest_dir / f"exp_{experiment_id[:8]}_v{next_version}.manifest.json"

    if art_path.exists() or meta_path.exists():
        raise FileExistsError(f"Refusing to overwrite existing model artifact: {art_path}")

    art_path.write_text(json.dumps(model_payload), encoding="utf-8")
    checksum = _sha256_file(art_path)

    sidecar = {
        "model_id": model_id,
        "model_name": model_name,
        "model_family": model_family,
        "version": next_version,
        "task_name": task_name,
        "created_at": created_at,
        "dataset_provenance": dataset_provenance,
        "feature_schema_version": feature_schema_version,
        "feature_names": feature_names,
        "training_config": training_config,
        "metrics": metrics,
        "sha256": checksum,
        "artifact_path": str(art_path),
    }
    meta_path.write_text(json.dumps(sidecar, indent=2), encoding="utf-8")

    manifest = {
        "experiment_id": experiment_id,
        "model_id": model_id,
        "model_name": model_name,
        "model_family": model_family,
        "version": next_version,
        "dataset_provenance": dataset_provenance,
        "sample_counts": sample_counts,
        "feature_schema_version": feature_schema_version,
        "feature_names": feature_names,
        "random_seed": random_seed,
        "methodology": methodology,
        "metrics": metrics,
        "software_versions": {"python": platform.python_version(), "numpy": np.__version__},
        "artifact_sha256": checksum,
        "created_at": created_at,
    }
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    db.execute(
        "UPDATE ai_models SET status = 'deprecated' WHERE model_name = ? AND status = 'active'",
        (model_name,),
    )
    db.execute(
        """
        INSERT INTO ai_models (
            model_id, model_name, model_family, task_name, version, status,
            training_status, dataset_provenance, feature_schema_version,
            feature_names_json, metrics_json, artifact_path, metadata_path,
            manifest_path, sha256, created_at
        ) VALUES (?, ?, ?, ?, ?, 'active', 'trained', ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            model_id,
            model_name,
            model_family,
            task_name,
            next_version,
            dataset_provenance,
            feature_schema_version,
            json.dumps(feature_names),
            json.dumps(metrics),
            str(art_path),
            str(meta_path),
            str(manifest_path),
            checksum,
            created_at,
        ),
    )
    db.commit()

    return {
        "model_id": model_id,
        "model_name": model_name,
        "version": next_version,
        "artifact_path": str(art_path),
        "metadata_path": str(meta_path),
        "manifest_path": str(manifest_path),
        "sha256": checksum,
    }


def load_json_model_verified(
    db: sqlite3.Connection,
    *,
    model_name: str | None = None,
    model_id: str | None = None,
    version: int | None = None,
) -> tuple[dict[str, object], dict[str, object]]:
    """Load a JSON-serialized model after verifying its SHA-256 checksum."""
    if model_id:
        row = db.execute("SELECT * FROM ai_models WHERE model_id = ?", (model_id,)).fetchone()
    elif model_name and version is not None:
        row = db.execute(
            "SELECT * FROM ai_models WHERE model_name = ? AND version = ?",
            (model_name, version),
        ).fetchone()
    elif model_name:
        row = db.execute(
            "SELECT * FROM ai_models WHERE model_name = ? AND status = 'active' ORDER BY version DESC LIMIT 1",
            (model_name,),
        ).fetchone()
    else:
        raise ValueError("Provide model_id or model_name.")

    if row is None:
        raise LookupError("No matching JSON model found in registry.")

    art_path = Path(row["artifact_path"])
    if not art_path.exists():
        raise FileNotFoundError(f"Model artifact missing on disk: {art_path}")

    actual_sha = _sha256_file(art_path)
    if actual_sha != row["sha256"]:
        raise ValueError(f"Model checksum mismatch for {art_path.name}.")

    payload = json.loads(art_path.read_text(encoding="utf-8"))
    meta = {
        **dict(row),
        "feature_names": json.loads(row["feature_names_json"]),
        "metrics": json.loads(row["metrics_json"]),
    }
    return payload, meta


def register_and_save_torch_model(
    db: sqlite3.Connection,
    *,
    state_dict: dict[str, object],
    experiment_id: str,
    model_name: str,
    model_family: str,
    task_name: str,
    dataset_provenance: str,
    feature_schema_version: str,
    feature_names: list[str],
    preprocessing: dict[str, object],
    training_config: dict[str, object],
    sample_counts: dict[str, int],
    metrics: dict[str, object],
    random_seed: int,
    methodology: str,
) -> dict[str, object]:
    """Serialize PyTorch state_dict to .pt, store preprocessing in .meta.json, and register in SQLite."""
    import torch  # type: ignore

    settings = get_settings()
    model_dir = settings.resolved_model_dir
    manifest_dir = settings.resolved_manifest_dir
    created_at = datetime.now(timezone.utc).isoformat()

    row = db.execute(
        "SELECT COALESCE(MAX(version), 0) FROM ai_models WHERE model_name = ?",
        (model_name,),
    ).fetchone()
    next_version = int(row[0]) + 1

    model_id = str(uuid.uuid4())
    stem = f"{model_name}_v{next_version}_{model_id[:8]}"
    pt_path = model_dir / f"{stem}.pt"
    meta_path = model_dir / f"{stem}.meta.json"
    manifest_path = manifest_dir / f"exp_{experiment_id[:8]}_v{next_version}.manifest.json"

    if pt_path.exists() or meta_path.exists():
        raise FileExistsError(f"Refusing to overwrite existing PyTorch artifact: {pt_path}")

    torch.save(state_dict, str(pt_path))
    checksum = _sha256_file(pt_path)

    sidecar = {
        "model_id": model_id,
        "model_name": model_name,
        "model_family": model_family,
        "version": next_version,
        "task_name": task_name,
        "created_at": created_at,
        "dataset_provenance": dataset_provenance,
        "feature_schema_version": feature_schema_version,
        "feature_names": feature_names,
        "preprocessing": preprocessing,
        "training_config": training_config,
        "metrics": metrics,
        "sha256": checksum,
        "artifact_path": str(pt_path),
    }
    meta_path.write_text(json.dumps(sidecar, indent=2), encoding="utf-8")

    manifest = {
        "experiment_id": experiment_id,
        "model_id": model_id,
        "model_name": model_name,
        "model_family": model_family,
        "version": next_version,
        "dataset_provenance": dataset_provenance,
        "sample_counts": sample_counts,
        "feature_schema_version": feature_schema_version,
        "feature_names": feature_names,
        "random_seed": random_seed,
        "methodology": methodology,
        "metrics": metrics,
        "software_versions": {
            "python": platform.python_version(),
            "torch": str(torch.__version__),
            "numpy": np.__version__,
        },
        "artifact_sha256": checksum,
        "created_at": created_at,
    }
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    db.execute(
        "UPDATE ai_models SET status = 'deprecated' WHERE model_name = ? AND status = 'active'",
        (model_name,),
    )
    db.execute(
        """
        INSERT INTO ai_models (
            model_id, model_name, model_family, task_name, version, status,
            training_status, dataset_provenance, feature_schema_version,
            feature_names_json, metrics_json, artifact_path, metadata_path,
            manifest_path, sha256, created_at
        ) VALUES (?, ?, ?, ?, ?, 'active', 'trained', ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            model_id,
            model_name,
            model_family,
            task_name,
            next_version,
            dataset_provenance,
            feature_schema_version,
            json.dumps(feature_names),
            json.dumps(metrics),
            str(pt_path),
            str(meta_path),
            str(manifest_path),
            checksum,
            created_at,
        ),
    )
    db.commit()

    return {
        "model_id": model_id,
        "model_name": model_name,
        "version": next_version,
        "artifact_path": str(pt_path),
        "metadata_path": str(meta_path),
        "manifest_path": str(manifest_path),
        "sha256": checksum,
    }


def load_torch_checkpoint_verified(
    db: sqlite3.Connection,
    *,
    model_name: str,
    version: int | None = None,
) -> tuple[dict[str, object], dict[str, object]]:
    """Verify SHA-256 checksum and load PyTorch state_dict with weights_only=True."""
    import torch  # type: ignore

    if version is not None:
        row = db.execute(
            "SELECT * FROM ai_models WHERE model_name = ? AND version = ?",
            (model_name, version),
        ).fetchone()
    else:
        row = db.execute(
            "SELECT * FROM ai_models WHERE model_name = ? AND status = 'active' ORDER BY version DESC LIMIT 1",
            (model_name,),
        ).fetchone()

    if row is None:
        raise LookupError(f"No registered PyTorch model found for '{model_name}'.")

    pt_path = Path(row["artifact_path"])
    if not pt_path.exists():
        raise FileNotFoundError(f"PyTorch checkpoint missing on disk: {pt_path}")

    actual_sha = _sha256_file(pt_path)
    if actual_sha != row["sha256"]:
        raise ValueError(f"PyTorch checkpoint checksum mismatch for {pt_path.name}.")

    state_dict = torch.load(str(pt_path), map_location="cpu", weights_only=True)
    meta_path = Path(row["metadata_path"])
    sidecar = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
    meta = {
        **dict(row),
        "feature_names": json.loads(row["feature_names_json"]),
        "metrics": json.loads(row["metrics_json"]),
        "sidecar": sidecar,
    }
    return state_dict, meta


def list_registered_models(db: sqlite3.Connection, limit: int = 50) -> list[dict[str, object]]:
    rows = db.execute(
        "SELECT * FROM ai_models ORDER BY created_at DESC LIMIT ?",
        (limit,),
    ).fetchall()
    return [
        {
            **dict(r),
            "feature_names": json.loads(r["feature_names_json"]),
            "metrics": json.loads(r["metrics_json"]),
        }
        for r in rows
    ]


def get_registered_model(db: sqlite3.Connection, model_id: str) -> dict[str, object] | None:
    row = db.execute("SELECT * FROM ai_models WHERE model_id = ?", (model_id,)).fetchone()
    if row is None:
        return None
    meta_path = Path(row["metadata_path"])
    sidecar = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else None
    return {
        **dict(row),
        "feature_names": json.loads(row["feature_names_json"]),
        "metrics": json.loads(row["metrics_json"]),
        "sidecar": sidecar,
    }


def load_booster_verified(
    db: sqlite3.Connection,
    *,
    task_name: str | None = None,
    model_id: str | None = None,
    version: int | None = None,
) -> tuple[xgb.Booster, dict[str, object]]:
    """Load an XGBoost Booster from disk after verifying its SHA-256 checksum."""
    if model_id:
        row = db.execute("SELECT * FROM ai_models WHERE model_id = ?", (model_id,)).fetchone()
    elif task_name and version is not None:
        row = db.execute(
            "SELECT * FROM ai_models WHERE task_name = ? AND version = ?",
            (task_name, version),
        ).fetchone()
    elif task_name:
        row = db.execute(
            "SELECT * FROM ai_models WHERE task_name = ? AND status = 'active' ORDER BY version DESC LIMIT 1",
            (task_name,),
        ).fetchone()
    else:
        raise ValueError("Provide either model_id or task_name.")

    if row is None:
        raise LookupError("No matching registered model found. Train and register a model first.")

    if task_name and row["task_name"] != task_name:
        raise ValueError(f"Model {row['model_id']} belongs to task '{row['task_name']}', not '{task_name}'.")

    ubj_path = Path(row["artifact_path"])
    if not ubj_path.exists():
        raise FileNotFoundError(f"Model artifact missing on disk: {ubj_path}")

    actual_sha = _sha256_file(ubj_path)
    if actual_sha != row["sha256"]:
        raise ValueError(
            f"Model checksum mismatch for {ubj_path.name}: expected {row['sha256'][:16]}..., got {actual_sha[:16]}..."
        )

    booster = xgb.Booster()
    booster.load_model(str(ubj_path))
    meta = {
        **dict(row),
        "feature_names": json.loads(row["feature_names_json"]),
        "metrics": json.loads(row["metrics_json"]),
    }
    return booster, meta
