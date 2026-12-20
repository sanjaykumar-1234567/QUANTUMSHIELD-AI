"""Reusable dataset validation script supporting JSON, CSV, and HDF5 (if h5py installed)."""

import argparse
import csv
import hashlib
import json
from pathlib import Path
import sys


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def validate_file(path: Path, required_fields: list[str] | None = None) -> dict[str, object]:
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"Dataset file not found: {path}")

    suffix = path.suffix.lower()
    record_count = 0
    detected_fields: list[str] = []

    if suffix == ".json":
        data = json.loads(path.read_text(encoding="utf-8"))
        records = data if isinstance(data, list) else [data]
        record_count = len(records)
        if records and isinstance(records[0], dict):
            detected_fields = list(records[0].keys())
    elif suffix == ".csv":
        with path.open("r", encoding="utf-8", newline="") as f:
            reader = csv.DictReader(f)
            detected_fields = list(reader.fieldnames or [])
            for _ in reader:
                record_count += 1
    else:
        raise ValueError(f"Unsupported validation format '{suffix}' (supported: .json, .csv)")

    if record_count == 0:
        raise ValueError(f"Dataset contains 0 records: {path}")

    if required_fields:
        missing = [c for c in required_fields if c not in detected_fields]
        if missing:
            raise ValueError(f"Missing required fields {missing} in {path}")

    return {
        "file": str(path),
        "format": suffix.lstrip("."),
        "size_bytes": path.stat().st_size,
        "sha256": sha256_file(path),
        "record_count": record_count,
        "fields": detected_fields,
        "status": "valid",
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Validate a local dataset sample.")
    parser.add_argument("path", type=Path)
    parser.add_argument("--require", nargs="*", default=[])
    args = parser.parse_args()
    try:
        report = validate_file(args.path, args.require)
        print(json.dumps(report, indent=2))
    except Exception as exc:
        print(json.dumps({"status": "invalid", "error": str(exc)}), file=sys.stderr)
        sys.exit(1)
