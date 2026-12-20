"""Reusable dataset download helper with SHA-256 provenance logging."""

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
import urllib.request

DATASET_REGISTRY: dict[str, dict[str, str]] = {
    "osv_pypi": {
        "name": "OSV PyPI Vulnerability Dump",
        "domain": "integrity",
        "url": "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip",
        "license": "CC-BY-4.0",
        "target": "data/external/osv_pypi_all.zip",
    },
    "osv_npm": {
        "name": "OSV npm Vulnerability Dump",
        "domain": "integrity",
        "url": "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip",
        "license": "CC-BY-4.0",
        "target": "data/external/osv_npm_all.zip",
    },
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def download_dataset(key: str, output_override: str | None = None) -> Path:
    if key not in DATASET_REGISTRY:
        raise ValueError(f"Unknown dataset key '{key}'. Available: {list(DATASET_REGISTRY)}")
    meta = DATASET_REGISTRY[key]
    dest = Path(output_override or meta["target"])
    dest.parent.mkdir(parents=True, exist_ok=True)

    urllib.request.urlretrieve(meta["url"], dest)
    digest = sha256_file(dest)

    manifest = {
        "dataset_id": key,
        "name": meta["name"],
        "domain": meta["domain"],
        "source_url": meta["url"],
        "license": meta["license"],
        "sha256": digest,
        "size_bytes": dest.stat().st_size,
        "downloaded_at": datetime.now(timezone.utc).isoformat(),
    }
    manifest_path = dest.with_suffix(dest.suffix + ".manifest.json")
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return dest


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Download a registered QUANTUMSHIELD dataset.")
    parser.add_argument("dataset", choices=list(DATASET_REGISTRY.keys()))
    parser.add_argument("--output", default=None)
    args = parser.parse_args()
    out = download_dataset(args.dataset, args.output)
    print(f"Downloaded to {out}")
