# Software Supply-Chain Integrity — QUANTUMSHIELD AI

## 1. Manifest Parsers (`backend/app/integrity/manifests.py`)
Supports deterministic parsing for:
- `requirements.txt` (PyPI)
- `pyproject.toml` via Python 3.12 stdlib `tomllib` (PyPI)
- `package.json` & `package-lock.json` (npm)

A safe test fixture is provided at `data/samples/sample_requirements.txt` (`POST /api/v1/integrity/sample-scan`).

## 2. OSV.dev & OpenSSF Malicious Packages Separation (`backend/app/integrity/osv_client.py`)
- Queries `https://api.osv.dev/v1/query` with a 300s in-memory cache, 10s timeout, HTTP 429 handling, and offline fallback.
- **Strict Separation:**
  - `source = "osv"`: Standard software vulnerabilities (`CVE-*`, `GHSA-*`, `PYSEC-*`).
  - `source = "openssf_malicious"`: Confirmed malicious packages (`MAL-*` IDs from OSV/OpenSSF Malicious Packages).
- Unverified dependencies are never labelled malicious.
