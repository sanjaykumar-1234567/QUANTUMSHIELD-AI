# Dataset Acquisition Plan — QUANTUMSHIELD AI

## 1. Guiding Principles
1. **No Large Binaries in Git:** All downloaded datasets live in `data/raw/`, `data/external/`, or `data/processed/`, which are excluded via `.gitignore`.
2. **Reproducibility & Provenance:** Every ingested dataset must have a companion manifest entry recording source URL, download timestamp, SHA-256 checksum, license, and row/record count.
3. **Phased Acquisition:**
   - **Phase 1 (Current):** Establish download/validation scripts (`scripts/datasets/`) and verify validation pipelines against small, self-contained or lightweight public samples (e.g., OSV JSON sample, X.509/CT JSON sample, PQC benchmark CSV schema).
   - **Phase 2 (ML/DL Training):** Acquire full datasets on demand for model training (CipherBench-PQC, Mendeley PQC, OSV PyPI/npm dumps, bounded CT log slices).
   - **Phase 3 (Side-Channel & Protocol DL):** Acquire multi-GB HDF5/Parquet datasets (ASCADv1, Unified ML-KEM/ML-DSA traces, CESNET-TLS22 subsets) on dedicated storage.

## 2. Acquisition Tiers

| Tier | Dataset | Target Directory | Acquisition Method | Approx. Bandwidth |
| :--- | :--- | :--- | :--- | :--- |
| **Tier 1 (Lightweight / API)** | OSV PyPI/npm JSON | `data/external/osv/` | HTTPS ZIP download from `osv-vulnerabilities.storage.googleapis.com` | ~50–150 MB |
| **Tier 1 (Lightweight / API)** | OpenSSF Malicious Packages | `data/external/openssf/` | Shallow `git clone --depth 1` | ~100 MB |
| **Tier 1 (Lightweight / API)** | `crt.sh` / CT Log Slice | `data/raw/ct_logs/` | Rate-limited HTTPS JSON query | < 10 MB per domain |
| **Tier 1 (Lightweight / API)** | NIST ACVP Test Vectors | `data/external/nist_acvp/` | Shallow `git clone` of `usnistgov/ACVP-Server` | ~50 MB |
| **Tier 2 (Medium)** | CipherBench-PQC | `data/raw/cipherbench_pqc/` | Zenodo API / DOI `10.5281/zenodo.22952070` | ~100s MB |
| **Tier 2 (Medium)** | Mendeley PQC Performance | `data/raw/mendeley_pqc/` | Manual/HTTP fetch from Mendeley DOI `10.17632/dvwwc65cf5` | < 50 MB |
| **Tier 3 (Heavy / HDF5 & Parquet)** | ASCADv1 / v2 | `data/raw/ascad/` | Direct HDF5 download from ANSSI links | 1–10+ GB |
| **Tier 3 (Heavy / HDF5 & Parquet)** | Unified ML-KEM/ML-DSA Traces | `data/raw/pqc_sca/` | Zenodo download | Multi-GB |
| **Tier 3 (Heavy / HDF5 & Parquet)** | CESNET-TLS22 | `data/raw/cesnet_tls22/` | `cesnet-datazoo` Python API (subset mode) | Multi-GB |

## 3. Validation & Preprocessing Pipeline
All dataset scripts in `scripts/` follow a two-stage contract:
1. `validate_dataset.py`: Verifies file existence, format (JSON, CSV, HDF5), required columns/keys, non-empty record counts, and computes SHA-256 provenance hashes.
2. `prepare_dataset.py` (Phase 2): Normalizes schemas into `data/processed/` Parquet/SQLite tables with explicit `dataset_source` provenance columns.


## Phase 5.9 Acquisition Guardrails
- `POST /api/v1/side-channel/datasets/acquire` requires `confirm_download=true` (and `allow_large_download=true` above 500 MB), verifies optional SHA-256 checksums, and guards against zip-slip path traversal.


## Phase 5.10 Readiness Reporting
- The Research Hub surfaces `official_source_identified`, `download_blocked`, and `registered_and_usable` states without auto-downloading multi-GB archives.


## Phase 5.11 Streaming Acquisition & Subsetting
- `acquire_public_dataset()` checks `2 * size_mb` free disk space, streams to `.part` in 1 MB chunks, verifies MD5/SHA-256, and cleans up partial files on error.
- `create_working_subset()` preserves parent `"synthetic"` provenance tags and records both original and subset SHA-256 checksums.
