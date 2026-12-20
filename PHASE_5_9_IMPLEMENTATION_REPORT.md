# QUANTUMSHIELD AI — Phase 5.9 Implementation Report
## LEAKLAB AI: Advanced Side-Channel Leakage Research & Deep Learning Intelligence

**Date:** 2026-12-19  
**Project:** `C:\projects new\QUANTUMSHIELD`  
**Phase:** 5.9 — LEAKLAB AI: Side-Channel Leakage Research & Deep Learning Intelligence  
**Status:** Implemented, Verified (Windows `pytest`, Docker `pytest` with `liboqs 0.17.0` + `torch`, Container-Replacement Persistence, and Frontend Production Build)

---

## 1. Executive Summary

Phase 5.9 delivers **LEAKLAB AI**, extending QUANTUMSHIELD AI's Side-Channel Research Lab, Phase 5.4 CPU PyTorch DL engine, and persistent model registry into a defensive side-channel research workbench featuring public dataset catalog/acquisition guards, `.npz`/`.npy`/`.h5`/`.csv` validation, TVLA/SNR/NICV leakage statistics, leak-free group-aware ML/DL training (`nearest_centroid`, `logistic_regression`, `mlp`, `1d_cnn`, `autoencoder`), sample-level attribution, isolated background training jobs, and defensive assessments.

---

## 2. Public Dataset Audit & Acquisition Status

| Dataset | Source & License | Format & Size | Local Status & Honest Limitations |
| :--- | :--- | :--- | :--- |
| `ASCADv1 (Fixed Key)` | ANSSI & CEA (`ANSSI-FR/ASCAD`), BSD-3-Clause | HDF5 (`.h5`), ~4,230 MB ZIP (~7.3 GB extracted), 60,000 × 700 | Not auto-downloaded (`confirmation_required` / `blocked_large_archive` without `allow_large_download=true`); requires `h5py` (not installed in base image). |
| `ASCADv2` | ANSSI & CEA (`ANSSI-FR/ASCAD`), BSD-3-Clause | HDF5 (`.h5`), ~12,000 MB, 500,000 × 15,000 | Manual download recommended on 8 GB RAM laptops; requires `h5py`. |
| `ChipWhisperer Public AES / Glitch` | NewAE (`newaetech/chipwhisperer-jupyter`), Apache-2.0 / GPL-3.0 | `.npz` / `.npy`, ~50 MB | Repository uses `.cwp`/`.zarr`/`.npz` tutorial exports; manual placement in `data/raw/chipwhisperer/` supported. |
| `Unified ML-DSA & ML-KEM Traces` | Zenodo (*Two Birds, One Mask*), CC-BY-4.0 | HDF5 (`.h5`), ~2,500 MB | Manual download from Zenodo required; requires `h5py`. |

**Honest Blocker:** No multi-GB public HDF5 dataset was auto-downloaded onto the 8 GB RAM host, and `h5py` is currently not installed in `.venv` or `quantumshield-pqc`. `.npz`, `.npy`, and `.csv` formats run natively; all unit/integration tests use explicitly labelled temporary synthetic fixtures in `tmp_path` (`provenance="unit_test_synthetic_fixture"`).

---

## 3. Backend Architecture & Database

### 3.1 Database Tables (`backend/app/database/session.py`)
Added 4 non-destructive SQLite tables while preserving `side_channel_datasets`, `side_channel_experiments`, `ai_models`, and all Phase 1–5.8 records:
- `leaklab_preprocessing_configs`: Saved windowing/downsampling/normalization configurations.
- `leaklab_statistical_analyses`: Persisted TVLA, SNR, and NICV runs (`max_score`, `threshold`, `leakage_points_count`, `summary_json`).
- `leaklab_training_jobs`: Asynchronous background job status (`queued`, `running`, `completed`, `failed`, `experiment_id`, `model_id`).
- `leaklab_assessments`: Defensive leakage assessments and optional `enterprise_asset_id` tracking links.

### 3.2 Modular Services (`backend/app/side_channel/`)
- **`datasets.py`**: `get_dataset_catalog()`, `acquire_public_dataset()` (size & checksum guards), `load_traces_and_metadata()` (`.npz`, `.npy`, `.h5`, `.csv` with NaN/Inf cleaning counts & duplicate detection), `register_dataset()`.
- **`stats.py`**: `preprocess_traces()` (train-only fit support) and `run_statistical_analysis()` (`tvla` Welch t-test, `snr`, `nicv`, leakage peak & region detection).
- **`ml_dl.py`**: `train_side_channel_model()` (`nearest_centroid`, `logistic_regression`, PyTorch `mlp`, `1d_cnn`, `autoencoder`), `_group_or_block_split()` (group-aware holdout or contiguous block split with explicit warning), `start_background_training_job()`, and `create_defensive_assessment()`.

### 3.3 API Endpoints (`backend/app/api/routers/side_channel.py`)
- `GET /api/v1/side-channel/catalog`, `POST /api/v1/side-channel/datasets/acquire`, `POST /api/v1/side-channel/datasets/register`
- `GET /api/v1/side-channel/datasets/{dataset_id}/inspect`, `GET /api/v1/side-channel/datasets/{dataset_id}/preview`
- `POST /api/v1/side-channel/preprocessing`, `POST /api/v1/side-channel/analysis/{tvla,snr,nicv}`
- `POST /api/v1/side-channel/experiments/train`, `GET /api/v1/side-channel/jobs/{job_id}`, `GET /api/v1/side-channel/experiments/compare`
- `GET /api/v1/side-channel/models`, `POST /api/v1/side-channel/assessments`, `GET /api/v1/side-channel/assessments`
- `GET /api/v1/side-channel/reports.{json,pdf}`

---

## 4. Frontend Experience

Added top-level **LEAKLAB AI: Side-Channel** navigation and page (`frontend/src/pages/LeaklabPage.tsx`) implementing all 12 sections: Research Command Center, Public Dataset Explorer, Dataset Import & Validation Studio, Trace Waveform Preview, Statistical Leakage Analysis (TVLA/SNR/NICV), Preprocessing, Classical ML & Deep Learning Lab, Attribution Chart, Defensive Assessment, and JSON/PDF Research Reports.

---

## 5. Verification & Observed Results

- **Windows `pytest`:** `.\backend\.venv\Scripts\python.exe -m pytest backend\tests\ -v` → **35 passed, 1 warning in 32.86s** (classical ML, TVLA/SNR/NICV, preprocessing, async jobs, assessments, reports).
- **Docker `pytest` (`quantumshield-pqc`, Python 3.12.16, `liboqs 0.17.0`, `torch` CPU):** `docker exec quantumshield-pqc pytest /app/backend/tests -v` → **35 passed, 1 warning in 26.40s** (including CPU PyTorch `1d_cnn` and `autoencoder` training, registration, and SHA-256 verification).
- **Frontend Production Build:** `npm run build` (`tsc -b && vite build`) → **exit 0** (`643 modules transformed`, `dist/assets/index-CNn-l9BL.js 713.41 kB`, `built in 4.12s`).
- **Live Docker API & Container-Replacement Persistence (`http://localhost:8001`):**
  - `GET /api/v1/side-channel/catalog`: `count=4`.
  - `POST /api/v1/side-channel/datasets/acquire` (`ascad_v1_fixed`): `confirmation_required` (`4230 MB`), `blocked_large_archive` when `allow_large_download=false`.
  - Replaced `quantumshield-pqc` (`docker rm -f` + `docker run` with `-v quantumshield-data:/app/state`) and confirmed `registered_datasets=16`, `models=5`, `experiments=19` persisted.

---

## 6. Limitations

1. **HDF5 (`h5py`) Dependency:** `h5py` is not currently installed in `.venv` or `quantumshield-pqc`; `.h5`/`.hdf5` files return a clear runtime message until `h5py` is added, while `.npz`, `.npy`, and `.csv` are fully supported.
2. **Defensive Scope:** Statistical threshold crossings and classifier accuracy on research traces do not prove practical key recovery or certify cryptographic implementations.
