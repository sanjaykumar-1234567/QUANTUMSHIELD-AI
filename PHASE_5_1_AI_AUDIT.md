# PHASE 5.1: ML/DL RESEARCH ENGINE AUDIT — QUANTUMSHIELD AI

**Audit Date:** 2026-12-19  
**Workspace:** `C:\projects new\QUANTUMSHIELD`  
**Docker PQC Runtime:** `quantumshield-pqc` (`http://localhost:8001`, Python 3.12.16)

---

## 1. Existing Machine Learning Models & Actual Training Status

| Model | Status | Code Location | Dataset & Samples | Features & Target | Validation & Metrics | Saved Artifact | API Integration |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **XGBoost (`xgb.train`) — Latency Regression** | **Implemented, Trained, Evaluated** (ephemeral) | `backend/app/intelligence/experiments.py` (`run_latency_regression_experiment`) | `sqlite:bench_measurements` (`153` supported rows, `31` groups) | 5 structural features (`primitive_type_code`, `operation_code`, `public_key_bytes`, `private_key_bytes`, `artifact_bytes`) → `mean_ms` | Group-split (75/25) + 5-fold Group CV. Live DB run: `MAE=9.7713 ms`, `RMSE=20.5337 ms`, `R²=-0.1538`, 5-fold CV `18.0189 ± 12.3707 ms` | **None saved** to `models/` (metrics stored in `ai_experiments`) | `POST /api/v1/ai/experiments/latency` (no `/predict` endpoint) |
| **XGBoost (`xgb.train`) — Migration Priority** | **Implemented, Trained, Evaluated** (ephemeral) | `backend/app/intelligence/experiments.py` (`run_migration_priority_experiment`) | `sqlite:migration_scenarios` (deduplicated simulated assets) | `criticality_level`, `dependencies_count`, `before_risk_score`, `estimated_effort_days` → `priority_score` | Deduplicated asset-grouped split + Group CV; tested in `test_phase4.py` | **None saved** to `models/` | `POST /api/v1/ai/experiments/migration-priority` |
| **Ridge Regression (Pure NumPy)** | **Implemented & Evaluated** (baseline only) | `backend/app/intelligence/experiments.py` (`_ridge_fit_predict`) | Same as above | Same as above | Evaluated on same test split (`baseline_ridge_mae_ms=17.3304 ms`) | **None saved** | Returned inside `metrics` of XGBoost endpoints |
| **Modified Z-Score (MAD)** | **Implemented & Evaluated** (stateless) | `backend/app/intelligence/experiments.py` (`run_performance_anomaly_detection`) | `sqlite:bench_measurements` (`153` rows) | `mean_ms` (`|M_i| > 3.5`) | Threshold outlier detection | **None saved** | `POST /api/v1/ai/experiments/anomalies` |
| **TreeSHAP (`pred_contribs=True`)** | **Implemented & Verified** | `backend/app/intelligence/experiments.py` | Test-set `DMatrix` | All 5 latency / 4 migration features | `shap_consistent=True` (`max_residual=3.81e-06`) | Stored as JSON summary in `ai_experiments` | Returned in experiment response & UI chart |
| **Nearest-Centroid (Side-Channel)** | **Implemented & Tested** (pytest fixture) | `backend/app/side_channel/analyzer.py` | User-supplied `.npz`/`.npy`/`.h5` (tested on `40x64` fixture) | Normalized trace samples → class label | 80/20 deterministic split (`seed=42`) | **None saved** | `POST /api/v1/side-channel/analyze` |
| **Random Forest** | **Not Implemented** | Referenced only in `base.py` docstring & docs | N/A | N/A | N/A (`scikit-learn` omitted from `requirements.txt`; blocked by Windows App Control) | None | None |
| **Isolation Forest** | **Not Implemented** | Referenced only in `base.py` docstring & docs | N/A | N/A | N/A | None | None |

---

## 2. Deep Learning Audit

- **PyTorch Installation Status:** **Not installed** in either `backend/.venv` (Windows) or `quantumshield-pqc` (Docker). Installed ML/scientific packages in Docker: `numpy 2.5.5`, `pandas 3.1.2`, `scipy 1.18.1`, `xgboost 3.4.1`.
- **Trained Neural Networks:** **Zero** (`models/deep_learning/` and `models/hybrid/` contain only `.gitkeep`). Only abstract interface `BaseSequenceModel` exists in `backend/app/intelligence/base.py`.
- **Suitability Assessment:**
  - **MLP:** Not justified for `153` tabular benchmark rows (trees/linear baselines are superior and less prone to overfitting). Justified only once `Mendeley PQC` or `CipherBench-PQC` (10,200+ objects) is imported.
  - **Autoencoder:** Justified for unsupervised anomaly detection on high-dimensional trace/flow vectors (`ASCAD` or `CESNET-TLS22`), not on 5-feature benchmark rows.
  - **1D-CNN:** Strongly justified for `ASCAD` / ML-KEM hardware power-trace classification once `.h5`/`.npz` traces are imported (requires `h5py` + CPU-only `torch` in Docker).
  - **LSTM:** Deferred until sequential `CESNET-TLS22` packet-length/IPT datasets are acquired.

---

## 3. Dataset Readiness

| Dataset | Local Presence | Samples / Format | Labels / Features | Readiness & Limitations |
| :--- | :---: | :--- | :--- | :--- |
| **SQLite `bench_measurements`** | **Yes** | `153` supported rows (`31` distinct groups) | Real latency, sizes, ops/sec, RSS | **Ready** for tabular latency regression & MAD anomaly detection. Heavy-tailed `SLH-DSA` (387 ms) vs. sub-ms lattice ops. |
| **SQLite `migration_scenarios`** | **Yes** | Simulated scenario roadmaps | Criticality, deps, risk, effort → priority | **Simulated only**; deduplication required to avoid inflated sample counts. |
| **`data/samples/*`** | **Yes** | `ct_sample.json` (2), `osv_sample.json` (1), `sample_requirements.txt` (4) | Validation/testing fixtures | **Not** suitable for ML training. |
| **Mendeley PQC (`10.17632/dvwwc65cf5`)** | **No** | CSV/tabular | PQC vs. classical timing & sizes | Manual download to `data/raw/mendeley_pqc/` required. |
| **CipherBench-PQC (`10.5281/zenodo.22952070`)** | **No** | 10,200 + 900 PQC byte objects | Byte representations → algorithm/object type | Manual download to `data/raw/cipherbench_pqc/` required. |
| **ASCADv1/v2 & PQC SCA Traces** | **No** | Multi-GB HDF5 (`.h5`) | Power traces + key/mask labels | Manual download to `data/raw/ascad/` or `data/raw/pqc_sca/` required; `h5py` not yet installed. |

---

## 4. Saved Artifacts & Model Registry Audit

- **Saved Artifacts:** `models/classical/`, `models/deep_learning/`, `models/hybrid/`, and `experiments/runs/` are **empty** (`.gitkeep` only).
- **Existing Registry Capabilities:** `ai_experiments` table stores `experiment_id`, `task_name`, `model_family`, `dataset_source`, `random_seed`, `train_size`, `test_size`, `metrics_json`, `feature_importance_json`, `shap_summary_json`, `limitations`, `created_at`. `ai_predictions` table exists in SQLite schema (`session.py`) but is **unused** (0 rows written).
- **Missing Registry Functionality:**
  1. Model serialization & loading (`.ubj`/`.json` XGBoost boosters, `.npz` NumPy/RF/IF artifacts, `.pt` PyTorch checkpoints) with metadata sidecars (`model_version`, `feature_schema_version`, `sha256`).
  2. Active **Inference API** (`POST /api/v1/ai/predict`) writing to `ai_predictions` with per-prediction TreeSHAP explanations.
  3. Side-by-side **Model Comparison** endpoint & UI (e.g., XGBoost vs. Random Forest vs. Ridge vs. Mean Baseline).
  4. Pure-NumPy or Docker-side **Random Forest** and **Isolation Forest** implementations.

---

## 5. Resource & Memory Constraints (~8 GB RAM Laptop)
- Avoid installing CUDA PyTorch (~2+ GB); if PyTorch is added in Docker for 1D-CNN/Autoencoder, use CPU-only wheels (`--index-url https://download.pytorch.org/whl/cpu`, ~180 MB) and cap `batch_size <= 64`, `num_workers = 0`, and bounded trace slices (`<= 2,000` traces × `500` samples).
- Keep `liboqs 0.17.0` Docker build layer cached in `Dockerfile.pqc`.

---

## 6. Prioritized Phase 5 Implementation Plan
1. **Phase 5.2 — Model Registry, Serialization & Inference API:**
   - Implement `backend/app/intelligence/registry.py` saving XGBoost `.ubj` + JSON metadata sidecars to `models/classical/` and experiment run manifests to `experiments/runs/`.
   - Add `POST /api/v1/ai/predict` (persisting to `ai_predictions` with per-sample TreeSHAP breakdown) and `GET /api/v1/ai/models` (listing registered model versions).
2. **Phase 5.3 — Classical ML Expansion (Random Forest & Isolation Forest):**
   - Implement lightweight pure-NumPy/SciPy (or Docker `scikit-learn`) Random Forest Regressor and Isolation Forest anomaly detector so both Windows and Docker run cleanly without WDAC blocks.
   - Add side-by-side Model Comparison in `AiIntelligencePage.tsx`.
3. **Phase 5.4 — Optional Deep Learning (CPU PyTorch 1D-CNN / Autoencoder) & HDF5 (`h5py`):**
   - Add `h5py` + CPU-only `torch` (or clean optional wrapper) for `SideChannelLabPage` 1D-CNN/Autoencoder training on user-imported `.h5`/`.npz` traces with explicit small-RAM guards.
