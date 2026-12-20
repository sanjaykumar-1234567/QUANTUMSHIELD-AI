# AI Experiment Report — QUANTUMSHIELD AI (Phase 2)

## 1. Dataset Suitability Audit
- **Mendeley PQC Comparative Performance Dataset (`10.17632/dvwwc65cf5`):** Suitable for latency regression and size-expansion analysis; not present locally unless manually downloaded to `data/raw/mendeley_pqc/`.
- **CipherBench-PQC (`10.5281/zenodo.22952070`):** Suitable for representation-level classification; not downloaded locally in Phase 2.
- **Local Measured Benchmark Records (`quantumshield.db -> bench_measurements`):** Used as the active, verifiable Plane 1 experimental dataset when `>= 12` supported operations are recorded.

## 2. Implemented Baselines (`backend/app/intelligence/experiments.py`)
1. **Latency Regression (`XGBRegressor`):**
   - **Features:** `primitive_type_code`, `operation_code`, `public_key_bytes`, `private_key_bytes`, `artifact_bytes` (never uses algorithm name strings as shortcuts).
   - **Evaluation:** Deterministic `random_seed=42` train/test split (75%/25%), comparing `mae_ms`, `rmse_ms`, `r2` against a mean-baseline predictor (`baseline_mean_mae_ms`).
   - **Explainability:** Native XGBoost TreeSHAP (`pred_contribs=True`) reporting `mean(|SHAP|)` per feature alongside `feature_importances_`.
2. **Performance Anomaly Detection:**
   - Robust Modified Z-Score (MAD) over measured `mean_ms` values (`|M_i| > 3.5`).

## 3. Explicit Limitations
- Models do **not** predict cryptographic security or prove quantum resistance.
- `scikit-learn` was omitted from runtime imports on this Windows host because Application Control blocked `murmurhash.pyd`; `xgboost 3.4.1` + `numpy` + `pandas` execute natively.
- PyTorch deep learning is deferred to Phase 3 (side-channel HDF5 traces & TLS sequences) where sequence/trace volume justifies it.
