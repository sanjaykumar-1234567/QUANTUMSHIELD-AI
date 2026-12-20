# Hybrid AI Data & Model Architecture — QUANTUMSHIELD AI

## 1. Core Architectural Principle: Strict Data Provenance Separation

QUANTUMSHIELD AI **never** mixes synthetic, simulated, or predicted values with real empirical measurements. Every record in the data pipeline belongs to one of **8 strictly separated data planes**:

| Plane ID | Data Plane | Description | Storage / Table Prefix |
| :---: | :--- | :--- | :--- |
| **1** | **Measured Benchmark Data** | Real CPU timing, memory, and artifact sizes from local `cryptography` / `pycryptodome` / OpenSSL runs | `bench_runs`, `bench_measurements` |
| **2** | **Public Dataset Observations** | External research data (Mendeley PQC, CipherBench-PQC, ASCAD, OSV, CESNET-TLS22, CT logs) | `ext_*` / `data/processed/` |
| **3** | **Enterprise Asset Metadata** | Read-only discovery findings from user-selected directories (redacted, zero secrets) | `discovery_scans`, `discovery_findings` |
| **4** | **Certificate & Graph Features** | Parsed X.509 metadata and NetworkX trust-graph centrality/depth metrics | `cert_nodes`, `cert_edges` |
| **5** | **Protocol Configuration Measurements** | TLS handshake cipher/KEX/size overhead measurements | `protocol_configs` |
| **6** | **Side-Channel Signal Features** | Power-trace windows, TVLA t-statistics, POI features from HDF5 datasets | `sca_features` |
| **7** | **AI-Generated Predictions** | Model inference outputs with `model_id`, `dataset_source`, `confidence`, and SHAP/feature attributions | `ai_predictions` |
| **8** | **Simulated Migration Scenarios** | What-if migration cost, latency, and risk-reduction projections | `sim_scenarios` |

---

## 2. Model Family Interfaces & Justifications

No placeholder models are trained in Phase 1. Below are the Phase 2–3 model interfaces prepared in `backend/app/intelligence/`:

### 2.1 Classical Machine Learning (`models/classical/`)
1. **XGBoost (`XGBClassifier` / `XGBRegressor`):**
   - *Use cases:* Cryptographic algorithm/weakness risk classification on tabular asset & certificate metadata; PQC latency/overhead regression from hardware/parameter features.
   - *Justification:* Superior handling of mixed tabular features, missing values, and native SHAP TreeExplainer support for Explainable AI (XAI).
2. **Random Forest (`RandomForestClassifier` / `RandomForestRegressor`):**
   - *Use cases:* Baseline ensemble for asset prioritization and TLS service classification; feature-importance cross-check against XGBoost.
3. **Isolation Forest (`IsolationForest`):**
   - *Use cases:* Unsupervised anomaly detection on X.509 certificate metadata (unusual validity, rogue issuers, non-standard key parameters) and TLS handshake telemetry.

### 2.2 Deep Learning (`models/deep_learning/`, PyTorch)
1. **MLP (Multi-Layer Perceptron):**
   - *Use cases:* Tabular/embedding fusion for multi-domain migration readiness scoring and CipherBench-PQC statistical feature classification.
2. **Autoencoder (Symmetric / Variational):**
   - *Use cases:* Unsupervised anomaly detection on high-dimensional TLS flow metadata and side-channel power-trace baselines (reconstruction error as anomaly score).
3. **1D-CNN (1D Convolutional Neural Network):**
   - *Use cases:* Spatial/temporal pattern extraction from raw 1D side-channel power traces (ASCAD, ML-KEM/ML-DSA traces) and byte-level representation analysis (CipherBench-PQC).
4. **LSTM (Long Short-Term Memory — where justified):**
   - *Use cases:* Sequential packet-length and inter-packet-time (IPT) modeling on the first 30 packets of encrypted TLS flows (`CESNET-TLS22`), where temporal ordering of handshake/record bursts carries discriminative signal.

---

## 3. Reproducibility & Explainability Contract
- All training and evaluation pipelines must accept a deterministic `random_seed` (default `42` from `RANDOM_SEED`).
- Every model artifact saved to `models/` must emit a JSON metadata sidecar (`model_version`, `git_commit`, `training_dataset_sha256`, `feature_schema_version`, `metrics`).
- Phase 1 establishes the base abstract interfaces (`BaseTabularModel`, `BaseSequenceModel`) and provenance schemas without fabricating any model accuracy.


## Phase 5.5 Decision Intelligence Integration
- Active registered ML models (XGBoost / Random Forest) provide latency fallback predictions (`evidence_origin: "predicted"`) only when a candidate algorithm lacks local `bench_runs` measurements.
- Standards-based quantum-safety classifications (`NIST FIPS 203`, `FIPS 204`, `FIPS 205`) are strictly enforced by rule-based validation and cannot be overridden by ML predictions.


## Phase 5.6 Enterprise & PKIGRAPH Context
- Enterprise recommendations (`POST /api/v1/decision/enterprise-recommend`) combine observed `enterprise_assets`, NetworkX PKIGRAPH bottlenecks, and policy violations with Phase 5.5 measured/ML-predicted latency evidence.


## Phase 5.7 PROTOGUARD Recommendation Integration
- `recommend_protocol()` (`POST /api/v1/protocol/recommend`) ranks only measured `protocol_benchmarks` records using Pareto dominance across `latency_ms`, `message_bytes`, `quantum_score`, and `compatibility_score`, returning `insufficient_evidence` when fewer than 2 algorithms are measured.


## Phase 5.8 SIGNSENTRY Recommender Integration
- `recommend_signature_algorithm()` (`POST /api/v1/integrity/recommend`) ranks measured `signsentry_benchmarks` records via Pareto dominance across latency, signature size, and NIST FIPS 204/205 quantum-safety classification, returning `insufficient_evidence` when `< 2` algorithms are measured.


## Phase 5.9 LEAKLAB AI Deep Learning & Group-Splitting
- Side-channel models (`nearest_centroid`, `logistic_regression`, PyTorch `mlp`, `1d_cnn`, `autoencoder`) enforce train-only scaler fitting and group-aware holdout splitting (falling back to contiguous block splitting with an explicit warning when group IDs are absent).
- Input-gradient saliency and centroid/weight sensitivity highlight sample regions for defensive investigation without claiming physical leakage proof.


## Phase 5.10 Unified Model & Evidence Governance
- `get_unified_models()` surfaces all registered models (`XGBoost`, `Random Forest`, `MLP`, `Autoencoder`, `1D-CNN`, `Nearest Centroid`, `Logistic Regression`) with live SHA-256 checksum verification and preserves negative R² findings transparently.
