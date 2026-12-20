# Master Product Blueprint — QUANTUMSHIELD AI

## 1. Platform Overview
**QUANTUMSHIELD AI** is an integrated hybrid intelligence platform for post-quantum cryptographic (PQC) security, enterprise crypto-agility, and adaptive migration intelligence.

### Technology Stack
- **Frontend:** React, Vite, TypeScript, Tailwind CSS, Plotly (`plotly.js`), Recharts
- **Backend:** Python 3.12, FastAPI, SQLite (SQLAlchemy), Pandas, NumPy
- **ML / DL:** Scikit-learn, XGBoost, Random Forest, Isolation Forest, PyTorch (MLP, Autoencoder, 1D-CNN, LSTM)
- **Cryptography & Graph:** `cryptography`, `pycryptodome`, OpenSSL, NetworkX

---

## 2. Ten Navigation Areas (Module Blueprint)

### 1. Command Center
- **Purpose:** Executive & operational overview of enterprise quantum readiness, recent benchmark runs, discovery scans, and active alerts.
- **Features:** KPI summary cards (measured assets, quantum-vulnerable ratio, latest benchmark status), system health, quick-launch actions.
- **Data Sources:** SQLite aggregates from Planes 1, 3, 4, 7.
- **ML/DL Involvement:** Consumes Plane 7 risk/readiness scores (no fabricated scores in Phase 1).
- **Backend:** `GET /api/v1/health`, `GET /api/v1/summary`.
- **Frontend:** Tailwind KPI grid, Recharts distribution bar/donut charts.
- **Dependencies:** All core modules.
- **Testing:** API integration tests, empty-state rendering tests.

### 2. Crypto Intelligence
- **Purpose:** Authoritative interactive reference for classical vs. NIST PQC standards (FIPS 203/204/205), security categories, and migration mappings.
- **Features:** Side-by-side primitive comparison (KEM vs. DSA vs. AEAD), key/signature/ciphertext size explorer, deprecation timeline.
- **Data Sources:** Structured standards registry (`backend/app/crypto/standards.py`) aligned with `CRYPTOGRAPHIC_STANDARDS.md`.
- **ML/DL Involvement:** None (deterministic standards reference).
- **Backend:** `GET /api/v1/crypto/standards`.
- **Frontend:** Filterable comparison tables, Plotly grouped size comparison charts.
- **Dependencies:** `crypto` module.
- **Testing:** Schema validation against FIPS 203/204/205 constants.

### 3. Benchmark Laboratory
- **Purpose:** Reproducible empirical benchmarking of cryptographic primitives (latency, memory, key/signature/ciphertext sizes).
- **Features:** Select supported algorithms, configure repetitions, execute real crypto operations, inspect distribution stats, compare against Mendeley PQC reference data.
- **Data Sources:** Plane 1 (`bench_runs`, `bench_measurements`), Plane 2 (Mendeley PQC).
- **ML/DL Involvement:** Phase 2 latency/overhead regression (XGBoost/RF).
- **Backend:** `POST /api/v1/benchmark/run`, `GET /api/v1/benchmark/runs`.
- **Frontend:** Plotly box/violin plots for timing distributions, Recharts size-expansion charts.
- **Dependencies:** `benchmark`, `crypto`, `database`.
- **Testing:** Unit tests verifying real execution, statistical aggregation, and honest `supported=False` reporting.

### 4. AI Intelligence
- **Purpose:** Model registry, training/evaluation telemetry, and Explainable AI (XAI) feature attributions.
- **Features:** Model comparison, SHAP/feature-importance inspection, dataset provenance viewer, anomaly thresholds.
- **Data Sources:** Plane 2 (public datasets), Plane 7 (`ai_predictions`).
- **ML/DL Involvement:** XGBoost, Random Forest, Isolation Forest, MLP, Autoencoder.
- **Backend:** `backend/app/intelligence/` endpoints (Phase 2).
- **Frontend:** Plotly feature-importance & ROC/PR curves.
- **Dependencies:** `intelligence`, `data_ingestion`.
- **Testing:** Deterministic seed reproducibility tests, schema validation.

### 5. Crypto Asset Graph
- **Purpose:** Enterprise cryptographic asset discovery and X.509 certificate trust-graph intelligence.
- **Features:** Safe directory scanner launcher, dependency/config findings viewer, NetworkX certificate chain & blast-radius graph.
- **Data Sources:** Plane 3 (`discovery_scans`, `discovery_findings`), Plane 4 (CT logs / parsed X.509).
- **ML/DL Involvement:** Isolation Forest for anomalous certificate/trust-chain detection.
- **Backend:** `POST /api/v1/discovery/scan`, `GET /api/v1/graph/trust` (Phase 2).
- **Frontend:** Interactive graph visualization (Plotly network graph), severity filterable findings table.
- **Dependencies:** `discovery`, `certificate_analysis`, `graph_intelligence`.
- **Testing:** Secret-redaction tests, path-traversal prevention tests, X.509 parser tests.

### 6. Protocol and Hybrid Handshake Lab
- **Purpose:** Analyze TLS 1.3 handshake overhead, MTU fragmentation, and hybrid KEX (`X25519MLKEM768`) vs. classical handshakes.
- **Features:** Handshake byte-budget calculator, packet fragmentation simulator, encrypted flow metadata analysis (`CESNET-TLS22`).
- **Data Sources:** Plane 5 (`protocol_configs`), Plane 2 (`CESNET-TLS22`).
- **ML/DL Involvement:** 1D-CNN / LSTM for encrypted flow/cipher behavior classification.
- **Backend:** `backend/app/protocol/` (Phase 2–3).
- **Frontend:** Handshake sequence breakdown, Plotly packet/MTU charts.
- **Dependencies:** `protocol_simulation`, `crypto`, `benchmark`.
- **Testing:** Handshake size arithmetic unit tests against RFC/IETF specs.

### 7. Adaptive Migration Simulator
- **Purpose:** What-if enterprise migration planning across systems, balancing quantum risk reduction against latency, bandwidth, and engineering effort.
- **Features:** Phased roadmap generator, hybrid-transition modeling, prioritized asset migration queue.
- **Data Sources:** Planes 1, 3, 4, 8 (`sim_scenarios`).
- **ML/DL Involvement:** Multi-criteria risk/cost optimization & XGBoost cost predictors.
- **Backend:** `backend/app/migration/` (Phase 3).
- **Frontend:** Recharts timeline/cost-vs-risk trade-off charts.
- **Dependencies:** `migration_intelligence`, `discovery`, `benchmark`.
- **Testing:** Scenario determinism and constraint validation tests.

### 8. Quantum-Safe Integrity Lab
- **Purpose:** Software supply-chain integrity and quantum-safe code/artifact signing assessment.
- **Features:** Dependency audit against OSV & OpenSSF Malicious Packages, signature algorithm readiness (`ML-DSA` / `SLH-DSA`).
- **Data Sources:** Plane 2 (OSV, OpenSSF), Plane 3 (discovered manifests).
- **ML/DL Involvement:** Supply-chain risk scoring.
- **Backend:** `backend/app/integrity/` (Phase 2).
- **Frontend:** Dependency vulnerability & `MAL-*` match explorer.
- **Dependencies:** `digital_signature_integrity`, `discovery`, `data_ingestion`.
- **Testing:** OSV/OpenSSF parser tests with known CVE/MAL fixtures.

### 9. Side-Channel Research Lab
- **Purpose:** Empirical side-channel leakage research on power traces (ASCAD, ML-KEM/ML-DSA hardware traces).
- **Features:** Trace viewer, TVLA t-statistic leakage plots, 1D-CNN / Autoencoder leakage classifier evaluation.
- **Data Sources:** Plane 2 & Plane 6 (HDF5 trace datasets).
- **ML/DL Involvement:** 1D-CNN, MLP, Autoencoder.
- **Backend:** `backend/app/side_channel/` (Phase 3).
- **Frontend:** Plotly time-series power trace & t-test leakage plots.
- **Dependencies:** `side_channel`, `intelligence`.
- **Testing:** HDF5 chunk loader tests, TVLA math unit tests.

### 10. Reports and Research Insights
- **Purpose:** Exportable audit reports, reproducible experiment logs, and dataset provenance summaries.
- **Features:** JSON/Markdown/CSV export of benchmark runs, discovery scans, and migration plans.
- **Data Sources:** All planes + `experiments/runs/`.
- **ML/DL Involvement:** Summarizes model cards and XAI outputs.
- **Backend:** `backend/app/reporting/` (Phase 2–3).
- **Frontend:** Report preview & download controls.
- **Dependencies:** `reporting` and all data modules.
- **Testing:** Export format validity and redaction verification tests.


## 11. Decision Intelligence Engine (Phase 5.5)
- **Purpose:** Unify NIST standards, measured benchmarks, ML/DL predictions, enterprise inventory, trust graph, migration planning, and protocol trade-offs into an explainable recommendation and optimization workspace.
- **Backend (`backend/app/decision/`):** `recommender.py` (category-strict selection), `optimizer.py` (exact Pareto dominance & sensitivity), `agility.py` (readiness across SQLite + NetworkX), plus extended `migration/simulator.py` what-if budgets and `protocol/hybrid_kex.py` MTU/RTT trade-offs.
- **Frontend:** Dedicated **Decision Intelligence** page (`DecisionIntelligencePage.tsx`) with Recommendation Studio, Pareto-Front ScatterChart, Crypto-Agility BarChart, Migration What-If Simulator, Protocol Trade-Off BarChart, and Recommendation History.


## 12. Enterprise Crypto-Agility & PKIGRAPH Intelligence (Phase 5.6)
- **Backend (`backend/app/enterprise/`):** `inventory.py` (unified inventory, PEM/JSON imports, scan diffs), `exposure.py` (transparent quantum exposure scoring), `policy.py` (configurable policy profiles & evaluations).
- **PKIGRAPH (`backend/app/graph/engine.py`):** Extended with `enterprise_assets`, degree/betweenness centrality, dependency depth, and single-point-of-failure analysis.
- **Frontend:** Dedicated **Enterprise Crypto-Agility** page (`EnterpriseAgilityPage.tsx`) integrated with Decision Intelligence and Adaptive Migration Simulator.


## 13. PROTOGUARD: Advanced Hybrid Protocol & Network Intelligence (Phase 5.7)
- **Backend (`backend/app/protocol/`):** `protoguard.py` (capability matrix, live KEX & operation benchmarks), `network_sim.py` (6 configurable network scenarios & wire/MTU modeling), `compatibility.py` (compatibility checks, Pareto recommender, Phase 5.6 enterprise links).
- **Frontend:** Dedicated **PROTOGUARD: Protocol Intelligence** page (`ProtoguardPage.tsx`) with 9 integrated sections and JSON/CSV/PDF exports.


## 14. SIGNSENTRY: Digital Integrity & Signature Intelligence (Phase 5.8)
- **Backend (`backend/app/integrity/`):** `signsentry.py` (canonical detached envelopes, batch workflows, transparency log, signer trust separation, signature benchmarks & Pareto recommender) and strengthened `merkle.py` (SHA-256/SHA3-256 domain-separated batch trees & inclusion proofs).
- **Frontend:** Dedicated **SIGNSENTRY: Digital Integrity** page (`SignsentryPage.tsx`) with 11 integrated sections and JSON/CSV/PDF export controls.


## 15. LEAKLAB AI: Side-Channel Leakage & DL Intelligence (Phase 5.9)
- **Backend (`backend/app/side_channel/`):** `datasets.py` (catalog, acquisition guards, `.npz`/`.npy`/`.h5`/`.csv` validator), `stats.py` (preprocessing, TVLA, SNR, NICV), `ml_dl.py` (group-aware classical ML & CPU PyTorch `mlp`/`1d_cnn`/`autoencoder`, async jobs, attribution, defensive assessments).
- **Frontend:** Dedicated **LEAKLAB AI: Side-Channel** page (`LeaklabPage.tsx`) with 12 integrated sections and JSON/PDF exports.


## 16. QUANTUMSHIELD RESEARCH HUB (Phase 5.10)
- **Backend (`backend/app/research/`):** `hub.py` (unified experiment discovery, dataset readiness, reproducibility reruns, compatible/incompatible comparison, evidence quality, model lineage, analytics) and `workflows.py` (cross-module workflow orchestration & consolidated project reporting).
- **Frontend:** Dedicated **RESEARCH HUB: Unified Hub** page (`ResearchHubPage.tsx`) integrating all Phases 1–5.9 laboratories.


## 17. Final Enterprise Integration & Production Readiness (Phase 5.11)
- **Enterprise Risk Correlation (`backend/app/enterprise/risk.py`):** Unified Command Center & explainable cross-module risk correlation.
- **Safe Dataset Streaming & Subsets (`backend/app/side_channel/datasets.py`):** Verified `AES_HD` (`495.15 MB`, Zenodo `19627220`, `CC-BY-4.0`) with disk-space check, streaming `.part` download, MD5/SHA-256 verification, and reproducible subsetting.
- **Audit Hardening:** Deduplicated unified experiment counts, synthetic-subset provenance propagation, and idempotent workflow retry.
