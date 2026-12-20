# API Reference — QUANTUMSHIELD AI (Phase 3)

Base URL: `/api/v1` (Docker PQC: `http://localhost:8001/api/v1`, Local Dev: `http://127.0.0.1:8000/api/v1`)

## Core & Summary
- `GET /api/v1/health` — Service & SQLite connection status (`0.5.2-phase5`)
- `GET /api/v1/summary` — Live SQLite counts across all 12 platform counters
- `GET /api/v1/crypto/standards` — Authoritative NIST FIPS 203/204/205 & classical registry

## AI Model Registry & Inference
- `GET /api/v1/ai/models` — List registered versioned models (`.ubj` + SHA-256 + provenance)
- `GET /api/v1/ai/models/{model_id}` — Retrieve model details, metrics, and JSON sidecar
- `POST /api/v1/ai/predict` — Run schema-validated inference (`xgboost` or `random_forest`) with attributions
- `GET /api/v1/ai/predictions` — Retrieve persisted prediction history from `ai_predictions`
- `POST /api/v1/ai/experiments/random-forest` — Train & register Pure-NumPy Random Forest Regressor
- `POST /api/v1/ai/experiments/isolation-forest` — Train & register Isolation Forest anomaly detector
- `POST /api/v1/ai/compare` — Side-by-side comparison (XGBoost vs. Random Forest vs. Ridge vs. Mean)
- `GET /api/v1/ai/anomalies/history` — Retrieve persisted Isolation Forest anomaly runs
- `GET /api/v1/ai/dl/capabilities` — Check PyTorch CPU availability & version
- `POST /api/v1/ai/dl/mlp/train`, `POST /api/v1/ai/dl/mlp/predict` — Train & run PyTorch MLP latency inference
- `POST /api/v1/ai/dl/autoencoder/train` — Train PyTorch Autoencoder & evaluate reconstruction anomalies
- `GET /api/v1/ai/dl/models`, `GET /api/v1/ai/dl/experiments`, `GET /api/v1/ai/dl/side-channel-readiness`

## Reports & Exports
- `GET /api/v1/reports/compile` — Compile separated Measured, AI, and Simulated JSON report
- `GET /api/v1/reports/export.csv` — Download tabular CSV of measured benchmark runs
- `GET /api/v1/reports/export.pdf` — Download generated PDF 1.4 research & audit report

## Benchmark Laboratory
- `GET /api/v1/benchmark/capabilities` — Live `liboqs` availability & enabled ML-KEM / ML-DSA / SLH-DSA mechanisms
- `POST /api/v1/benchmark/run` — Execute reproducible classical & PQC benchmarks (persisted in `bench_runs` / `bench_measurements`)
- `GET /api/v1/benchmark/runs` — Retrieve historical benchmark runs

## Hybrid TLS & Protocol Lab
- `POST /api/v1/protocol/hybrid-kex` — Execute `classical_x25519`, `pqc_mlkem768`, or `hybrid_x25519_mlkem768` (HKDF-SHA256 + tamper check + simulated RTT/MTU framing)
- `POST /api/v1/protocol/compare` — Compare all 3 modes side-by-side
- `GET /api/v1/protocol/history` — Retrieve persisted protocol experiments

## Quantum-Safe Integrity & Supply Chain
- `POST /api/v1/integrity/sign-artifact` — Compute SHA-256 + SHA3-256, build Merkle tree, sign & verify (`ML-DSA`, `SLH-DSA`, `ECDSA-P256`, `RSA-2048`), and run tamper rejection test
- `GET /api/v1/integrity/artifacts` — List signed artifacts (private keys never persisted/returned)
- `POST /api/v1/integrity/scan-manifest` | `POST /api/v1/integrity/sample-scan` — OSV & OpenSSF Malicious Packages scan
- `GET /api/v1/integrity/findings` — List vulnerability & `MAL-*` findings

## Adaptive PQC Migration Simulator
- `POST /api/v1/migration/simulate` — Simulate `no_migration`, `immediate`, `phased`, or `hybrid_transition`
- `POST /api/v1/migration/compare` — Compare all 4 strategies over SQLite or user-supplied inventory
- `GET /api/v1/migration/scenarios` — List saved migration scenarios

## Side-Channel Research Lab
- `GET /api/v1/side-channel/datasets` — List local `.h5`/`.npz`/`.npy` trace files & ASCAD/PQC acquisition guide
- `POST /api/v1/side-channel/analyze` — Bounded trace load, z-score normalization, Welch's TVLA t-test, and train/val baseline
- `GET /api/v1/side-channel/experiments` — List side-channel experiments

## Certificates, Assets, Graph & AI
- `POST /api/v1/certificates/parse`, `POST /api/v1/certificates/ct-ingest`, `POST /api/v1/certificates/ct-sample`, `GET /api/v1/certificates/list`
- `POST /api/v1/assets/scan`, `GET /api/v1/assets/list`
- `POST /api/v1/graph/build`, `GET /api/v1/graph/latest`
- `GET /api/v1/ai/datasets`, `POST /api/v1/ai/experiments/latency`, `POST /api/v1/ai/experiments/migration-priority`, `POST /api/v1/ai/experiments/anomalies`, `GET /api/v1/ai/experiments`


## Phase 5.5 — Decision Intelligence Engine (`/api/v1/decision/*`)
- `POST /api/v1/decision/recommend` — Category-strict algorithm recommendation (`kem_or_kex`, `signature`, `symmetric_aead`, `hashing`) using NIST FIPS 203/204/205 constraints, measured `bench_runs`, and active ML latency fallback.
- `GET /api/v1/decision/recommendations` — List persisted recommendation history.
- `POST /api/v1/decision/optimize` — Multi-objective Pareto-front optimization (`latency_ms`, `public_key_bytes`, `artifact_bytes`, `migration_complexity`, `quantum_score`) with 2× latency sensitivity check.
- `GET /api/v1/decision/optimizations` — List persisted optimization runs.
- `POST /api/v1/decision/agility` — Compute and persist enterprise crypto-agility readiness assessment across discovered assets, certificates, dependencies, vulnerabilities, benchmarks, and trust graph.
- `GET /api/v1/decision/agility/latest` — Retrieve latest persisted crypto-agility assessment.
- `POST /api/v1/decision/what-if` — Run constraint-aware migration simulation with `max_effort_days` budget and optional `daily_rate_usd` cost assumptions.
- `POST /api/v1/decision/protocol-tradeoffs` — Compare X25519, ML-KEM-512/768/1024, and Hybrid X25519+ML-KEM-768 across measured sizes/timings and simulated RTT/TCP fragmentation.


## Phase 5.6 — Enterprise Crypto-Agility & PKIGRAPH (`/api/v1/enterprise/*` & Decision Link)
- `GET /api/v1/enterprise/assets` — Filterable enterprise cryptographic inventory (`algorithm_family`, `asset_category`).
- `POST /api/v1/enterprise/scan` — Safe read-only directory scan with inventory sync and historical diff tracking.
- `POST /api/v1/enterprise/import-certs` — Import PEM X.509 certificate bundles (rejects private keys).
- `POST /api/v1/enterprise/import-inventory` — Import structured JSON inventory records with secret redaction.
- `GET /api/v1/enterprise/history` — Continuous inventory change monitoring diff history.
- `POST /api/v1/enterprise/exposure` — Evidence-based quantum exposure assessment with transparent formula and category separation.
- `GET /api/v1/enterprise/policies` & `POST /api/v1/enterprise/policies` — Manage enterprise crypto-agility policy profiles.
- `POST /api/v1/enterprise/policies/evaluate` & `GET /api/v1/enterprise/policies/evaluations` — Evaluate inventory against policies and inspect violation history.
- `POST /api/v1/enterprise/pkigraph/build` — Build PKIGRAPH with degree centrality, betweenness centrality, dependency depth, and bottlenecks.
- `POST /api/v1/enterprise/readiness` — Compute 7-dimension enterprise readiness and coverage assessment.
- `POST /api/v1/decision/enterprise-recommend` — Feed enterprise inventory, PKIGRAPH, and policies into Phase 5.5 Decision Intelligence.


## Phase 5.7 — PROTOGUARD Protocol & Network Intelligence (`/api/v1/protocol/*`)
- `GET /api/v1/protocol/capabilities` & `GET /api/v1/protocol/algorithms` — Algorithm capability matrix (Classical, ML-KEM, Hybrid).
- `POST /api/v1/protocol/execute` — Execute live key establishment with shared-secret verification, tamper rejection, and malformed input rejection.
- `POST /api/v1/protocol/benchmark` — Operation-level benchmarking (`keygen`, `exchange`/`encaps`, `decaps`, `kdf_derive`) with median/mean/std/P95/P99.
- `GET /api/v1/protocol/experiments` — Retrieve persisted benchmarks, simulations, compatibility checks, and recommendations.
- `POST /api/v1/protocol/handshake/simulate`, `GET /api/v1/protocol/network/profiles`, `POST /api/v1/protocol/network/compare` — Non-double-counting wire/MTU/RTT simulation & scenario comparison.
- `POST /api/v1/protocol/compatibility` & `POST /api/v1/protocol/recommend` — Evidence-based compatibility & Pareto-front protocol recommendation.
- `GET /api/v1/protocol/enterprise` & `POST /api/v1/protocol/enterprise/{asset_id}` — Link protocol evidence to Phase 5.6 enterprise assets.
- `GET /api/v1/protocol/export.{json,csv,pdf}` — Export PROTOGUARD benchmarks, simulations, compatibility, and recommendations.


## Phase 5.8 — SIGNSENTRY Digital Integrity & Signature Intelligence (`/api/v1/integrity/*`)
- `GET /api/v1/integrity/capabilities` & `GET /api/v1/integrity/algorithms` — Signature algorithm capability matrix (ML-DSA-44/65/87, SLH-DSA-SHA2-*, ECDSA-P256, RSA-2048/3072).
- `POST /api/v1/integrity/hash`, `POST /api/v1/integrity/sign`, `POST /api/v1/integrity/verify`, `GET /api/v1/integrity/envelopes` — Canonical detached envelope signing (`signsentry.envelope.v1`) and independent verification.
- `POST /api/v1/integrity/batch/sign` & `POST /api/v1/integrity/batch/verify` — Batch signing and verification with partial failure/missing reporting.
- `POST /api/v1/integrity/merkle/build`, `POST /api/v1/integrity/merkle/proof`, `POST /api/v1/integrity/merkle/verify` — Configurable SHA-256 / SHA3-256 domain-separated Merkle trees and inclusion proofs.
- `POST /api/v1/integrity/transparency/append`, `GET /api/v1/integrity/transparency/verify`, `GET /api/v1/integrity/transparency/history` — Append-only hash-chained transparency log and checkpoint verification.
- `POST /api/v1/integrity/certificates/assess` — Certificate-based signer trust separation.
- `POST /api/v1/integrity/benchmark` & `POST /api/v1/integrity/recommend` — Operation-level signature benchmarking and Pareto-front recommender.
- `GET /api/v1/integrity/enterprise` & `POST /api/v1/integrity/enterprise/{asset_id}` — Link detached envelopes to Phase 5.6 enterprise assets.
- `GET /api/v1/integrity/export.{json,csv,pdf}` — Export SIGNSENTRY envelopes, benchmarks, and transparency verification reports.


## Phase 5.9 — LEAKLAB AI Side-Channel Research & DL (`/api/v1/side-channel/*`)
- `GET /api/v1/side-channel/catalog` & `POST /api/v1/side-channel/datasets/acquire` — Public dataset catalog and explicit-confirmation acquisition workflow.
- `POST /api/v1/side-channel/datasets/register`, `GET /api/v1/side-channel/datasets/{dataset_id}/{inspect,preview}` — Memory-aware `.npz`/`.npy`/`.h5`/`.csv` validation and preview.
- `POST /api/v1/side-channel/preprocessing` — Persist signal preprocessing configurations.
- `POST /api/v1/side-channel/analysis/{tvla,snr,nicv}` — Welch TVLA, SNR, and NICV leakage analysis with region detection.
- `POST /api/v1/side-channel/experiments/train`, `GET /api/v1/side-channel/jobs/{job_id}`, `GET /api/v1/side-channel/experiments/compare` — Group-aware classical ML & CPU PyTorch DL (`mlp`, `1d_cnn`, `autoencoder`) training and comparison.
- `GET /api/v1/side-channel/models`, `POST /api/v1/side-channel/assessments`, `GET /api/v1/side-channel/reports.{json,pdf}` — Registered side-channel models, defensive assessments, and exports.


## Phase 5.10 — QUANTUMSHIELD RESEARCH HUB (`/api/v1/research/*`)
- `GET /api/v1/research/overview`, `GET /api/v1/research/analytics`, `GET /api/v1/research/models` — Cross-domain research counts, provenance distribution, and unified `ai_models` lineage.
- `GET/POST /api/v1/research/projects`, `GET/PATCH /api/v1/research/projects/{project_id}`, `POST /api/v1/research/projects/{project_id}/experiments` — Research project management and experiment linking.
- `GET /api/v1/research/experiments`, `GET /api/v1/research/experiments/{experiment_id}` — Unified cross-module experiment registry.
- `GET /api/v1/research/datasets`, `GET /api/v1/research/datasets/readiness` — Dataset provenance and acquisition readiness (`ascad_v1_acquired=false`).
- `GET/POST /api/v1/research/configurations`, `POST /api/v1/research/reproduce`, `POST /api/v1/research/compare`, `POST /api/v1/research/evidence/assess` — Snapshots, non-destructive reruns, compatibility-checked comparisons, and evidence quality.
- `GET /api/v1/research/workflows`, `POST /api/v1/research/workflows/{workflow_type}/execute`, `GET /api/v1/research/workflows/{workflow_id}/status` — Cross-module research workflows.
- `POST /api/v1/research/reports`, `GET /api/v1/research/reports/export.{csv,pdf}` — Consolidated 13-section project reports and exports.


## Phase 5.11 — Final Enterprise Integration, Risk Correlation & Dataset Subsetting
- `GET /api/v1/enterprise/command-center` — Unified persisted posture across inventory, certificates, supply chain, policy compliance, readiness, protocol compatibility, digital integrity, and research evidence.
- `POST /api/v1/enterprise/risks/correlate` — Cross-module explainable risk correlation distinguishing quantum migration exposure from confirmed compromises.
- `POST /api/v1/side-channel/datasets/{dataset_id}/subset` — Create reproducible bounded `.npz` working subsets with original & subset SHA-256 checksums.
- `POST /api/v1/research/workflows/{workflow_id}/retry` — Idempotent retry/recovery for Research Hub workflows (including `workflow_d_side_channel_research`).
