# Implementation Roadmap — QUANTUMSHIELD AI

## Phase 1: Research Foundation, Dataset Intelligence & System Architecture (Complete)
- Modular monorepo, NIST FIPS 203/204/205 standards inventory, verified dataset audit, SQLite & FastAPI shell, classical benchmark runner, safe read-only discovery, React + Vite + TypeScript + Tailwind shell.

## Phase 2: Live PQC, Enterprise Intelligence, Integrity & Initial Hybrid AI (Complete)
- `liboqs-python` 0.17.0 integration + `Dockerfile.pqc`, X.509 parser & CT ingestion, NetworkX trust graph, OSV/OpenSSF supply-chain integrity, XGBoost + TreeSHAP latency regression & MAD anomaly detection.

## Phase 3: Core Post-Quantum Research Modules, Hybrid Cryptography & Full Dashboard (Complete)
- [x] `SLH-DSA` (`SLH_DSA_PURE_*`) NIST parameter mapping in benchmark runner.
- [x] Hybrid TLS & Protocol Lab (`classical_x25519`, `pqc_mlkem768`, `hybrid_x25519_mlkem768` HKDF-SHA256 composition + tamper rejection + simulated RTT/MTU framing).
- [x] Quantum-Safe Integrity Lab (SHA-256 + SHA3-256, Merkle tree & inclusion proof verification, ML-DSA/SLH-DSA/ECDSA/RSA signing, tamper detection).
- [x] Adaptive PQC Migration Simulator (`no_migration`, `immediate`, `phased`, `hybrid_transition` + dependency-aware roadmap).
- [x] Defensive Side-Channel Research Lab (bounded `.h5`/`.npz`/`.npy` trace loading, z-score normalization, Welch's TVLA t-test, train/val baseline).
- [x] AI Migration Priority Prediction baseline (`XGBRegressor` + TreeSHAP).
- [x] All 10 React dashboard pages live with backend selector (`:8001` Docker PQC / `:8000` Local).

## Phase 4 & 5: Validation, Reporting, Persistent Registry & Deep Learning (Complete)
- [x] Group-aware CV, Ridge/Mean baselines, TreeSHAP consistency checks, JSON/CSV/PDF reports.
- [x] Persistent `.ubj` / `.json` / `.pt` model registry with SHA-256 checksums, manifests, and `/api/v1/ai/predict`.
- [x] Pure-NumPy Random Forest & Isolation Forest + side-by-side comparison.
- [x] PyTorch CPU (`2.16.0+cpu`) MLP & Autoencoder in Docker + 1D-CNN side-channel readiness interface.

- [x] Phase 5.5: Decision Intelligence Engine (Algorithm Recommender, Multi-Objective Pareto Optimizer, Crypto-Agility Assessment, Migration What-If, Protocol Trade-Offs, Decision Intelligence UI).

- [x] Phase 5.6: Enterprise Crypto-Agility & PKIGRAPH Intelligence (Unified Enterprise Inventory, PKIGRAPH Centrality & Depth, Quantum Exposure Scoring, Policy Engine, Continuous Change Monitoring, Decision Intelligence Integration, Enterprise Crypto-Agility UI).

- [x] Phase 5.7: PROTOGUARD Advanced Hybrid Protocol & Network Intelligence (Capability Matrix, Classical/PQC/Hybrid KEX & Operation Benchmarks, Wire/MTU Handshake Simulation, Network Scenarios, Compatibility, Pareto Recommender, Enterprise Links, Exports, UI).

- [x] Phase 5.8: SIGNSENTRY Advanced Digital Integrity & Signature Intelligence (Canonical Detached Envelopes, Batch Workflows, Configurable Merkle Lab, Transparency Log, Signer Trust Separation, Signature Benchmarks, Pareto Recommender, Enterprise Links, Exports, UI).

- [x] Phase 5.9: LEAKLAB AI Advanced Side-Channel Leakage Research & Deep Learning Intelligence (Dataset Catalog & Acquisition Guards, TVLA/SNR/NICV Statistical Lab, Train-Only Preprocessing, Classical ML & PyTorch 1D-CNN/MLP/Autoencoder, Async Jobs, Attribution, Defensive Assessments, UI).

- [x] Phase 5.10: QUANTUMSHIELD RESEARCH HUB (Unified Experiment Registry, Project Manager, Dataset Provenance & Readiness, Reproducibility Lab, Compatible/Incompatible Comparison, Cross-Module Workflows, Evidence Quality, Model Lineage, Research Analytics, Consolidated Reports, UI).

- [x] Phase 5.11: Final Integration, Real-Data Research Readiness (`AES_HD` verified catalog & streaming pipeline), Unified Enterprise Command Center, Cross-Module Risk Correlation, Workflow D + Retry, Research Hub Audit Fixes, and Final Production Verification.
