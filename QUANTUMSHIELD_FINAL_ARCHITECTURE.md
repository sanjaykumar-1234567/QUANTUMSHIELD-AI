# QUANTUMSHIELD AI — FINAL ARCHITECTURE

## 1. System Overview

QUANTUMSHIELD AI is a modular, full-stack research and enterprise crypto-agility platform running across:
- **Frontend**: React 18 + Vite + TypeScript + Tailwind CSS + Recharts/Plotly (`16` routed pages in `frontend/src/App.tsx`, typed API client in `frontend/src/services/api.ts`).
- **Backend**: Python 3.12 + FastAPI (`148` OpenAPI paths / `153` HTTP operations across `13` API router modules in `backend/app/api/routers/`).
- **Persistence**: SQLite (`51` tables in `/app/state/quantumshield.db`) + versioned model/audit/dataset artifacts on the `quantumshield-data` Docker volume (`/app/state`).
- **Cryptographic & ML Runtimes**:
  - `liboqs 0.17.0` (Docker Linux container `quantumshield-pqc`) for FIPS 203 (`ML-KEM`), FIPS 204 (`ML-DSA`), FIPS 205 (`SLH-DSA`).
  - Python `cryptography` for RSA, ECDSA, X25519, AES-GCM, SHA-256/SHA3-256, and X.509 parsing.
  - `XGBoost`, `PyTorch` (CPU), `NumPy`/`SciPy`, and `NetworkX` for ML/DL, side-channel statistics, and trust-graph analytics.

## 2. Backend Module Map (`backend/app/`)

| Package | Responsibility | Key Router(s) |
|---|---|---|
| `core/`, `database/` | Config (`Settings`), SQLite schema & session lifecycle | `health`, `summary` |
| `crypto/`, `benchmark/` | NIST PQC & classical algorithm catalog + reproducible benchmarking | `benchmark.py` |
| `protocol/` | PROTOGUARD hybrid KEX (`X25519 + ML-KEM`), compatibility, network simulation | `protocol.py` |
| `certificates/`, `discovery/`, `graph/`, `enterprise/` | X.509/CT analysis, read-only asset discovery, NetworkX PKIGRAPH, policies & exposure | `certificates.py`, `assets.py`, `graph.py`, `enterprise.py` |
| `integrity/` | SIGNSENTRY signing, detached envelopes, batch verify, Merkle trees, OSV findings | `integrity.py` |
| `side_channel/` | LEAKLAB AI dataset catalog/acquisition, TVLA/SNR/NICV, ML/DL, Phase 5.12 `AES_HD` audit | `side_channel.py` |
| `intelligence/`, `decision/`, `migration/` | Classical ML & PyTorch DL registry, Pareto optimization, wave-based migration simulator | `ai.py`, `decision.py`, `migration.py` |
| `research/` | Research Hub projects, experiment linking, config snapshots, reproducibility, reports | `research.py`, `reports.py` |

## 3. Frontend Page Map (`frontend/src/pages/`)

1. `CommandCenterPage.tsx` — Executive KPIs, health, PQC capabilities
2. `CryptoIntelligencePage.tsx` — NIST FIPS 203/204/205 & classical standards
3. `BenchmarkLabPage.tsx` — Live PQC/classical benchmarks & history
4. `AiIntelligencePage.tsx` — Model registry, TreeSHAP, classical ML vs PyTorch DL comparison
5. `DecisionIntelligencePage.tsx` — Algorithm recommender & Pareto front
6. `EnterpriseAgilityPage.tsx` — Asset inventory, policies, exposure & readiness
7. `AssetGraphPage.tsx` — Interactive PKIGRAPH & certificate/dependency explorer
8. `MigrationSimPage.tsx` — Dependency-aware wave & strategy simulator
9. `ProtocolLabPage.tsx` & `ProtoguardPage.tsx` — Hybrid KEX & network overhead modelling
10. `IntegrityLabPage.tsx` & `SignsentryPage.tsx` — Hashing, PQC signatures, Merkle proofs & transparency log
11. `SideChannelLabPage.tsx` & `LeaklabPage.tsx` — Side-channel ingestion, TVLA/SNR/NICV, DL & Phase 5.12 `AES_HD` audit
12. `ResearchHubPage.tsx` & `ReportsPage.tsx` — Unified experiments, reproducibility & CSV/JSON/PDF exports
