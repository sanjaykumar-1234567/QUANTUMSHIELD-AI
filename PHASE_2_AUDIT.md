# PHASE 2 AUDIT — QUANTUMSHIELD AI

**Audit Date:** 2026-12-17  
**Workspace:** `c:\projects new\QUANTUMSHIELD`

---

## 1. Status Classification

### 1. Implemented and Tested
1. **Live Benchmark Laboratory & Safe `liboqs` Integration (`backend/app/benchmark/`):**
   - `warmup_iterations`, `repetitions`, `ops_per_sec`, `peak_memory_kb` (`tracemalloc`), `process_rss_kb` (`psutil`), and `verified` correctness checks implemented and tested (`test_benchmark_persistence_and_retrieval`).
   - `liboqs-python==0.17.0` integrated with pre-check `_has_oqs_shared_lib()` and `(Exception, SystemExit)` guard (`test_pqc_capability_detection_does_not_crash`).
   - Classical benchmarks (`RSA-2048/3072/4096`, `ECDSA-P256`, `X25519`, `AES-128/256-GCM`) execute real cryptographic operations and persist to SQLite.
2. **X.509 Certificate Analysis (`backend/app/certificates/parser.py`):**
   - Parses PEM/DER X.509 certificates, extracts subject/issuer/serial/validity/SANs/key usage/algorithms/SHA-256 fingerprint, flags expired/expiring/self-signed/weak/classical-vulnerable certificates, and rejects private key inputs (`test_x509_parsing_expiry_and_private_key_rejection`).
3. **Content-Aware Cryptographic Asset Discovery (`backend/app/discovery/scanner.py`):**
   - Content-aware private key exclusion regardless of file extension (`test_content_aware_secret_exclusion_regardless_of_extension`), plus `X25519`, `RSA`, `ECC/ECDSA`, `AES`, `TLS` detection and SQLite `crypto_assets` persistence.
4. **NetworkX Trust & Dependency Graph (`backend/app/graph/engine.py`):**
   - Builds provenance-tracked `DiGraph` from SQLite records, computes degree/betweenness centrality, high-impact nodes, and migration bottlenecks (`test_graph_build_and_ai_experiments`).
5. **Software Supply-Chain Integrity (`backend/app/integrity/`):**
   - Parses `requirements.txt`, `pyproject.toml`, `package.json`, `package-lock.json`; separates OSV vulnerabilities (`source="osv"`) from OpenSSF Malicious Packages (`source="openssf_malicious"`, `MAL-*`); persists findings (`test_manifest_parsing_and_integrity_persistence`).
6. **Explainable AI Baseline (`backend/app/intelligence/`):**
   - Core `xgboost.train` (`reg:squarederror`) latency regression baseline with deterministic seed (`42`), train/test split, `mae_ms`/`rmse_ms`/`r2`/mean-baseline comparison, and native XGBoost TreeSHAP (`pred_contribs=True`) explanations (`test_graph_build_and_ai_experiments`).
   - Dataset suitability audit (`audit_ai_datasets`) and Modified Z-Score (MAD) anomaly detection.
7. **SQLite Safe Schema Migration (`backend/app/database/session.py`):**
   - Non-destructive `CREATE TABLE IF NOT EXISTS` + `ALTER TABLE` migrations preserving Phase 1 tables and adding `crypto_assets`, `certificate_sources`, `certificates`, `graph_snapshots`, `software_dependencies`, `vulnerability_findings`, `ai_experiments`, `ai_predictions`.
8. **Modular FastAPI API & Frontend Build:**
   - Verified `/api/v1/health` (`0.2.0-phase2`) and `/api/v1/summary` against live `uvicorn`.
   - Verified `frontend` production build (`tsc -b && vite build` → `dist/assets/index-W_UlBgRX.js`, 0 TypeScript/Vite errors).

### 2. Implemented but Not Fully Tested
1. **Live `crt.sh` CT-Log Ingestion (`backend/app/certificates/ct_ingest.py`):**
   - Implemented with FQDN validation, 25-record cap, and HTTP 429/offline handling; offline sample fixture (`ct_sample.json`) tested, live `crt.sh` network call not run in automated pytest to avoid external flakiness.
2. **Live `liboqs` Execution Path (`_benchmark_oqs_kem`, `_benchmark_oqs_sig`):**
   - Implemented for `ML-KEM-512/768/1024`, `ML-DSA-44/65/87`, and `SLH-DSA` using `liboqs-python==0.17.0`; not executed on this Windows host because `oqs.dll` is not present (see Section 4).
3. **Interactive Browser Click-Through of Upgraded React Views:**
   - TypeScript & Vite production build verified; live browser E2E click testing of all 6 active UI tabs not run.

### 3. Documented Only (Phase 3)
- Protocol & Handshake Lab, Adaptive Migration Simulator, Quantum-Safe Integrity Lab (dedicated UI), Side-Channel Research Lab (PyTorch 1D-CNN/Autoencoder).

### 4. Blocked by Environment or External Dependency
1. **`liboqs` C Shared Library (`oqs.dll`) on Windows Host:**
   - `cmake` is not installed on this Windows host, so `liboqs-python` cannot auto-compile `liboqs` 0.17.0 locally. Fallback preserves classical benchmarks and reports `supported=False` honestly. Provided [Dockerfile.pqc](Dockerfile.pqc) for Linux/WSL2 execution.
2. **`scikit-learn` (`murmurhash.pyd`) Blocked by Windows Application Control:**
   - Avoided by using `xgboost.train` + `numpy` + native TreeSHAP (`pred_contribs=True`).

---

## 2. Verification Summary
- **Backend Tests:** `.\backend\.venv\Scripts\python.exe -m pytest backend\tests\test_phase1.py backend\tests\test_phase2.py -v` → **11 passed in 10.93s**
- **Frontend Build:** `Set-Location frontend; npm run build` → **exit 0 (built in 5.56s)**
- **Live API:** `GET /api/v1/health` → `0.2.0-phase2`, `database: connected`; `GET /api/v1/summary` → HTTP 200
