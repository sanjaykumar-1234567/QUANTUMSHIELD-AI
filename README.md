# QUANTUMSHIELD AI

**An Integrated Hybrid Intelligence Platform for Post-Quantum Cryptographic Security, Enterprise Crypto-Agility and Adaptive Migration Intelligence.**

## Current Status: Phase 5.16 Complete (Verified Release Baseline)

All **19** sidebar modules are implemented, routed, and integrated across the FastAPI backend (`155+` operations) and React/Vite/TypeScript frontend:

1. Command Center (`CommandCenterPage.tsx`)
2. Research Hub (`ResearchHubPage.tsx`)
3. Enterprise Crypto-Agility (`EnterpriseAgilityPage.tsx`)
4. Decision Intelligence (`DecisionIntelligencePage.tsx`)
5. Crypto Intelligence (`CryptoIntelligencePage.tsx`)
6. Benchmark Laboratory (`BenchmarkLabPage.tsx` — Classical + native `liboqs 0.17.0` ML-KEM, ML-DSA, SLH-DSA)
7. AI Intelligence (`AiIntelligencePage.tsx` — XGBoost, Random Forest, Isolation Forest, PyTorch MLP & Autoencoder, TreeSHAP)
8. Crypto Asset Graph (`AssetGraphPage.tsx` — NetworkX PKIGRAPH trust & dependency graph)
9. Protocol & Handshake Lab (`ProtocolLabPage.tsx`)
10. PROTOGUARD: Protocol Intelligence (`ProtoguardPage.tsx` — Hybrid KEX, MTU/loss simulation, Cryptographic Attack Simulation Lab, PQC Interoperability & Conformance Lab)
11. Adaptive Migration Simulator (`MigrationSimPage.tsx`)
12. Migration Digital Twin (`DigitalTwinPage.tsx` — Live inventory twin, scenario comparison, wave planning)
13. Cryptographic BOM (CBOM) (`CbomPage.tsx` — CycloneDX 1.6-compatible generation, schema validation, SHA-256 snapshotting, import/export & diff)
14. Crypto-Agility Policies (`PolicyEnginePage.tsx` — Policy templates, versioned evaluation, isolated what-if simulation)
15. Quantum-Safe Integrity Lab (`IntegrityLabPage.tsx`)
16. SIGNSENTRY: Digital Integrity (`SignsentryPage.tsx` — Detached envelopes, batch verify, Merkle proofs & transparency log)
17. Side-Channel Research Lab (`SideChannelLabPage.tsx`)
18. LEAKLAB AI: Side-Channel (`LeaklabPage.tsx` — Real `AES_HD` 50,000-trace validation, TVLA/SNR/NICV, split-protocol audit)
19. Reports & Insights (`ReportsPage.tsx`)

## Quick Start

### 1. Native PQC Docker Backend (`liboqs 0.17.0` + CPU PyTorch on `http://localhost:8001`)
```powershell
docker build -f Dockerfile.pqc -t quantumshield-pqc .
docker rm -f quantumshield-pqc
docker run -d --name quantumshield-pqc -p 8001:8000 -v quantumshield-data:/app/state -e STATE_DIR=/app/state -e DATABASE_URL=sqlite:////app/state/quantumshield.db quantumshield-pqc
```

### 2. Local Windows Backend (Classical Fallback on `http://127.0.0.1:8000`)
```powershell
.\backend\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000
```

### 3. Frontend (`http://127.0.0.1:5173`)
```powershell
Set-Location frontend
npm run dev
```
*(Use the backend selector in the left sidebar to switch between `http://localhost:8001` and `http://127.0.0.1:8000`.)*

### 4. Tests & Production Build
Tests run automatically in an isolated temporary database and `STATE_DIR` via `backend/tests/conftest.py`:
```powershell
.\backend\.venv\Scripts\python.exe -m pytest backend\tests\ -q
docker exec -e PYTHONPATH=/app/backend quantumshield-pqc pytest -q /app/backend/tests
Set-Location frontend ; npm run build
```

## Phase 5.16 Verification Status
- **Backend Tests:** `47/47` passed on Windows (`pytest`) and `47/47` passed in Docker `quantumshield-pqc` (`liboqs 0.17.0` + `torch` CPU).
- **Frontend:** Production build (`tsc -b && vite build`) passes cleanly (`464` modules) with all 19 sidebar entries independently scrollable and accessible.
- **Persistence:** `quantumshield-data` Docker volume (`/app/state/quantumshield.db`, `PRAGMA integrity_check = ok`) preserves SQLite records, registered ML/DL artifacts, `AES_HD` dataset, CBOM snapshots, and research reports across container replacement.

## Key Audit & Research Reports
- [PHASE_5_16_COMPREHENSIVE_AUDIT_REPORT.md](PHASE_5_16_COMPREHENSIVE_AUDIT_REPORT.md)
- [PHASE_5_16_REMAINING_WORK_REPORT.md](PHASE_5_16_REMAINING_WORK_REPORT.md)
- [PHASE_5_15_IMPLEMENTATION_REPORT.md](PHASE_5_15_IMPLEMENTATION_REPORT.md)
- [PHASE_5_13_MASTER_AUDIT_REPORT.md](PHASE_5_13_MASTER_AUDIT_REPORT.md)
- [AES_HD_SCIENTIFIC_VALIDATION_REPORT.md](AES_HD_SCIENTIFIC_VALIDATION_REPORT.md)
