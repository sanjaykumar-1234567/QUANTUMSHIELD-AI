# Security & Limitations — QUANTUMSHIELD AI

## 1. Security Guarantees
- **Read-Only Discovery:** Never modifies or executes scanned files; refuses filesystem roots.
- **Content-Aware Secret Exclusion:** Rejects/redacts `PRIVATE KEY-----`, `OPENSSH PRIVATE KEY`, `PuTTY-User-Key-File`, and `PGP PRIVATE KEY` regardless of file extension, plus inline passwords/tokens/API keys.
- **Certificate Parser:** Refuses any PEM/DER input containing private-key headers.
- **Bounded Network Queries:** `crt.sh` and `osv.dev` queries use strict timeouts, domain/manifest validation, caching, and offline fallbacks.

## 2. Known Limitations
- **liboqs on Windows:** Native `liboqs` C compilation requires CMake + MSVC; when unavailable, PQC benchmarks report `supported=False` and classical benchmarks continue normally.
- **Windows Application Control:** Blocks unsigned `.pyd` files in `sqlalchemy` and `scikit-learn` on this host; `sqlite3` (stdlib) and `xgboost` work natively.
- **Non-FIPS Status:** `liboqs` implementations are for research/benchmarking only, not FIPS 140-3 validated modules.
