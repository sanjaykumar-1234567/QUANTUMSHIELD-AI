# Benchmark Methodology — QUANTUMSHIELD AI

## 1. Measurement Design
- **Warm-up & Repetitions:** Every benchmarked operation executes configurable `warmup_iterations` (default `2`) before timing `repetitions` (default `10`) iterations using `time.perf_counter_ns()`.
- **Statistics Reported:** Mean (`mean_ms`), median (`median_ms`), sample standard deviation (`std_ms`), min (`min_ms`), max (`max_ms`), and throughput (`ops_per_sec = 1000 / mean_ms`).
- **Memory Observations:**
  - `peak_memory_kb` uses Python's `tracemalloc` (tracks Python-level heap allocations only).
  - `process_rss_kb` uses `psutil.Process().memory_info().rss` (tracks overall process Resident Set Size, capturing native C/OpenSSL/liboqs allocations, though shared across the Python process).
- **Correctness Verification:**
  - KEM/KEX: verifies `shared_secret_enc == shared_secret_dec` (`verified=True/False`).
  - Signatures: verifies `verify(payload, signature, public_key)` succeeds (`verified=True/False`).
  - AEAD: verifies `decrypt(nonce, ciphertext) == plaintext`.

## 2. Valid Comparisons Only
- **Signatures:** `RSA-2048/3072/4096` and `ECDSA-P256` vs. `ML-DSA-44/65/87` and `SLH-DSA`.
- **Key Establishment / KEM:** `X25519` vs. `ML-KEM-512/768/1024`.
- **Symmetric AEAD:** `AES-128-GCM` vs. `AES-256-GCM` (never compared against KEM/DSA).

## 3. Native PQC (`liboqs`) & WSL2/Docker Alternative
- **Disclaimer:** `liboqs` and `liboqs-python` are research/prototyping implementations and are **not** FIPS-validated cryptographic modules.
- **Windows Host Limitation:** `liboqs-python==0.17.0` requires the `liboqs` C shared library (`oqs.dll`). On Windows hosts without CMake/MSVC or where Application Control blocks unsigned DLLs, the runner catches the load error and marks PQC operations `supported=False` without crashing or fabricating data.
- **Docker / WSL2 Alternative:** Use [Dockerfile.pqc](../Dockerfile.pqc) to build `liboqs 0.17.0` on Linux:
  ```powershell
  docker build -f Dockerfile.pqc -t quantumshield-pqc .
  docker run -p 8000:8000 quantumshield-pqc
  ```
