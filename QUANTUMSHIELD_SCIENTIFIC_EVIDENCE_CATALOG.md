# QUANTUMSHIELD AI — SCIENTIFIC EVIDENCE CATALOG

## 1. Classification of Results

### A. Directly Measured & Cryptographically Verified Results
1. **PQC & Classical Cryptographic Benchmarks**: `220` runs / `2,285` measurements in `bench_measurements` (RSA-2048/3072/4096, ECDSA-P256, X25519, AES-128/256-GCM, ML-KEM-512/768/1024, ML-DSA-44/65/87, SLH-DSA variants via `liboqs 0.17.0` in Docker).
2. **SIGNSENTRY Digital Signatures & Merkle Proofs**: `55` detached envelopes, `29` Merkle trees, `20` transparency log entries; tampered-message and tampered-signature rejection verified in tests.
3. **Hybrid X25519 + ML-KEM-768 KDF Execution**: Real component keygen/encap/decap/agreement verified (`111` `protocol_experiments`), explicitly labelled as custom domain-separated KDF rather than standardized TLS 1.3 wire negotiation.
4. **AES_HD Full Dataset Verification (Phase 5.12)**: `50,000 / 50,000` records verified against `AES_ECB_Encrypt(plaintext, key) == ciphertext` with fixed key `2b7e151628aed2a6abf7158809cf4f3c`, `0` NaN/Inf, `0` duplicates.

### B. Statistical Findings (`AES_HD`, Real Hardware FPGA Traces)
- **`H1_plaintext_byte0_LSB`** (`5k / 10k / 20k` traces): `max |t| = 2.7913 / 3.2392 / 4.1817` (`0` points `> 4.5`). At `20k` traces, `2` sample points pass Bonferroni (`alpha = 4e-5`) and `43` pass BH-FDR (`0.05`) near sample `49`, with tiny effect size (`max Cohen's d = 0.0591`, `max SNR = 0.000874`).
- **`H4_last_round_HD11_ge5_vs_le3`** (`3,649 / 7,255 / 14,502` filtered traces): `max |t| = 3.2210 / 2.9938 / 3.0457`, `0` Bonferroni/BH-FDR crossings.

### C. Model Predictions & Honest Negative / Baseline Results
| Model & Registry ID | Task | Dataset & Split | Measured Metrics | Baseline Comparison | Scientific Assessment |
|---|---|---|---|---|---|
| `benchmark_latency_xgb` (`v92`) | Latency regression | `bench_measurements` (`1,614` train / `645` test, group-split) | `MAE=19.94 ms`, `RMSE=38.48 ms`, `R²=-0.3175` | Mean `MAE=19.77 ms`, Ridge `MAE=21.82 ms` | **Negative R²**: Byte-size features cannot extrapolate latency to unseen `(algorithm, operation)` families. |
| `benchmark_latency_rf` (`v19`) | Latency regression | Same (`1,614` / `645` group-split) | `MAE=19.66 ms`, `RMSE=38.52 ms`, `R²=-0.3202` | Mean `MAE=19.77 ms` | **Negative R²**: Matches mean baseline within noise. |
| `benchmark_latency_mlp` (`v17`) | Latency regression | `1,301` / `649` group-split (CPU PyTorch) | `MAE=19.62 ms`, `RMSE=38.54 ms`, `R²=-0.3268` | Mean `MAE=19.62 ms`, Ridge `MAE=21.71 ms` | **Negative R²**: DL offers no advantage on small/grouped tabular telemetry. |
| `migration_priority_xgb` (`v37`) | Migration priority | `migration_scenarios` (`13` train / `8` test, dedup) | `MAE=5.98`, `RMSE=15.79` | Mean `MAE=22.31`, **Ridge `MAE=5.49`** | **Insufficient sample size (21 rows)**; Ridge beats XGBoost; `estimated_effort_days` has `0.0` importance. |
| `benchmark_iforest` (`v18`) & `benchmark_autoencoder` (`v17`) | Telemetry anomaly | `2,259` / `2,275` benchmark rows | `226` / `247` flagged (`~10%` contamination) | Statistical outliers only | Flags slow ops (e.g., `SLH-DSA sign` `387 ms`); **not** security vulnerabilities. |
| `AES_HD` Phase 5.11 (`H1` contiguous `3,750/1,250`) | Single-trace side-channel | `AES_HD` (`5,000` traces) | NC `50.56%`, LR `50.08%`, MLP `49.12%`, 1D-CNN `51.60%` | Chance `50.0%`, Majority `48.32%` | **Near-chance**: 95% Wilson CIs overlap `0.50`. |
| `AES_HD` Phase 5.12 Split Audit (`H1` & `H4`) | Contiguous / Stratified / Time-Block | `AES_HD` (`5,000` traces, 3 seeds) | `H1`: `47.76%`–`52.48%`; `H4` stratified LR `53.36%` `[0.5059, 0.5611]` | Majority `48.32%`–`52.64%` | Confirms no exploitable single-trace classification; `0/5` permutation-TVLA peak overlap. |

### D. Simulations & Synthetic Artifacts
- **PROTOGUARD Network & Handshake Simulations**: `12` persisted `protocol_simulations` modelling MTU (`1500` B), packet fragmentation, and loss/retransmission latency.
- **Migration Simulator**: `212` `migration_scenarios` computed from asset criticality, dependency counts, and effort heuristics.
- **Test Fixtures in Live DB**: `51` synthetic trace datasets (`unit_test_synthetic_fixture` / `test_traces.npz`) and `leaklab_1d_cnn_v9` (`acc=0.25` on 8-sample test fixture) remain in `quantumshield.db` from prior un-isolated `pytest` runs.
