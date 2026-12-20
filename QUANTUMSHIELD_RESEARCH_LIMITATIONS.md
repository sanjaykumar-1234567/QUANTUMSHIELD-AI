# QUANTUMSHIELD AI — RESEARCH LIMITATIONS

1. **AES_HD Hardware Scope vs. Post-Quantum Cryptography**:
   - `AES_HD` (`Zenodo 19627220`, `50,000` traces) measures **AES-128** on an FPGA. Its statistical leakage and near-chance single-trace ML/DL results **do not** generalize to lattice-based (`ML-KEM`, `ML-DSA`) or hash-based (`SLH-DSA`) post-quantum implementations.
2. **Absence of Explicit Acquisition Group Metadata in `AES_HD`**:
   - `aes_hd.npz` contains `traces` and `data` only, with no `groups` array and a slight negative DC drift (`r = -0.083111`). While contiguous, stratified, and time-block splits were all evaluated, true session/key-reshare group splits cannot be reconstructed from the archive.
3. **No Key-Recovery Claim**:
   - LEAKLAB AI evaluates defensive leakage detection (TVLA, SNR, NICV, single-trace classification). No differential power analysis (DPA) or correlation power analysis (CPA) full-key-recovery attack is implemented or claimed.
4. **Negative R² on Benchmark Latency Generalization**:
   - Under strict group-aware splits by `(algorithm, operation)`, XGBoost (`R² = -0.3175`), Random Forest (`-0.3202`), and PyTorch MLP (`-0.3268`) fail to beat a constant mean baseline (`MAE ~ 19.6–19.9 ms`) because 5 structural size/code features cannot predict fundamentally different mathematical complexity (e.g., hash-based `SLH-DSA` vs lattice `ML-KEM`) on a single CPU.
5. **Small Sample Size for Migration Priority ML**:
   - `migration_priority_xgb` (`v37`) is trained on `21` deduplicated simulated rows (`13` train / `8` test), where Ridge Regression (`MAE = 5.49`) outperforms XGBoost (`MAE = 5.98`). It is a research prototype, not a generalizable enterprise predictor.
6. **Simulated Protocol & Migration Models**:
   - PROTOGUARD handshake latencies and packet counts are mathematical wire models, not live packet captures or RFC-standardized TLS 1.3 hybrid wire interoperability.
   - `liboqs 0.17.0` is a research library and is **not** a FIPS 140-3 validated cryptographic module.
7. **Hardware & Platform Constraints**:
   - Evaluated on an 8 GB RAM Windows laptop + WSL2 Docker Desktop (`AMD Ryzen 5 7530U`, CPU-only PyTorch). Large datasets (>500 MB) such as `ASCADv1` (~4.23 GB) remain blocked by the safety download cap.
8. **Unanswered Research Questions**:
   - Multi-trace template/CPA leakage aggregation on `AES_HD` `H4` (`HD11`) beyond single-trace classification.
   - Real PQC (`ML-KEM` / `ML-DSA`) power/EM trace evaluation once a vetted public PQC side-channel dataset is acquired.
