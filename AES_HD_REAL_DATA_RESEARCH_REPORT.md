# QUANTUMSHIELD AI — AES_HD Real-Data Side-Channel Research Report

**Date:** 2026-12-19  
**Dataset ID:** `5bff6017-0b7c-408f-b1d6-4859aa6aa841`  
**Research Hub Project ID:** `c6e4332d-22bb-4990-bb69-12518a40d965`  
**Persistent File:** `/app/state/datasets/aes_hd_zenodo/aes_hd.npz`

---

## 1. Dataset Structure & Provenance

- **Source:** TU Delft AISyLab via Zenodo Record `19627220` (`https://zenodo.org/records/19627220/files/aes_hd.npz?download=1`)
- **License:** `CC-BY-4.0`
- **File Size:** `519,200,506` bytes (`519.2 MB`)
- **Checksums:** `md5:8f88bc54c46fbb2609e1fa85c66922de`, `sha256:75d63bca926ea5a9efadf3786c889fcfdaa70d2b60cdc84ee6cbafcd6678fdae`
- **NPZ Archive Contents (Read-Only Inspection):**
  - `traces`: shape `(50000, 1250)`, dtype `float64`, range `54.0` to `191.0`, `0` NaN, `0` Inf.
  - `data`: shape `(50000, 48)`, dtype `float64`, range `0.0` to `255.0`:
    - `data[:, 0:16]`: 16-byte AES-128 **plaintext** (verified via `AES_ECB_Encrypt(data[:, 0:16], data[:, 32:48]) == data[:, 16:32]`).
    - `data[:, 16:32]`: 16-byte AES-128 **ciphertext**.
    - `data[:, 32:48]`: constant 16-byte AES-128 **key** (`2b7e151628aed2a6abf7158809cf4f3c`).
- **Registered Validation Slice:** `2,000` traces × `1,250` samples (`0` NaNs, `0` Infs, `0` duplicates), label = plaintext byte 0 LSB (`data[:, 0] & 1`), distribution `{"0": 1028, "1": 972}`.

---

## 2. Experiment Methodology

- **Analysis Slice:** `5,000` traces × `1,250` samples.
- **Label Definition:** Binary LSB of plaintext byte 0 (`data[:, 0] & 1`).
- **Split Strategy:** `contiguous_block_split` (`3,750` train / `1,250` held-out test, `75/25`) because `aes_hd.npz` lacks independent acquisition-group IDs (`has_group_metadata: false`).
- **Leakage Prevention:** Per-sample z-score standardization fitted strictly on the `3,750`-trace training split; `random_seed=42`.

---

## 3. Statistical Leakage Findings (`5,000` × `1,250`)

| Method | Max Score | Threshold | Points Above Threshold | Top Peak Sample Indices |
| :--- | :---: | :---: | :---: | :--- |
| **Welch TVLA** | `2.7913` | `4.5` | `0` | `51, 116, 120, 301, 152, 300, 302, 52, 303, 272` |
| **SNR** | `0.0016` | `0.0008` | `82` | `51, 116, 120, 301, 152, 300, 302, 52, 303, 272` |
| **NICV** | `0.0016` | `0.0008` | `82` | `51, 116, 120, 301, 152, 300, 302, 52, 303, 272` |

**Interpretation:** Across `5,000` FPGA traces grouped by plaintext byte 0 LSB, Welch's `|t|` peaks at `2.7913` (< `4.5`), indicating no statistically significant first-order TVLA threshold crossing for this single input bit in raw unprotected FPGA traces.

---

## 4. Machine Learning & Deep Learning Results (`3,750` Train / `1,250` Held-Out Test)

| Model Family | Model ID | Accuracy | Balanced Acc | F1 Macro | Confusion Matrix | Train (ms) | Infer (ms) |
| :--- | :--- | :---: | :---: | :---: | :--- | :---: | :---: |
| **Nearest Centroid** | `leaklab_nearest_centroid_v20` | `0.5056` | `0.5050` | `0.5050` | `[[295, 309], [309, 337]]` | `19.74` | `6.73` |
| **Logistic Regression** | `leaklab_logistic_regression_v8` | `0.5008` | `0.5020` | `0.5006` | `[[325, 279], [345, 301]]` | `1347.52` | `4.42` |
| **PyTorch MLP** | `leaklab_mlp_v1` | `0.4912` | `0.4917` | `0.4912` | `[[306, 298], [338, 308]]` | `5564.13` | `8.55` |
| **PyTorch 1D-CNN** | `leaklab_1d_cnn_v8` | `0.5160` | `0.5180` | `0.5151` | `[[349, 255], [350, 296]]` | `4472.67` | `119.74` |

**Defensive Assessment ID:** `76f08bc9-a182-440f-a5b2-e2f10af55c86`

---

## 5. Limitations & Honest Conclusions

1. **Weak Signal for Input Bit 0 LSB:** Both statistical testing (`|t| = 2.7913 < 4.5`) and all four ML/DL models (`49.12%–51.60%` held-out accuracy) honestly show near-chance performance when predicting plaintext byte 0 LSB on `AES_HD` FPGA traces; `AES_HD` is designed around **last-round Hamming Distance** leakage rather than raw plaintext LSB.
2. **Scope Restriction:** All findings apply strictly to unprotected AES-128 FPGA power traces (`AES_HD`). They must **not** be generalized to `ML-KEM`, `ML-DSA`, or `SLH-DSA`, nor interpreted as key recovery.
3. **Group Metadata:** `aes_hd.npz` does not provide independent acquisition-session group IDs, requiring a contiguous block split.
