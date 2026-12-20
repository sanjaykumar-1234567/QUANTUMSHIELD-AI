# AES_HD Scientific Validation Report (Phase 5.12)

## 1. Dataset & Cryptographic Consistency Audit (Full 50,000 Traces)

- **Dataset ID**: `5bff6017-0b7c-408f-b1d6-4859aa6aa841`
- **Persistent Path**: `/app/state/datasets/aes_hd_zenodo/aes_hd.npz` (`519,200,506` bytes, CC-BY-4.0)
- **Array Shapes & Types**:
  - `traces`: `(50000, 1250)`, `float64`, range `[54.0, 191.0]`
  - `data`: `(50000, 48)`, `float64` (`data[:, 0:16]` plaintext, `data[:, 16:32]` ciphertext, `data[:, 32:48]` AES-128 key)
- **Integrity Checks**:
  - Missing / NaN / Inf values: `0` NaN, `0` Inf
  - Duplicate traces: `0`
  - Duplicate plaintexts: `0`
  - Explicit acquisition `groups` array: **Absent** (`has_explicit_groups = false`)
- **Full 50,000-Record AES-128 Verification**:
  - Key constancy: `True` — fixed AES-128 key `2b7e151628aed2a6abf7158809cf4f3c`
  - `AES_ECB_Encrypt(plaintext, key) == ciphertext`: **50,000 / 50,000 passed (`0` failures)**
- **Acquisition Order & Temporal Drift**:
  - Mean trace value (first 10,000 traces): `129.6690`
  - Mean trace value (last 10,000 traces): `129.5918`
  - Pearson correlation between trace index and per-trace mean: `r = -0.083111` (slight negative DC baseline drift)

## 2. Target Semantics & Leakage Hypothesis Audit

`aes_hd.npz` does not ship a separate target label vector; experimental targets are derived from `data`:
- **`H1_plaintext_byte0_LSB`** (`data[:, 0] & 1`): Input-bit hypothesis used in Phase 5.11 baseline experiments.
- **`H4_last_round_HD11_ge5_vs_le3`**: Cryptographically derived last-round AES-128 Hamming Distance on byte 11 between register state `InvSBox(C[11] ^ RK10[11])` and `C[InvShiftRows[11]]`, comparing `HD >= 5` vs `HD <= 3`.

| Hypothesis | Traces (`n_total`) | `max \|t\|` | Peak Sample | `\|t\| > 4.5` | Bonferroni (`alpha=4e-5`) | BH-FDR (0.05) | Max Cohen's `d` | Max SNR | Max NICV |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `H1_plaintext_byte0_LSB` | 5,000 | 2.7913 | 51 | 0 | 0 | 0 | 0.0789 | 0.001557 | 0.001555 |
| `H1_plaintext_byte0_LSB` | 10,000 | 3.2392 | 65 | 0 | 0 | 0 | 0.0648 | 0.001049 | 0.001048 |
| `H1_plaintext_byte0_LSB` | 20,000 | 4.1817 | 49 | 0 | **2** | **43** | 0.0591 | 0.000874 | 0.000874 |
| `H4_last_round_HD11_ge5_vs_le3` | 3,649 (of 5k) | 3.2210 | 359 | 0 | 0 | 0 | 0.1066 | 0.002843 | 0.002836 |
| `H4_last_round_HD11_ge5_vs_le3` | 7,255 (of 10k) | 2.9938 | 963 | 0 | 0 | 0 | 0.0703 | 0.001235 | 0.001234 |
| `H4_last_round_HD11_ge5_vs_le3` | 14,502 (of 20k) | 3.0457 | 945 | 0 | 0 | 0 | 0.0506 | 0.000640 | 0.000639 |

Note: The `0.0008` SNR/NICV threshold in LEAKLAB is a heuristic screening flag, not a universal cryptographic security standard. At 20,000 traces, `H1` exhibits 2 Bonferroni-significant and 43 BH-FDR-significant points around sample 49, but the effect size (`Cohen's d = 0.0591`) remains tiny.

## 3. Split-Protocol & Model Re-Evaluation (`H1`, 5,000 traces, 3,750 train / 1,250 test)

All preprocessing (`z-score` standardization) was fitted strictly on the training partition.

| Protocol | Split Hash | Majority Baseline | Nearest Centroid Acc (95% CI) | Logistic Regression Acc (95% CI) | Random Forest Acc (95% CI) | PyTorch MLP Acc (95% CI) | PyTorch 1D-CNN Acc (95% CI) |
|---|---|---:|---|---|---|---|---|
| Contiguous 75/25 (`0..3749` / `3750..4999`) | `05ac3fdcb41e541b` | 0.4832 | 0.5056 [0.4779, 0.5333] | 0.4992 [0.4715, 0.5269] | 0.4848 [0.4572, 0.5125] | 0.5008 [0.4731, 0.5285] | 0.4880 [0.4604, 0.5157] |
| Stratified Randomized 75/25 (seed 42) | `bbcb9853ebe92e1b` | 0.5096 | 0.5192 [0.4915, 0.5468] | 0.5024 [0.4747, 0.5301] | 0.5248 [0.4971, 0.5524] | 0.5008 [0.4731, 0.5285] | 0.5248 [0.4971, 0.5524] |
| Time-Block Early Test (`1250..4999` / `0..1249`) | `59c4e5a11886c0e4` | 0.5264 | 0.4928 [0.4651, 0.5205] | 0.4968 [0.4691, 0.5245] | 0.5248 [0.4971, 0.5524] | 0.5072 [0.4795, 0.5349] | 0.5080 [0.4803, 0.5356] |

Separate `H4` (`last_round_HD11_ge5_vs_le3`, 5,000 filtered traces) evaluation:
- **Contiguous 75/25** (majority `0.5248`): NC `0.4888`, LR `0.4912`, RF `0.4976`, MLP `0.4976`, 1D-CNN `0.5048`.
- **Stratified Randomized 75/25** (majority `0.5072`): NC `0.5152`, LR `0.5336` `[0.5059, 0.5611]`, RF `0.5312` `[0.5035, 0.5587]`, MLP `0.5112`, 1D-CNN `0.5176`.

Multi-seed stability (`H1` Stratified 75/25, seeds `42 / 101 / 202`):
- Nearest Centroid: `0.5192 / 0.4832 / 0.5048`
- Logistic Regression: `0.5024 / 0.4776 / 0.4992`
- Random Forest: `0.5248 / 0.4856 / 0.5152`
- MLP: `0.5008 / 0.4864 / 0.5104`
- 1D-CNN: `0.5248 / 0.5112 / 0.4992`

## 4. Explainability & Statistical Overlap

- **Method**: Permutation sample-region importance across 50 contiguous 25-sample windows (`0-24` .. `1225-1249`) on the Stratified 75/25 Logistic Regression model (base accuracy `0.5024`).
- **Top-5 Model-Important Windows**: `1075-1099` (`acc_drop=-0.0304`), `1200-1224` (`-0.0144`), `125-149` (`+0.0128`), `1225-1249` (`+0.0128`), `450-474` (`+0.0112`).
- **Overlap with Top-10 TVLA Peaks**: **`0 / 5`** windows contain any top-10 TVLA peak, confirming that near-chance model weights reflect sampling noise rather than physical leakage locations.

## 5. Scientific Limitations & Scope Statement

1. **No Key-Recovery Claim**: Statistical TVLA/FDR crossings at 20,000 traces and near-50% single-trace accuracies do not constitute key recovery.
2. **PQC Non-Generalization**: `AES_HD` contains AES-128 FPGA hardware power traces only. These results **do not** establish side-channel security, leakage resistance, or vulnerability of **ML-KEM**, **ML-DSA**, or **SLH-DSA**.
