# Dataset Inventory — QUANTUMSHIELD AI

This inventory documents verified, publicly available datasets across all five QUANTUMSHIELD AI research domains. **No dataset availability, sizes, or labels have been fabricated.** Items whose exact byte size depends on live API/stream state are marked accordingly.

---

## A. Post-Quantum Cryptography (PQC) Performance & Representation

### A1. Mendeley PQC Comparative Performance Dataset
- **Name:** Comparative Performance Dataset: Post-Quantum Cryptography Standards vs. Classical Cryptographic Baselines
- **Source URL:** `https://data.mendeley.com/` (DOI prefix `10.17632/dvwwc65cf5` — Mendonça, Crocker, Leithardt)
- **Research Purpose:** Empirical benchmarking of NIST PQC standards (ML-KEM, ML-DSA) against classical baselines (RSA-4096, ECDSA P-256) for execution time, key/artifact sizes, and communication overhead.
- **File Format:** CSV / tabular benchmark logs and prototype source scripts.
- **Approximate Size:** Small-to-medium (tabular benchmark records; exact archive size requires direct Mendeley page fetch).
- **Features & Target Labels:** Algorithm family, parameter set, operation (`keygen`, `encaps`/`sign`, `decaps`/`verify`), mean CPU time, std dev, public/private key sizes, ciphertext/signature sizes, size-expansion ratio.
- **Download Availability:** Publicly hosted on Mendeley Data (requires HTTP download from Mendeley DOI landing page; not a raw Git repo).
- **License & Usage Restrictions:** Open research dataset (check exact CC license on Mendeley landing page before redistribution).
- **Preprocessing Requirements:** Normalize time units (ms/µs), standardize algorithm naming to FIPS 203/204 canonical names, align schema with `BenchmarkRecord`.
- **Relevant Project Module:** `benchmark`, `intelligence` (cost/latency modeling), `migration` (overhead estimation).
- **Suitability:** **Benchmarking, ML** (regression/trade-off modeling).

### A2. CipherBench-PQC
- **Name:** CipherBench-PQC (Extension of CipherBench)
- **Source URL:** Zenodo (`https://zenodo.org/`, DOI `10.5281/zenodo.22952070`) and GitHub (`https://github.com/shen-buu/CipherBench`, `pqc/` directory)
- **Research Purpose:** Evaluating representation-level leakage and byte-level classification/auditing of PQC cryptographic objects (keys, ciphertexts, signatures).
- **File Format:** Binary/serialized object representations + JSON/CSV audit metadata.
- **Approximate Size:** 10,200 primary PQC objects + 900-object cross-implementation transfer set (exact compressed archive size on Zenodo).
- **Features & Target Labels:** Raw byte representations/fragments of PQC objects; labels for algorithm, object type (key/ciphertext/signature), and implementation provenance.
- **Download Availability:** Publicly available via Zenodo and GitHub.
- **License & Usage Restrictions:** **CC BY 4.0** (Zenodo dataset); open-source code on GitHub.
- **Preprocessing Requirements:** Byte-window extraction / entropy & statistical feature extraction for classical ML, or raw byte-sequence tensorization for 1D-CNN.
- **Relevant Project Module:** `intelligence`, `discovery` (cryptographic artifact identification).
- **Suitability:** **ML, DL** (1D-CNN, MLP, XGBoost).

### A3. Official NIST PQC Resources & Test Vectors (ACVP / KATs)
- **Name:** NIST FIPS 203 / 204 / 205 Specifications & Known Answer Tests (KATs) / ACVP-Server Vectors
- **Source URL:** `https://csrc.nist.gov/projects/post-quantum-cryptography` and `https://github.com/usnistgov/ACVP-Server`
- **Research Purpose:** Authoritative parameter validation, test vectors, and reference compliance verification.
- **File Format:** JSON (ACVP test vectors) and `.rsp`/`.req` KAT files.
- **Approximate Size:** Tens of MBs (JSON vector sets).
- **Features & Target Labels:** Parameter set, seed, encapsulation/decapsulation keys, ciphertexts, messages, signatures, expected pass/fail outcomes.
- **Download Availability:** Publicly available without authentication.
- **License & Usage Restrictions:** Public Domain (U.S. Government work, NIST).
- **Preprocessing Requirements:** Parse JSON test vector arrays into structured validation fixtures.
- **Relevant Project Module:** `crypto`, `benchmark`, `integrity`.
- **Suitability:** **Benchmarking, Compliance Validation** (not for ML training).

---

## B. Side-Channel Analysis (SCA)

### B1. ASCAD (ANSSI Side-Channel Analysis Database) — v1 & v2
- **Name:** ASCADv1 (ATmega8515) and ASCADv2 (STM32F303RCT7)
- **Source URL:** `https://github.com/ANSSI-FR/ASCAD` (with HDF5 archives hosted via ANSSI / data.gouv.fr links in repo)
- **Research Purpose:** Standard benchmark for profiling and deep-learning side-channel power analysis against masked (and shuffled in v2) AES implementations.
- **File Format:** **HDF5 (`.h5`)** + Python reference scripts.
- **Approximate Size:** Multi-GB (ASCADv1 fixed/variable key ~100s of MB to several GB; ASCADv2 multi-GB).
- **Features & Target Labels:** Raw 1D power-consumption trace arrays (time-series samples), plaintext/ciphertext bytes, masks, and target S-box intermediate key-byte labels.
- **Download Availability:** Publicly downloadable via direct links in `ATMEGA_AES_v1` and `STM32_AES_v2` directories.
- **License & Usage Restrictions:** Open-source / public research release by ANSSI & CEA (verify repo LICENSE for attribution).
- **Preprocessing Requirements:** HDF5 chunked reading, trace windowing (POI selection), z-score/min-max normalization, desynchronization handling.
- **Relevant Project Module:** `side_channel`, `intelligence`.
- **Suitability:** **DL (1D-CNN, MLP, Autoencoder), ML**.

### B2. Unified ML-DSA & ML-KEM Hardware Power-Trace Dataset
- **Name:** *"Two Birds, One Mask: Side-Channel-Resistant Unified Hardware for ML-DSA and ML-KEM"* Dataset
- **Source URL:** Zenodo (associated with the "Two Birds, One Mask" unified hardware paper & open-source IP cores)
- **Research Purpose:** Evaluating side-channel power leakage in unprotected and masked hardware implementations of FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA).
- **File Format:** **HDF5 (`.h5`)** (e.g., `ml-dsa-44_masked.h5`, `ml-dsa-44_unprotected.h5`, and ML-KEM equivalents).
- **Approximate Size:** Multi-GB (exact size depends on selected subset on Zenodo).
- **Features & Target Labels:** Fixed-input and random-input power traces, oscilloscope metadata, masked vs. unprotected labels, intermediate operation targets.
- **Download Availability:** Publicly available on Zenodo.
- **License & Usage Restrictions:** Open research license on Zenodo (check record metadata).
- **Preprocessing Requirements:** HDF5 extraction, TVLA (Test Vector Leakage Assessment) t-statistic computation, trace alignment.
- **Relevant Project Module:** `side_channel`, `intelligence`.
- **Suitability:** **DL (1D-CNN, Autoencoder), Statistical Leakage Analysis (TVLA)**.

### B3. Kyber (ML-KEM) Pair-Pointwise Multiplication Trace Dataset
- **Name:** Side-Channel Power Trace Dataset for Kyber Pair-Pointwise Multiplication on Cortex-M4
- **Source URL:** IACR Cryptology ePrint Archive, Paper `2025/811` (`https://eprint.iacr.org/2025/811`) and linked dataset repository.
- **Research Purpose:** Power analysis (CPA/DPA and DL-SCA) targeting the Number Theoretic Transform (NTT) pair-pointwise multiplication during ML-KEM decapsulation on ARM Cortex-M4.
- **File Format:** Trace archives (NumPy/HDF5/binary trace format per paper repo).
- **Approximate Size:** Not verified without direct download; typically hundreds of MBs to several GBs.
- **Features & Target Labels:** Cortex-M4 power traces during NTT multiplication, secret polynomial coefficient targets.
- **Download Availability:** Publicly referenced via IACR ePrint 2025/811.
- **License & Usage Restrictions:** Academic research use; cite ePrint 2025/811.
- **Relevant Project Module:** `side_channel`.
- **Suitability:** **DL (1D-CNN, MLP), Classical CPA/DPA**.

---

## C. Certificate & Trust Graph Intelligence

### C1. Certificate Transparency (CT) Logs & `crt.sh`
- **Name:** Public Certificate Transparency Logs (RFC 6962) / `crt.sh`
- **Source URL:** `https://crt.sh/` and CT log endpoints (Google, Cloudflare, DigiCert, Let's Encrypt)
- **Research Purpose:** Auditing live X.509 certificate issuance, issuer chains, key algorithms (RSA/ECDSA), key sizes, and validity periods.
- **File Format:** JSON (via CT `get-entries` API or `crt.sh/?q=...&output=json`) / DER-encoded X.509 certificates.
- **Approximate Size:** Streaming / unbounded (billions of entries globally; bounded by domain/query in Phase 1).
- **Features & Target Labels:** Subject CN, SANs, Issuer CN/O, Serial, NotBefore, NotAfter, Public Key Algorithm & Bit Length, Signature Algorithm, Extensions.
- **Download Availability:** Publicly accessible via HTTPS APIs (subject to rate limits on `crt.sh`).
- **License & Usage Restrictions:** Public PKI log data; respect `crt.sh` rate limits.
- **Preprocessing Requirements:** Parse DER/PEM with `cryptography.x509`, extract issuer-subject edges for NetworkX trust graph, compute expiry/weak-key flags.
- **Relevant Project Module:** `certificate_analysis`, `graph_intelligence`.
- **Suitability:** **Graph Intelligence, ML (Anomaly Detection / Isolation Forest)**.

### C2. Rapid7 Project Sonar — SSL Certificates Dataset
- **Name:** Rapid7 Open Data — SSL Certificates
- **Source URL:** `https://opendata.rapid7.com/`
- **Research Purpose:** Internet-wide X.509 certificate metadata and trust-chain analysis across active TLS endpoints.
- **File Format:** Gzipped JSON / CSV.
- **Approximate Size:** Multi-GB per monthly snapshot.
- **Features & Target Labels:** IP/host, port, parsed X.509 fields, certificate chain, SHA-256 fingerprint.
- **Download Availability:** **Restricted / Gated** (Rapid7 Open Data requires registration/approval for research access; not anonymous one-click download).
- **License & Usage Restrictions:** Rapid7 Open Data Terms of Use (non-commercial research / no redistribution).
- **Relevant Project Module:** `certificate_analysis`, `graph_intelligence`.
- **Suitability:** **Graph Intelligence, ML** (documented as gated/optional).

---

## D. Software Integrity & Supply-Chain Security

### D1. OSV (Open Source Vulnerabilities) Database
- **Name:** OSV.dev Vulnerability Database
- **Source URL:** `https://osv.dev/` and `https://osv-vulnerabilities.storage.googleapis.com/`
- **Research Purpose:** Mapping discovered software dependencies (PyPI, npm, Go, etc.) to known vulnerabilities, including cryptographic library CVEs.
- **File Format:** JSON (OSV Schema) / ZIP ecosystem dumps.
- **Approximate Size:** Hundreds of MBs across all ecosystems (smaller per-ecosystem ZIPs, e.g., PyPI/npm).
- **Features & Target Labels:** Advisory ID (`CVE-`, `GHSA-`, `PYSEC-`, `MAL-`), affected package, version ranges, severity (CVSS), references.
- **Download Availability:** Publicly available via REST API (`https://api.osv.dev/v1/query`) and GCS bulk ZIPs.
- **License & Usage Restrictions:** **CC BY 4.0**.
- **Preprocessing Requirements:** Filter/index by ecosystem (`PyPI`, `npm`) and cryptographic keywords (`openssl`, `cryptography`, `rsa`, `tls`).
- **Relevant Project Module:** `integrity`, `discovery`.
- **Suitability:** **Rule-based Integrity Checks, ML (Risk Scoring)**.

### D2. OpenSSF Malicious Packages Repository
- **Name:** OpenSSF Malicious Packages (`ossf/malicious-packages`)
- **Source URL:** `https://github.com/ossf/malicious-packages`
- **Research Purpose:** Identifying malicious open-source packages (typosquatting, backdoors, credential/key exfiltration) in software supply chains.
- **File Format:** JSON (OSV format, `MAL-*` IDs) organized by ecosystem.
- **Approximate Size:** Tens to hundreds of MBs via Git clone.
- **Features & Target Labels:** Ecosystem, package name, malicious versions, detection source, behavior summary.
- **Download Availability:** Publicly available via GitHub.
- **License & Usage Restrictions:** **CC BY 4.0** / Apache-2.0 (per repository).
- **Preprocessing Requirements:** Parse OSV JSON records into SQLite lookup index for fast dependency integrity checks.
- **Relevant Project Module:** `integrity`, `discovery`.
- **Suitability:** **Supply-Chain Integrity Auditing, ML (Feature enrichment)**.

---

## E. Protocol & Encrypted Traffic Security

### E1. CESNET-TLS22 & CESNET-TLS-Year22
- **Name:** CESNET-TLS22 / CESNET-TLS-Year22
- **Source URL:** Zenodo & `https://github.com/CESNET/cesnet-datazoo`
- **Research Purpose:** Encrypted TLS traffic analysis, handshake metadata modeling, and service/cipher-behavior classification without payload decryption.
- **File Format:** Parquet / CSV (accessible via `cesnet-datazoo` Python package).
- **Approximate Size:** Multi-GB to TB (full `CESNET-TLS22` has ~141M flows; smaller sample subsets available).
- **Features & Target Labels:** TLS handshake metadata (SNI-derived service labels, cipher/version indicators), directional packet-length sequences, inter-packet times (first 30 packets).
- **Download Availability:** Publicly available on Zenodo and via `cesnet-datazoo`.
- **License & Usage Restrictions:** Open academic/research license (check Zenodo record for exact terms).
- **Preprocessing Requirements:** Subsampling for local experimentation, SNI masking to prevent label leakage, sequence padding/normalization.
- **Relevant Project Module:** `protocol_simulation`, `intelligence`.
- **Suitability:** **DL (1D-CNN, LSTM), ML (XGBoost, Random Forest)**.


## Phase 5.9 LEAKLAB AI Dataset Status
- `ASCADv1` (~4.23 GB ZIP), `ASCADv2` (~12 GB), `ChipWhisperer SCA` (`.npz`/`.npy`), and `Unified ML-DSA & ML-KEM Traces` (Zenodo, ~2.5 GB) are cataloged in `backend/app/side_channel/datasets.py` with explicit user-confirmation and 500 MB safety caps.


## Phase 5.10 Unified Dataset Readiness
- `GET /api/v1/research/datasets/readiness` tracks real benchmark runs separately from side-channel synthetic test fixtures and keeps `ASCADv1` explicitly marked `download_blocked` (`ascad_v1_acquired=false`) under the 500 MB safety cap.


## Phase 5.11 Verified Public Datasets
- **`AES_HD` (`aes_hd_zenodo`):** Acquired and validated via Zenodo API `19627220` (`aes_hd.npz`, `519,200,506` bytes / `519.2 MB`, `CC-BY-4.0`, `md5:8f88bc54c46fbb2609e1fa85c66922de`, `sha256:75d63bca926ea5a9efadf3786c889fcfdaa70d2b60cdc84ee6cbafcd6678fdae`) at `/app/state/datasets/aes_hd_zenodo/aes_hd.npz` (`dataset_id=5bff6017-0b7c-408f-b1d6-4859aa6aa841`, `2000x1250` bounded validation slice, `0` NaN/Inf/duplicates).
- **`CHES CTF 2018` (`ches_ctf_2018`):** Cataloged as secondary HDF5 alternative (`aisylabdatasets.ewi.tudelft.nl`, ~450 MB unverified estimate, requires `h5py`).
