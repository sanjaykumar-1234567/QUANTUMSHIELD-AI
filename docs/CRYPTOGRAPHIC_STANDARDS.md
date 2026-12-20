# Cryptographic Standards Inventory — QUANTUMSHIELD AI

> **Authoritative Basis:** NIST Post-Quantum Cryptography Standardization (FIPS 203, FIPS 204, FIPS 205 — finalized August 2024) and NIST SP 800-57 / SP 800-131A for classical baselines.

## 1. Primitive Classification & Non-Conflation Principle

QUANTUMSHIELD AI strictly separates cryptographic primitives by mathematical function. **Do not conflate** Key Encapsulation Mechanisms (KEM), Public-Key Encryption (PKE), Symmetric Encryption (AEAD/Block Ciphers), and Digital Signature Algorithms (DSA):

| Primitive Class | Purpose | Classical Examples | Post-Quantum NIST Standards |
| :--- | :--- | :--- | :--- |
| **Key Encapsulation Mechanism (KEM)** | Establish a shared secret over an untrusted channel | RSA-KEM, ECDH / X25519 (Key Agreement) | **ML-KEM** (FIPS 203) |
| **Digital Signature Algorithm (DSA)** | Message authentication, integrity, non-repudiation | RSA-PSS / RSA-PKCS#1 v1.5, ECDSA, EdDSA | **ML-DSA** (FIPS 204), **SLH-DSA** (FIPS 205) |
| **Symmetric Encryption (AEAD)** | Bulk data confidentiality & integrity | AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 | **AES-256-GCM** (Grover-resistant with 256-bit key) |

---

## 2. Classical Cryptographic Algorithms (Quantum-Vulnerable vs. Quantum-Resistant)

### 2.1 RSA (Rivest–Shamir–Adleman)
- **Purpose:** Public-key encryption (RSA-OAEP) and digital signatures (RSA-PSS, PKCS#1 v1.5).
- **Hardness Assumption:** Integer Factorization Problem (IFP).
- **Quantum Threat:** **Broken by Shor's Algorithm** in polynomial time on a Cryptographically Relevant Quantum Computer (CRQC).
- **Key & Artifact Sizes (bytes):**
  - **RSA-2048:** ~112-bit classical security; Public key (SPKI DER) ~294 B; Private key (PKCS#8 DER) ~1,218 B; Signature 256 B.
  - **RSA-3072:** ~128-bit classical security; Public key ~422 B; Private key ~1,766 B; Signature 384 B.
  - **RSA-4096:** ~140-bit classical security; Public key ~550 B; Private key ~2,374 B; Signature 512 B.
- **Performance Considerations:** Fast verification/encryption ($e = 65537$), slow key generation and signing/decryption ($O(n^3)$ modular exponentiation).
- **Migration Path:**
  - RSA Key Exchange / RSA-OAEP $\rightarrow$ **ML-KEM-768** or **ML-KEM-1024** (or hybrid `X25519+ML-KEM-768`).
  - RSA Signatures $\rightarrow$ **ML-DSA-65** / **ML-DSA-87** (or **SLH-DSA** for conservative long-lived root/firmware signing).

### 2.2 ECC / ECDH / ECDSA (Elliptic Curve Cryptography)
- **Purpose:** Key agreement (ECDH, X25519) and digital signatures (ECDSA, Ed25519).
- **Hardness Assumption:** Elliptic Curve Discrete Logarithm Problem (ECDLP).
- **Quantum Threat:** **Broken by Shor's Algorithm** (often requires fewer logical qubits than RSA of equivalent classical strength).
- **Key & Artifact Sizes (bytes):**
  - **P-256 (secp256r1):** 128-bit classical security; Raw public key 64 B (uncompressed 65 B, SPKI DER ~91 B); Private scalar 32 B; ECDSA signature 64 B (DER ~70–72 B).
  - **P-384 (secp384r1):** 192-bit classical security; Raw public key 96 B (SPKI DER ~120 B); Private scalar 48 B; ECDSA signature 96 B (DER ~102–104 B).
  - **X25519 / Ed25519:** 128-bit classical security; Public key 32 B; Private key 32 B; Ed25519 signature 64 B.
- **Performance Considerations:** Very fast key generation, compact keys/signatures, low bandwidth overhead.
- **Migration Path:**
  - ECDH / X25519 $\rightarrow$ **ML-KEM-768** (recommended baseline) or hybrid `X25519MLKEM768`.
  - ECDSA / Ed25519 $\rightarrow$ **ML-DSA-44** / **ML-DSA-65** (or hybrid dual-signature during transition).

### 2.3 AES (Advanced Encryption Standard)
- **Purpose:** Symmetric block cipher; used in authenticated modes (**AES-GCM**) for bulk encryption.
- **Quantum Threat:** **Not broken by Shor's algorithm.** Grover's algorithm provides at most a quadratic speedup for brute-force key search ($O(2^{k/2})$).
- **Key & Artifact Sizes:**
  - **AES-128:** 16-byte key, 16-byte block. Effective post-quantum security $\approx 64$ bits (marginally below 128-bit target; upgrade recommended for high-security/long-term data).
  - **AES-256:** 32-byte key, 16-byte block. Effective post-quantum security $\approx 128$ bits (**Quantum-Safe**).
- **Performance Considerations:** Hardware-accelerated (AES-NI / ARMv8 Crypto) at multi-GB/s throughput.
- **Migration Path:** **AES-128 $\rightarrow$ AES-256** (key-size doubling; no algorithmic replacement needed).

---

## 3. Post-Quantum Cryptographic Standards (NIST FIPS 203, 204, 205)

### 3.1 ML-KEM — Module-Lattice-Based Key-Encapsulation Mechanism (FIPS 203)
- **Origin:** CRYSTALS-Kyber.
- **Purpose:** Key encapsulation (establishing shared secrets). **Not** a signature or bulk encryption algorithm.
- **Hardness Assumption:** Module Learning With Errors (MLWE).
- **Parameter Sets (Verified against NIST FIPS 203):**

| Parameter Set | NIST Security Category | Encapsulation Key (Public) | Decapsulation Key (Secret) | Ciphertext | Shared Secret |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **ML-KEM-512** | Category 1 ($\approx$ AES-128) | 800 B | 1,632 B | 768 B | 32 B |
| **ML-KEM-768** | Category 3 ($\approx$ AES-192) | 1,184 B | 2,400 B | 1,088 B | 32 B |
| **ML-KEM-1024** | Category 5 ($\approx$ AES-256) | 1,568 B | 3,168 B | 1,568 B | 32 B |

- **Performance & Operational Considerations:**
  - Very fast keygen, encapsulation, and decapsulation (comparable to or faster than ECDH, dramatically faster than RSA).
  - Public key and ciphertext are 10x–35x larger than X25519 (32 B), impacting TLS handshake packet sizes.
  - **Replaces:** ECDH, X25519, RSA key transport/RSA-KEM.

### 3.2 ML-DSA — Module-Lattice-Based Digital Signature Algorithm (FIPS 204)
- **Origin:** CRYSTALS-Dilithium.
- **Purpose:** General-purpose digital signatures.
- **Hardness Assumption:** Module Learning With Errors (MLWE) and Module Short Integer Solution (MSIS).
- **Parameter Sets (Verified against NIST FIPS 204):**

| Parameter Set | NIST Security Category | Public Key | Private Key | Signature |
| :--- | :---: | :---: | :---: | :---: |
| **ML-DSA-44** | Category 2 | 1,312 B | 2,560 B | 2,420 B |
| **ML-DSA-65** | Category 3 | 1,952 B | 4,032 B | 3,309 B |
| **ML-DSA-87** | Category 5 | 2,592 B | 4,896 B | 4,627 B |

- **Performance & Operational Considerations:**
  - Fast verification and competitive keygen; signing uses rejection sampling (variable-time loops if not carefully masked).
  - Signatures are 38x–72x larger than ECDSA P-256 (64 B), which can cause TCP segmentation in X.509 certificate chains.
  - **Replaces:** ECDSA, Ed25519, RSA signatures.

### 3.3 SLH-DSA — Stateless Hash-Based Digital Signature Algorithm (FIPS 205)
- **Origin:** SPHINCS+.
- **Purpose:** Conservative stateless hash-based digital signatures (fallback if lattice assumptions are weakened).
- **Hardness Assumption:** Security of the underlying cryptographic hash function (SHA-2 or SHAKE256) — minimal mathematical assumptions.
- **Parameter Sets (Verified against NIST FIPS 205):**
  - Available in `SHA2` and `SHAKE` variants; `-s` = small signature, `-f` = fast signing.

| Parameter Set | NIST Security Category | Public Key | Private Key | Signature |
| :--- | :---: | :---: | :---: | :---: |
| **SLH-DSA-*-128s** | Category 1 | 32 B | 64 B | 7,856 B |
| **SLH-DSA-*-128f** | Category 1 | 32 B | 64 B | 17,088 B |
| **SLH-DSA-*-192s** | Category 3 | 48 B | 96 B | 16,224 B |
| **SLH-DSA-*-192f** | Category 3 | 48 B | 96 B | 35,664 B |
| **SLH-DSA-*-256s** | Category 5 | 64 B | 128 B | 29,792 B |
| **SLH-DSA-*-256f** | Category 5 | 64 B | 128 B | 49,856 B |

- **Performance & Operational Considerations:**
  - Tiny public/private keys (32–64 B), but very large signatures (7.8 KB – 49.8 KB) and slower signing than ML-DSA.
  - Best suited for **code signing, firmware signing, and Root CA certificates** where signing is infrequent and long-term conservative security is paramount.
  - **Replaces:** RSA/ECDSA for high-assurance root trust and software integrity.

---

## 4. Migration Relationship Matrix

| Legacy Asset / Usage | Risk Profile | Recommended PQC Target | Transition / Hybrid Option |
| :--- | :--- | :--- | :--- |
| TLS Key Exchange (ECDHE / X25519) | High (Harvest Now, Decrypt Later) | **ML-KEM-768** / **ML-KEM-1024** | `X25519MLKEM768` (IETF hybrid) |
| TLS Leaf Certificates (ECDSA / RSA) | Medium-High (Impersonation at CRQC) | **ML-DSA-44** / **ML-DSA-65** | Dual-cert / Hybrid X.509 |
| Root CA & Firmware Signing | Critical (Long-lived trust anchors) | **ML-DSA-87** or **SLH-DSA-*-256s** | Dual-signature |
| Symmetric Data at Rest (AES-128) | Low-Medium (Grover halving) | **AES-256-GCM** | Key rotation to 256-bit |
| Symmetric Data at Rest (AES-256) | Quantum-Safe | Retain **AES-256-GCM** | N/A |


## Enterprise Quantum Exposure Separation (Phase 5.6)
- Public-key asymmetric primitives (`RSA`, `ECC`, `X25519`) are evaluated separately from symmetric ciphers (`AES-128` vs `AES-256` Grover margin), hash functions (`SHA-256`, `SHA3-256` vs deprecated `MD5`/`SHA-1`), and NIST PQC standards (`FIPS 203/204/205`).
- Unknown or unclassified algorithms are explicitly flagged for manual cryptographic review rather than assumed safe.


## PROTOGUARD Hybrid Key-Establishment Boundaries (Phase 5.7)
- Classical `X25519` (RFC 7748) and `ECDH-P256` (NIST SP 800-56A) are combined with `ML-KEM-512/768/1024` (NIST FIPS 203) via domain-separated HKDF-SHA256 (`QUANTUMSHIELD-PROTOGUARD-HYBRID-v1`) as a local research combiner, explicitly distinguished from IETF wire-level TLS 1.3 hybrid groups.


## SIGNSENTRY Digital Signature & Envelope Boundaries (Phase 5.8)
- Post-quantum signatures follow NIST FIPS 204 (`ML-DSA-44/65/87`) and FIPS 205 (`SLH-DSA-SHA2-*`), clearly separated from classical `ECDSA-P256` and `RSA-2048/3072` (PSS).
- Canonical detached envelopes (`signsentry.envelope.v1`) bind artifact digest, hash algorithm, artifact size, and signature algorithm using ephemeral in-memory keys; mathematical validity confirms key possession only, not trusted identity.


## Defensive Side-Channel Evaluation Boundaries (Phase 5.9)
- Welch TVLA, SNR, and NICV detect statistical distributional differences across trace groups; threshold crossings do not constitute proof of practical key recovery or formal FIPS/CC certification.


## Phase 5.10 Cross-Domain Comparison Rules
- Cross-module comparisons (e.g., `benchmark` vs `decision` or distinct side-channel datasets) are flagged `compatible=false` rather than normalizing incompatible metrics.


## Phase 5.11 Final Cryptographic & Risk Boundaries
- Quantum migration exposure findings (`RSA`, `ECC`, `X25519`) are explicitly separated from classical deprecated primitives (`Weak-Legacy`) and software supply-chain vulnerabilities, and are never equated with active compromises.
