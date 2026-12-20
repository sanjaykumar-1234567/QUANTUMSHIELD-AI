# Enterprise Cryptographic Asset Discovery Strategy — QUANTUMSHIELD AI

## 1. Security & Safety Constraints
- **Explicit Scope Only:** The scanner accepts a single user-specified directory path and refuses filesystem roots or non-existent paths.
- **Read-Only:** Never modifies, deletes, or executes scanned files.
- **Zero Secret Exposure:**
  - Files ending in `.key`, `.p12`, `.pfx` are never read into memory; only their presence is logged with `[REDACTED_PRIVATE_KEY_FILE]`.
  - Any file containing `PRIVATE KEY-----` headers is immediately redacted without returning file contents.
  - Inline credential patterns (`password=`, `api_key=`, `secret=`, `token=`, `Bearer ...`) are masked with `[REDACTED_SECRET]` prior to returning snippets.
- **Resource Bounds:** Enforces `DISCOVERY_MAX_FILE_SIZE_BYTES` (default 2 MiB) and `DISCOVERY_MAX_FILES` (default 2000), skipping `.git`, `node_modules`, `.venv`, `__pycache__`.

## 2. Detection Capabilities
1. **Algorithm References:** Regex detection for `RSA`, `ECDSA`, `ECDH`, `secp256r1`, `X25519`, `Ed25519`, `AES-128`, `AES-256`, and legacy broken primitives (`MD5`, `SHA-1`, `DES`, `3DES`, `RC4`).
2. **TLS Configurations:** Flags legacy protocols (`TLSv1.0`, `TLSv1.1`, `SSLv2`, `SSLv3`, `TLS_RSA_`) and identifies `TLSv1.3` baselines.
3. **Public X.509 Certificates:** Parses `.crt`, `.cer`, `.pem` public certificates using `cryptography.x509` to extract subject and signature algorithm OID without touching private keys.
4. **Cryptographic Dependencies:** Scans `requirements.txt`, `pyproject.toml`, `package.json`, `Pipfile`, `poetry.lock` for cryptographic libraries to feed Phase 2 OSV/OpenSSF integrity checks.
