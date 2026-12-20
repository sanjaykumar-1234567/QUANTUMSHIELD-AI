# Data Schema Specification — QUANTUMSHIELD AI

All schemas are implemented in Pydantic v2 (`backend/app/schemas/` and `backend/app/benchmark/schemas.py`) and persisted in SQLite (`quantumshield.db`) with strict provenance tracking.

---

## 1. Benchmark Schema (Plane 1: Measured Data)

### `BenchmarkRun`
| Field | Type | Description |
| :--- | :--- | :--- |
| `run_id` | `str (UUID)` | Unique benchmark run identifier |
| `created_at` | `datetime (UTC)` | Execution timestamp |
| `environment` | `dict` | Python version, OS, CPU arch, library versions (`cryptography`, `pycryptodome`) |
| `repetitions` | `int` | Number of measured iterations per operation |
| `notes` | `str \| None` | Optional run description |

### `BenchmarkMeasurement`
| Field | Type | Description |
| :--- | :--- | :--- |
| `run_id` | `str (UUID)` | Foreign key to `BenchmarkRun` |
| `algorithm` | `str` | Canonical name (e.g., `RSA-2048`, `ECDSA-P256`, `X25519`, `AES-256-GCM`) |
| `primitive_type` | `enum` | `kem_or_kex` \| `signature` \| `symmetric_aead` \| `pke` |
| `quantum_status` | `enum` | `vulnerable` \| `grover_reduced` \| `quantum_safe` |
| `operation` | `enum` | `keygen` \| `sign` \| `verify` \| `encaps` \| `decaps` \| `encrypt` \| `decrypt` \| `shared_secret` |
| `supported` | `bool` | `True` if executed with real crypto; `False` if unsupported by installed library |
| `limitation_reason` | `str \| None` | Honest explanation when `supported=False` (e.g., ML-KEM not in `cryptography` 43.x) |
| `mean_ms` | `float \| None` | Mean CPU/wall execution time in milliseconds |
| `median_ms` | `float \| None` | Median execution time in milliseconds |
| `std_ms` | `float \| None` | Sample standard deviation in milliseconds |
| `min_ms` / `max_ms` | `float \| None` | Observed bounds in milliseconds |
| `peak_memory_kb` | `float \| None` | Peak traced allocation (`tracemalloc`) in KiB |
| `public_key_bytes` | `int \| None` | Measured DER/raw public key size |
| `private_key_bytes` | `int \| None` | Measured DER/raw private key size |
| `signature_bytes` | `int \| None` | Measured signature size (for `signature` primitives only) |
| `ciphertext_bytes` | `int \| None` | Measured ciphertext size (for `kem`/`pke`/`aead` only) |

---

## 2. Discovery Schema (Plane 3: Enterprise Asset Metadata)

### `DiscoveryScan`
- `scan_id` (`UUID`), `target_path` (`str`, explicitly user-selected), `started_at` (`datetime`), `files_scanned` (`int`), `files_skipped` (`int`), `findings_count` (`int`), `secrets_redacted_count` (`int`).

### `DiscoveryFinding`
- `finding_id` (`UUID`), `scan_id` (`UUID`), `relative_path` (`str`), `line_number` (`int | None`), `category` (`algorithm_ref` | `tls_config` | `certificate` | `dependency` | `outdated_config`), `detected_algorithm` (`str`), `severity` (`info` | `low` | `medium` | `high` | `critical`), `redacted_snippet` (`str` — never contains raw private keys, passwords, or tokens), `recommendation` (`str`).

---

## 3. Dataset Provenance Schema (Plane 2: External Datasets)

### `DatasetManifestRecord`
- `dataset_id` (`str`), `name` (`str`), `domain` (`pqc` | `side_channel` | `certificate` | `integrity` | `protocol`), `source_url` (`str`), `license` (`str`), `file_format` (`str`), `sha256` (`str`), `record_count` (`int`), `validated_at` (`datetime`).
