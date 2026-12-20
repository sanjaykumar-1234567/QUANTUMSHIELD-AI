"""Pydantic schemas for reproducible classical and post-quantum cryptographic benchmarking."""

from datetime import datetime
from typing import Literal
from pydantic import BaseModel, Field


PrimitiveType = Literal["kem_or_kex", "signature", "symmetric_aead", "pke"]
QuantumStatus = Literal["vulnerable", "grover_reduced", "quantum_safe"]
DataOrigin = Literal["measured", "external", "simulated"]
OperationType = Literal[
    "keygen",
    "sign",
    "verify",
    "encaps",
    "decaps",
    "shared_secret",
    "encrypt",
    "decrypt",
]


class BenchmarkRequest(BaseModel):
    algorithms: list[str] = Field(
        default=[
            "RSA-2048",
            "ECDSA-P256",
            "X25519",
            "AES-256-GCM",
            "ML-KEM-512",
            "ML-KEM-768",
            "ML-KEM-1024",
            "ML-DSA-44",
            "ML-DSA-65",
            "ML-DSA-87",
        ],
        description="Canonical algorithm names to benchmark.",
    )
    repetitions: int = Field(default=10, ge=3, le=500)
    warmup_iterations: int = Field(default=2, ge=0, le=50)
    payload_bytes: int = Field(default=1024, ge=64, le=1_048_576)
    notes: str | None = None


class BenchmarkMeasurementResult(BaseModel):
    algorithm: str
    primitive_type: PrimitiveType
    quantum_status: QuantumStatus
    operation: OperationType
    supported: bool
    limitation_reason: str | None = None

    mean_ms: float | None = None
    median_ms: float | None = None
    std_ms: float | None = None
    min_ms: float | None = None
    max_ms: float | None = None
    ops_per_sec: float | None = None
    peak_memory_kb: float | None = None
    process_rss_kb: float | None = None
    verified: bool | None = None

    public_key_bytes: int | None = None
    private_key_bytes: int | None = None
    signature_bytes: int | None = None
    ciphertext_bytes: int | None = None


class BenchmarkRunResponse(BaseModel):
    run_id: str
    created_at: datetime
    repetitions: int
    warmup_iterations: int = 1
    data_origin: DataOrigin = "measured"
    liboqs_version: str | None = None
    environment: dict[str, str]
    notes: str | None = None
    measurements: list[BenchmarkMeasurementResult]
