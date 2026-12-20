"""SQLAlchemy ORM models separating measured benchmarks, discovery metadata, and provenance."""

from datetime import datetime, timezone
from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.session import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class BenchmarkRunORM(Base):
    """Plane 1: Metadata for a cryptographic benchmark execution."""

    __tablename__ = "bench_runs"

    run_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    repetitions: Mapped[int] = mapped_column(Integer, nullable=False)
    environment_json: Mapped[str] = mapped_column(Text, nullable=False)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    measurements: Mapped[list["BenchmarkMeasurementORM"]] = relationship(
        back_populates="run", cascade="all, delete-orphan"
    )


class BenchmarkMeasurementORM(Base):
    """Plane 1: Individual measured operation statistics for a benchmark run."""

    __tablename__ = "bench_measurements"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("bench_runs.run_id"), index=True)
    algorithm: Mapped[str] = mapped_column(String(64), nullable=False)
    primitive_type: Mapped[str] = mapped_column(String(32), nullable=False)
    quantum_status: Mapped[str] = mapped_column(String(32), nullable=False)
    operation: Mapped[str] = mapped_column(String(32), nullable=False)
    supported: Mapped[bool] = mapped_column(Boolean, nullable=False)
    limitation_reason: Mapped[str | None] = mapped_column(Text, nullable=True)

    mean_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    median_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    std_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    min_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    max_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    peak_memory_kb: Mapped[float | None] = mapped_column(Float, nullable=True)

    public_key_bytes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    private_key_bytes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    signature_bytes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    ciphertext_bytes: Mapped[int | None] = mapped_column(Integer, nullable=True)

    run: Mapped[BenchmarkRunORM] = relationship(back_populates="measurements")


class DiscoveryScanORM(Base):
    """Plane 3: Metadata for a safe, read-only directory scan."""

    __tablename__ = "discovery_scans"

    scan_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    target_path: Mapped[str] = mapped_column(Text, nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    files_scanned: Mapped[int] = mapped_column(Integer, default=0)
    files_skipped: Mapped[int] = mapped_column(Integer, default=0)
    findings_count: Mapped[int] = mapped_column(Integer, default=0)
    secrets_redacted_count: Mapped[int] = mapped_column(Integer, default=0)


class DatasetManifestORM(Base):
    """Plane 2: Provenance registry for validated external datasets."""

    __tablename__ = "dataset_manifests"

    dataset_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(256), nullable=False)
    domain: Mapped[str] = mapped_column(String(64), nullable=False)
    source_url: Mapped[str] = mapped_column(Text, nullable=False)
    license: Mapped[str] = mapped_column(String(128), nullable=False)
    file_format: Mapped[str] = mapped_column(String(32), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    record_count: Mapped[int] = mapped_column(Integer, nullable=False)
    validated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
