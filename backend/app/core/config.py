"""Application configuration loaded from environment variables."""

from functools import lru_cache
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Central configuration for QUANTUMSHIELD AI."""

    app_name: str = "QUANTUMSHIELD AI"
    app_env: str = "development"
    app_version: str = "0.5.2-phase5"
    log_level: str = "INFO"

    backend_host: str = "127.0.0.1"
    backend_port: int = 8000
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    database_url: str = "sqlite:///./quantumshield.db"
    state_dir: str = ""

    discovery_max_file_size_bytes: int = 2_097_152
    discovery_max_files: int = 2000
    random_seed: int = 42

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def resolved_model_dir(self) -> Path:
        if self.state_dir:
            p = Path(self.state_dir) / "models"
        elif self.database_url.startswith("sqlite:////app/state"):
            p = Path("/app/state/models")
        else:
            p = Path(__file__).resolve().parents[3] / "models" / "classical"
        p.mkdir(parents=True, exist_ok=True)
        return p

    @property
    def resolved_manifest_dir(self) -> Path:
        if self.state_dir:
            p = Path(self.state_dir) / "experiments" / "runs"
        elif self.database_url.startswith("sqlite:////app/state"):
            p = Path("/app/state/experiments/runs")
        else:
            p = Path(__file__).resolve().parents[3] / "experiments" / "runs"
        p.mkdir(parents=True, exist_ok=True)
        return p


@lru_cache
def get_settings() -> Settings:
    return Settings()
