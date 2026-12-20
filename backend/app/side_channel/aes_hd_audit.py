"""Phase 5.12 AES_HD Scientific Validation & Research Audit service."""

import json
from pathlib import Path
from typing import Any

from app.core.config import get_settings


def get_aes_hd_audit_path() -> Path:
    """Resolve the persisted Phase 5.12 AES_HD audit artifact path."""
    settings = get_settings()
    base = Path(settings.state_dir) if settings.state_dir else Path(".")
    return base / "aes_hd_phase5_12_audit.json"


def load_aes_hd_audit_report() -> dict[str, Any]:
    """Load the persisted Phase 5.12 AES_HD scientific validation report if present."""
    path = get_aes_hd_audit_path()
    if not path.exists():
        return {
            "available": False,
            "artifact_path": str(path),
            "detail": "Phase 5.12 AES_HD validation artifact not found in state directory.",
        }
    data = json.loads(path.read_text(encoding="utf-8"))
    return {
        "available": True,
        "artifact_path": str(path),
        **data,
    }
