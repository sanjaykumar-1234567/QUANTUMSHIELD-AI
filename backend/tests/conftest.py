"""Pytest session and per-test isolation fixtures.

Ensures all test runs (both Windows and Docker) use an isolated temporary
SQLite database and temporary STATE_DIR so production records and model
artifacts under /app/state or ./quantumshield.db are never modified.
"""

import os
from pathlib import Path
import pytest

from app.core.config import get_settings
from app.database.session import init_db


@pytest.fixture(scope="session", autouse=True)
def isolated_test_environment(tmp_path_factory: pytest.TempPathFactory):
    """Redirect DATABASE_URL and STATE_DIR to a temporary directory for the entire pytest session."""
    test_root: Path = tmp_path_factory.mktemp("quantumshield_pytest_state")
    test_db = test_root / "test_quantumshield.db"

    prev_db_url = os.environ.get("DATABASE_URL")
    prev_state_dir = os.environ.get("STATE_DIR")

    os.environ["DATABASE_URL"] = f"sqlite:///{test_db.as_posix()}"
    os.environ["STATE_DIR"] = str(test_root)
    get_settings.cache_clear()
    init_db()

    yield test_root

    if prev_db_url is None:
        os.environ.pop("DATABASE_URL", None)
    else:
        os.environ["DATABASE_URL"] = prev_db_url

    if prev_state_dir is None:
        os.environ.pop("STATE_DIR", None)
    else:
        os.environ["STATE_DIR"] = prev_state_dir

    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def clear_settings_cache_per_test():
    """Clear lru_cache on get_settings around each test so monkeypatched env vars never leak."""
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()
