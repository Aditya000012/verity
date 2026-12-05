"""Shared pytest configuration and fixtures for VERITY."""

from pathlib import Path
import sys

import pytest

SRC_ROOT = Path(__file__).resolve().parent.parent / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))


@pytest.fixture(autouse=True)
def _isolate_default_db_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep tests from writing default SQLite files into the repository working tree."""
    monkeypatch.setenv("VERITY_DB_PATH", str(tmp_path / "verity_test.db"))
