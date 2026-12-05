"""Phase 0 smoke tests verifying package structure, CLI entry point, and Python 3.14.3 deps."""

import importlib
import sqlite3
import sys

from verity import __version__
from verity.cli import main
from verity.config import Settings


def test_python_version_is_3_14() -> None:
    assert sys.version_info[:2] == (3, 14)


def test_verity_packages_import() -> None:
    subpackages = [
        "verity",
        "verity.config",
        "verity.cli",
        "verity.policies",
        "verity.ingestion",
        "verity.normalization",
        "verity.detection",
        "verity.storage",
        "verity.dashboard",
    ]
    for module_name in subpackages:
        mod = importlib.import_module(module_name)
        assert mod is not None
    assert __version__ == "0.1.0"


def test_settings_and_cli_smoke(capsys) -> None:
    settings = Settings()
    assert settings.app_name == "VERITY"
    assert settings.default_policy_pack == "fintech_collections_in_v1"

    exit_code = main(["--version"])
    captured = capsys.readouterr()
    assert exit_code == 0
    assert "verity 0.1.0" in captured.out


def test_core_dependencies_import() -> None:
    for dep in ("orjson", "pandas", "plotly", "pydantic", "rapidfuzz", "streamlit"):
        mod = importlib.import_module(dep)
        assert mod is not None
    assert sqlite3.sqlite_version_info >= (3, 40, 0)
