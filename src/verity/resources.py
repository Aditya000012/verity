"""Packaged and development-checkout resource resolution for VERITY.

Resolves policy packs, sample datasets, evaluation corpora, dashboard assets,
and safe default SQLite database locations whether VERITY is executed from an
editable repository checkout or a standalone non-editable wheel installation.
"""

from __future__ import annotations

from importlib import resources as importlib_resources
from pathlib import Path


def package_root() -> Path:
    """Return the root filesystem directory of the installed `verity` package."""
    return Path(str(importlib_resources.files("verity"))).resolve()


def repo_checkout_root() -> Path | None:
    """Return the enclosing source repository root when running from a checkout, else None."""
    candidate = Path(__file__).resolve().parents[2]
    if (
        (candidate / "pyproject.toml").is_file()
        and (candidate / "policies" / "packs").is_dir()
        and (candidate / "src" / "verity").is_dir()
    ):
        return candidate.resolve()
    return None


def _resolve_resource_dir(repo_rel: str, bundled_rel: str) -> Path:
    repo = repo_checkout_root()
    if repo is not None:
        repo_path = (repo / repo_rel).resolve()
        if repo_path.exists():
            return repo_path
    return (package_root() / "_bundled" / bundled_rel).resolve()


def get_policy_dir() -> Path:
    """Return the default directory containing enabled policy packs."""
    return _resolve_resource_dir("policies/packs", "policies/packs")


def get_extended_policy_dir() -> Path:
    """Return the directory containing extended multi-turn enterprise policy packs."""
    return _resolve_resource_dir("policies/extended_packs", "policies/extended_packs")


def get_samples_dir() -> Path:
    """Return the directory containing bundled sample JSON/JSONL batches."""
    return _resolve_resource_dir("data/samples", "data/samples")


def get_eval_dir() -> Path:
    """Return the directory containing bundled adversarial & procedural evaluation corpora."""
    return _resolve_resource_dir("data/eval", "data/eval")


def get_assets_dir() -> Path:
    """Return the directory containing static SVG assets for the dashboard."""
    return (package_root() / "dashboard" / "assets").resolve()


def get_default_db_path() -> Path:
    """Return a safe writable default SQLite path independent of CWD in wheel installs."""
    repo = repo_checkout_root()
    if repo is not None and (repo / "data").is_dir():
        return (repo / "data" / "verity.db").resolve()
    return (Path.home() / ".verity" / "verity.db").resolve()
