"""Runtime configuration for VERITY."""

from __future__ import annotations

import os
from pathlib import Path

from pydantic import BaseModel, Field

from verity.ingestion.models import IngestionLimits
from verity.resources import get_default_db_path, get_policy_dir, repo_checkout_root
from verity.streaming.models import StreamResourceLimits

PROJECT_ROOT = repo_checkout_root() or Path(__file__).resolve().parents[2]
DEFAULT_DB_PATH = get_default_db_path()
DEFAULT_POLICY_DIR = get_policy_dir()


def _resolve_env_path(env_var: str, default: Path) -> Path:
    raw = os.environ.get(env_var)
    if raw and raw.strip():
        candidate = Path(raw.strip()).expanduser()
        if candidate.is_absolute():
            return candidate
        base = repo_checkout_root() or Path.cwd()
        return (base / candidate).resolve()
    return default


class Settings(BaseModel):
    """Application settings anchored to project root unless explicitly overridden."""

    app_name: str = "VERITY"
    db_path: Path = Field(default_factory=lambda: _resolve_env_path("VERITY_DB_PATH", DEFAULT_DB_PATH))
    policy_dir: Path = Field(
        default_factory=lambda: _resolve_env_path("VERITY_POLICY_DIR", DEFAULT_POLICY_DIR)
    )
    default_policy_pack: str = "fintech_collections_in_v1"
    ingestion_limits: IngestionLimits = Field(default_factory=IngestionLimits)
    stream_limits: StreamResourceLimits = Field(default_factory=StreamResourceLimits)
