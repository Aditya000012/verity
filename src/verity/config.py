"""Runtime configuration for VERITY."""

from __future__ import annotations

import os
from pathlib import Path

from pydantic import BaseModel, Field

from verity.ingestion.models import IngestionLimits

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DB_PATH = (PROJECT_ROOT / "data" / "verity.db").resolve()
DEFAULT_POLICY_DIR = (PROJECT_ROOT / "policies" / "packs").resolve()


def _resolve_env_path(env_var: str, default: Path) -> Path:
    raw = os.environ.get(env_var)
    if raw and raw.strip():
        candidate = Path(raw.strip()).expanduser()
        return candidate if candidate.is_absolute() else (PROJECT_ROOT / candidate).resolve()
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
