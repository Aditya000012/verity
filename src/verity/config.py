"""Runtime configuration for VERITY."""

from pathlib import Path
from pydantic import BaseModel, Field

from verity.ingestion.models import IngestionLimits


class Settings(BaseModel):
    """Minimal application settings resolved from defaults or explicit overrides."""

    app_name: str = "VERITY"
    db_path: Path = Field(default=Path("data/verity.db"))
    policy_dir: Path = Field(default=Path("policies/packs"))
    default_policy_pack: str = "fintech_collections_in_v1"
    ingestion_limits: IngestionLimits = Field(default_factory=IngestionLimits)
