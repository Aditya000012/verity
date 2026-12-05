"""Safe declarative Policy Pack loader and registry."""

from __future__ import annotations

from pathlib import Path
import orjson
from pydantic import ValidationError

from verity.policies.models import PolicyPack


class PolicyLoadError(ValueError):
    """Raised when a policy pack cannot be read, parsed, or validated."""


class PolicyRegistry:
    """Discovers, validates, and serves declarative Policy Packs from a directory."""

    def __init__(self, policy_dir: Path | None = None) -> None:
        self._packs: dict[str, PolicyPack] = {}
        self.policy_dir = policy_dir
        if policy_dir is not None and policy_dir.exists():
            self.load_directory(policy_dir)

    def load_file(self, path: Path) -> PolicyPack:
        """Load and strictly validate a single JSON policy pack file."""
        try:
            raw_bytes = path.read_bytes()
        except OSError as exc:
            raise PolicyLoadError(f"Failed to read policy pack {path}: {exc}") from exc

        try:
            data = orjson.loads(raw_bytes)
        except orjson.JSONDecodeError as exc:
            raise PolicyLoadError(f"Malformed JSON in policy pack {path}: {exc}") from exc

        try:
            pack = PolicyPack.model_validate(data)
        except ValidationError as exc:
            raise PolicyLoadError(f"Invalid policy pack {path}: {exc}") from exc

        if pack.pack_id in self._packs:
            raise PolicyLoadError(
                f"Duplicate policy pack_id {pack.pack_id!r} encountered in {path}."
            )
        self._packs[pack.pack_id] = pack
        return pack

    def load_directory(self, directory: Path) -> list[PolicyPack]:
        """Discover and validate all *.json policy packs inside directory."""
        if not directory.exists():
            raise PolicyLoadError(f"Policy pack directory does not exist: {directory}")
        loaded: list[PolicyPack] = []
        for path in sorted(directory.glob("*.json")):
            loaded.append(self.load_file(path))
        return loaded

    def register(self, pack: PolicyPack) -> None:
        """Register an already-validated PolicyPack instance."""
        if pack.pack_id in self._packs:
            raise PolicyLoadError(f"Duplicate policy pack_id {pack.pack_id!r}.")
        self._packs[pack.pack_id] = pack

    def list_packs(self, *, enabled_only: bool = False) -> list[PolicyPack]:
        """Return registered packs sorted by pack_id."""
        packs = [self._packs[k] for k in sorted(self._packs)]
        if enabled_only:
            return [p for p in packs if p.enabled]
        return packs

    def get_pack(self, pack_id: str) -> PolicyPack:
        """Retrieve a pack by ID or raise PolicyLoadError."""
        if pack_id not in self._packs:
            available = ", ".join(sorted(self._packs)) or "<none>"
            raise PolicyLoadError(
                f"Unknown policy pack {pack_id!r}. Available packs: {available}."
            )
        return self._packs[pack_id]

    def resolve_packs(self, pack_ids: list[str] | None = None) -> list[PolicyPack]:
        """Resolve specific pack IDs or return all enabled packs if pack_ids is None."""
        if pack_ids is None:
            return self.list_packs(enabled_only=True)
        return [self.get_pack(pid) for pid in pack_ids]
