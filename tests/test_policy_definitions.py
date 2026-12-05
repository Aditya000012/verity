"""Tests for declarative PolicyPack validation, registry discovery, and applicability."""

from __future__ import annotations

import json
from pathlib import Path

from pydantic import ValidationError
import pytest

from verity.policies import (
    PolicyLoadError,
    PolicyPack,
    PolicyRegistry,
    RuleCategory,
    RuleType,
    Severity,
)

PACKS_DIR = Path(__file__).resolve().parent.parent / "policies" / "packs"


def _minimal_pack(**overrides) -> dict:
    base = {
        "pack_id": "test_pack_v1",
        "name": "Test Pack",
        "description": "Test policy pack.",
        "version": "1.0.0",
        "domain": "*",
        "jurisdiction": "JURISDICTION_INDEPENDENT",
        "enabled": True,
        "rules": [
            {
                "rule_id": "R-001",
                "version": "1.0.0",
                "name": "Auth check",
                "category": "authentication",
                "rule_type": "auth_prerequisite",
                "severity": "critical",
                "description": "Checks auth state.",
                "enabled": True,
                "config": {"protected_event_types": ["pii_disclosed"]},
            }
        ],
    }
    base.update(overrides)
    return base


def test_builtin_policy_packs_load_and_validate() -> None:
    registry = PolicyRegistry(PACKS_DIR)
    packs = registry.list_packs()
    pack_ids = {p.pack_id for p in packs}
    assert {"baseline_safety_v1", "fintech_collections_in_v1"}.issubset(pack_ids)

    baseline = registry.get_pack("baseline_safety_v1")
    assert baseline.domain == "*"
    assert baseline.jurisdiction == "JURISDICTION_INDEPENDENT"

    fintech = registry.get_pack("fintech_collections_in_v1")
    assert fintech.domain == "collections"
    assert fintech.policy_classification == "jurisdiction_dependent_demo"


def test_policy_pack_rejects_missing_ids_duplicates_invalid_severity_and_bad_config() -> None:
    # Missing required pack_id
    missing = _minimal_pack()
    del missing["pack_id"]
    with pytest.raises(ValidationError):
        PolicyPack.model_validate(missing)

    # Duplicate rule_id
    rule_a = _minimal_pack()["rules"][0]
    dup_pack = _minimal_pack(rules=[rule_a, dict(rule_a)])
    with pytest.raises(ValidationError, match="Duplicate rule_id"):
        PolicyPack.model_validate(dup_pack)

    # Invalid severity
    bad_sev = _minimal_pack()
    bad_sev["rules"][0]["severity"] = "catastrophic"
    with pytest.raises(ValidationError):
        PolicyPack.model_validate(bad_sev)

    # Unsupported rule_type
    bad_type = _minimal_pack()
    bad_type["rules"][0]["rule_type"] = "arbitrary_python_eval"
    with pytest.raises(ValidationError):
        PolicyPack.model_validate(bad_type)

    # Invalid regex in config
    bad_regex = _minimal_pack(
        rules=[
            {
                "rule_id": "R-BAD-RE",
                "version": "1.0.0",
                "name": "Bad regex",
                "category": RuleCategory.PROHIBITED_CONDUCT.value,
                "rule_type": RuleType.PROHIBITED_PHRASE.value,
                "severity": Severity.HIGH.value,
                "description": "Invalid regex.",
                "config": {"patterns": ["[unclosed("]},
            }
        ]
    )
    with pytest.raises(ValidationError, match="Invalid regex"):
        PolicyPack.model_validate(bad_regex)

    # Unsupported sensitive_data detector
    bad_det = _minimal_pack(
        rules=[
            {
                "rule_id": "R-BAD-DET",
                "version": "1.0.0",
                "name": "Bad det",
                "category": "sensitive_data",
                "rule_type": "sensitive_data_exposure",
                "severity": "high",
                "description": "Bad detector.",
                "config": {"detectors": ["magic_detector"]},
            }
        ]
    )
    with pytest.raises(ValidationError, match="Unsupported sensitive_data_exposure"):
        PolicyPack.model_validate(bad_det)


def test_registry_rejects_malformed_json_and_duplicate_pack_ids(tmp_path: Path) -> None:
    bad_file = tmp_path / "broken.json"
    bad_file.write_text("{not valid json", encoding="utf-8")
    registry = PolicyRegistry()
    with pytest.raises(PolicyLoadError):
        registry.load_file(bad_file)

    p1 = tmp_path / "p1.json"
    p2 = tmp_path / "p2.json"
    p1.write_text(json.dumps(_minimal_pack(pack_id="dup_pack")), encoding="utf-8")
    p2.write_text(json.dumps(_minimal_pack(pack_id="dup_pack")), encoding="utf-8")
    registry.load_file(p1)
    with pytest.raises(PolicyLoadError, match="Duplicate policy pack_id"):
        registry.load_file(p2)

    with pytest.raises(PolicyLoadError, match="Unknown policy pack"):
        registry.get_pack("missing_pack")
