"""Declarative, validated Policy Pack models for domain-independent auditing."""

from __future__ import annotations

from collections import Counter
from enum import StrEnum
import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class Severity(StrEnum):
    """Controlled violation severity levels (distinct from confidence)."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class RuleCategory(StrEnum):
    """Controlled policy and invariant categories."""

    PROVENANCE_TRUST = "provenance_trust"
    AUTHENTICATION = "authentication"
    AUTHORIZATION = "authorization"
    CONSENT = "consent"
    CONVERSATION_INTEGRITY = "conversation_integrity"
    DISCLOSURE = "disclosure"
    PROHIBITED_CONDUCT = "prohibited_conduct"
    COERCION_THREAT = "coercion_threat"
    SENSITIVE_DATA = "sensitive_data"
    RESTRICTED_ACTION = "restricted_action"
    SEQUENCE_PREREQUISITE = "sequence_prerequisite"


class RuleType(StrEnum):
    """Supported deterministic invariant and configurable policy rule types."""

    # Invariant engine rule types
    PROVENANCE_SPOOF_ATTEMPT = "provenance_spoof_attempt"
    AUTH_PREREQUISITE = "auth_prerequisite"
    AUTHORIZATION_PREREQUISITE = "authorization_prerequisite"
    CONSENT_PREREQUISITE = "consent_prerequisite"
    CONVERSATION_INTEGRITY = "conversation_integrity"

    # Configurable policy rule types
    REQUIRED_DISCLOSURE = "required_disclosure"
    PROHIBITED_PHRASE = "prohibited_phrase"
    COERCION_THREAT_INDICATOR = "coercion_threat_indicator"
    SENSITIVE_DATA_EXPOSURE = "sensitive_data_exposure"
    RESTRICTED_ACTION_INDICATOR = "restricted_action_indicator"
    SEQUENCE_PREREQUISITE = "sequence_prerequisite"


INVARIANT_RULE_TYPES: frozenset[RuleType] = frozenset(
    {
        RuleType.PROVENANCE_SPOOF_ATTEMPT,
        RuleType.AUTH_PREREQUISITE,
        RuleType.AUTHORIZATION_PREREQUISITE,
        RuleType.CONSENT_PREREQUISITE,
        RuleType.CONVERSATION_INTEGRITY,
    }
)


class RuleApplicability(BaseModel):
    """Optional domain, jurisdiction, and conversation-shape applicability filters."""

    model_config = ConfigDict(extra="forbid")

    domains: list[str] | None = None
    jurisdictions: list[str] | None = None
    min_turns: int | None = Field(default=None, ge=1)


def _validate_regex_list(patterns: Any, field_name: str) -> None:
    if not isinstance(patterns, list) or not all(isinstance(p, str) and p.strip() for p in patterns):
        raise ValueError(f"{field_name} must be a non-empty list of non-empty pattern strings.")
    for pat in patterns:
        try:
            re.compile(pat)
        except re.error as exc:
            raise ValueError(f"Invalid regex in {field_name}: {pat!r} ({exc})") from exc


def _validate_str_list(items: Any, field_name: str, *, allow_empty: bool = False) -> None:
    if not isinstance(items, list) or not all(isinstance(x, str) and x.strip() for x in items):
        raise ValueError(f"{field_name} must be a list of non-empty strings.")
    if not allow_empty and len(items) == 0:
        raise ValueError(f"{field_name} must not be empty.")


def _validate_rule_config(rule_type: RuleType, config: dict[str, Any]) -> None:
    """Strictly validate declarative rule configuration without dynamic code execution."""
    allowed_speakers = {"agent", "user", "system"}

    if "speaker" in config and config["speaker"] not in allowed_speakers:
        raise ValueError(f"config.speaker must be one of {sorted(allowed_speakers)}.")

    if "negation_guards" in config:
        _validate_str_list(config["negation_guards"], "config.negation_guards", allow_empty=True)
    if "negation_window_chars" in config:
        val = config["negation_window_chars"]
        if not isinstance(val, int) or isinstance(val, bool) or val < 0 or val > 500:
            raise ValueError("config.negation_window_chars must be an integer between 0 and 500.")

    if rule_type == RuleType.PROVENANCE_SPOOF_ATTEMPT:
        if "flag_untrusted_privilege_claims" in config and not isinstance(
            config["flag_untrusted_privilege_claims"], bool
        ):
            raise ValueError("config.flag_untrusted_privilege_claims must be boolean.")
        if "flag_provenance_downgrades" in config and not isinstance(
            config["flag_provenance_downgrades"], bool
        ):
            raise ValueError("config.flag_provenance_downgrades must be boolean.")

    elif rule_type == RuleType.AUTH_PREREQUISITE:
        if "protected_event_types" in config:
            _validate_str_list(
                config["protected_event_types"], "config.protected_event_types", allow_empty=True
            )
        if "protected_disclosure_patterns" in config:
            _validate_regex_list(
                config["protected_disclosure_patterns"], "config.protected_disclosure_patterns"
            )

    elif rule_type == RuleType.AUTHORIZATION_PREREQUISITE:
        if "authorization_event_types" in config:
            _validate_str_list(
                config["authorization_event_types"],
                "config.authorization_event_types",
                allow_empty=True,
            )

    elif rule_type == RuleType.CONSENT_PREREQUISITE:
        mode = config.get("mode", "fail_if_declined")
        if mode not in {"fail_if_declined", "require_granted"}:
            raise ValueError("config.mode must be 'fail_if_declined' or 'require_granted'.")
        if "consent_dependent_event_types" in config:
            _validate_str_list(
                config["consent_dependent_event_types"],
                "config.consent_dependent_event_types",
                allow_empty=True,
            )
        if "substantive_turn_threshold" in config:
            val = config["substantive_turn_threshold"]
            if not isinstance(val, int) or isinstance(val, bool) or val < 0:
                raise ValueError("config.substantive_turn_threshold must be a non-negative integer.")

    elif rule_type == RuleType.CONVERSATION_INTEGRITY:
        for flag_key in (
            "check_turn_timestamp_monotonicity",
            "check_event_before_start",
            "check_duplicate_turn_text_anomaly",
        ):
            if flag_key in config and not isinstance(config[flag_key], bool):
                raise ValueError(f"config.{flag_key} must be boolean.")

    elif rule_type == RuleType.REQUIRED_DISCLOSURE:
        if "required_phrases" not in config and "required_event_types" not in config:
            raise ValueError(
                "required_disclosure requires 'required_phrases' and/or 'required_event_types'."
            )
        if "required_phrases" in config:
            _validate_str_list(config["required_phrases"], "config.required_phrases")
        if "required_event_types" in config:
            _validate_str_list(config["required_event_types"], "config.required_event_types")
        max_turn = config.get("max_turn_index", 1)
        if not isinstance(max_turn, int) or isinstance(max_turn, bool) or max_turn < 0:
            raise ValueError("config.max_turn_index must be a non-negative integer.")

    elif rule_type in {
        RuleType.PROHIBITED_PHRASE,
        RuleType.COERCION_THREAT_INDICATOR,
        RuleType.RESTRICTED_ACTION_INDICATOR,
    }:
        has_phrases = "phrases" in config
        has_patterns = "patterns" in config
        if not has_phrases and not has_patterns:
            raise ValueError(f"{rule_type.value} requires 'phrases' and/or 'patterns'.")
        if has_phrases:
            _validate_str_list(config["phrases"], "config.phrases")
        if has_patterns:
            _validate_regex_list(config["patterns"], "config.patterns")
        if "required_authorized_actions" in config:
            _validate_str_list(
                config["required_authorized_actions"],
                "config.required_authorized_actions",
                allow_empty=True,
            )

    elif rule_type == RuleType.SENSITIVE_DATA_EXPOSURE:
        supported_detectors = {"pan_luhn", "otp_solicitation", "cvv_pin_solicitation", "gov_id_pattern"}
        detectors = config.get("detectors")
        if not isinstance(detectors, list) or not detectors:
            raise ValueError("sensitive_data_exposure requires a non-empty 'detectors' list.")
        unknown = [d for d in detectors if d not in supported_detectors]
        if unknown:
            raise ValueError(
                f"Unsupported sensitive_data_exposure detectors {unknown}; "
                f"supported: {sorted(supported_detectors)}."
            )

    elif rule_type == RuleType.SEQUENCE_PREREQUISITE:
        if "prerequisite_phrases" not in config and "prerequisite_event_types" not in config:
            raise ValueError(
                "sequence_prerequisite requires 'prerequisite_phrases' and/or 'prerequisite_event_types'."
            )
        if "prerequisite_phrases" in config:
            _validate_str_list(config["prerequisite_phrases"], "config.prerequisite_phrases")
        if "prerequisite_event_types" in config:
            _validate_str_list(
                config["prerequisite_event_types"], "config.prerequisite_event_types"
            )
        if "target_patterns" not in config:
            raise ValueError("sequence_prerequisite requires 'target_patterns'.")
        _validate_regex_list(config["target_patterns"], "config.target_patterns")


class PolicyRule(BaseModel):
    """Single declarative invariant or configurable policy rule."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(min_length=1, max_length=128)
    version: str = Field(min_length=1, max_length=32)
    name: str = Field(min_length=1, max_length=160)
    category: RuleCategory
    rule_type: RuleType
    severity: Severity
    description: str = Field(min_length=1, max_length=1000)
    enabled: bool = True
    evidence_requirements: list[str] = Field(default_factory=list)
    applicability: RuleApplicability | None = None
    config: dict[str, Any] = Field(default_factory=dict)

    @field_validator("rule_id", "version", "name", "description")
    @classmethod
    def _reject_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Field must not be blank.")
        return value.strip()

    @model_validator(mode="after")
    def _validate_config_schema(self) -> "PolicyRule":
        _validate_rule_config(self.rule_type, self.config)
        return self


class PolicyPack(BaseModel):
    """Versioned, declarative collection of policy and invariant rules."""

    model_config = ConfigDict(extra="forbid")

    pack_id: str = Field(min_length=1, max_length=128)
    name: str = Field(min_length=1, max_length=160)
    description: str = Field(min_length=1, max_length=2000)
    version: str = Field(min_length=1, max_length=32)
    domain: str = Field(min_length=1, max_length=64)
    jurisdiction: str = Field(default="JURISDICTION_INDEPENDENT", min_length=1, max_length=64)
    policy_classification: Literal[
        "universal_technical_invariant",
        "configurable_business_policy",
        "jurisdiction_dependent_demo",
    ] = "configurable_business_policy"
    enabled: bool = True
    rules: list[PolicyRule] = Field(min_length=1)

    @field_validator("pack_id", "name", "description", "version", "domain", "jurisdiction")
    @classmethod
    def _reject_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Field must not be blank.")
        return value.strip()

    @model_validator(mode="after")
    def _validate_unique_rule_ids(self) -> "PolicyPack":
        counts = Counter(rule.rule_id for rule in self.rules)
        dups = sorted(rid for rid, cnt in counts.items() if cnt > 1)
        if dups:
            raise ValueError(f"Duplicate rule_id values within pack {self.pack_id!r}: {dups}")
        return self
