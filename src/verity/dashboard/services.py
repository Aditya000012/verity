"""Shared dashboard backend-service bridges and cached read-only queries."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Literal

import orjson
import streamlit as st

from verity import __version__
from verity.config import Settings
from verity.evaluation import EvaluationReport, evaluate_adversarial_corpus, load_adversarial_corpus
from verity.policies import PolicyLoadError, PolicyPack, PolicyRegistry
from verity.resources import (
    get_assets_dir,
    get_eval_dir,
    get_extended_policy_dir,
    get_samples_dir,
    repo_checkout_root,
)

REPOROOT_UNUSED = None
REPO_ROOT = repo_checkout_root() or Path(__file__).resolve().parents[3]
SAMPLES_DIR = get_samples_dir()
EVAL_DIR = get_eval_dir()
ASSETS_DIR = get_assets_dir()


def load_available_packs(
    settings: Settings, *, enabled_only: bool = True
) -> tuple[list[PolicyPack], str | None]:
    """Load validated policy packs safely from configured policy directory."""
    try:
        registry = PolicyRegistry(settings.policy_dir)
        return registry.list_packs(enabled_only=enabled_only), None
    except PolicyLoadError as exc:
        return [], str(exc)


@st.cache_data(show_spinner="Evaluating adversarial split...")
def evaluate_split_cached(
    split: Literal["dev", "validation", "final_test", "holdout_second_v2", "dev_generalization"],
    policy_dir_str: str,
) -> tuple[EvaluationReport, dict[str, str | int]]:
    """Run read-only evaluation on an adversarial or holdout split and collect SHA-256 provenance."""
    split_specs = {
        "final_test": ("final_test_corpus.jsonl", "final_test_manifest.json", "final_test", False, True),
        "validation": ("adversarial_corpus.jsonl", "manifest.json", "validation", False, True),
        "dev": ("adversarial_corpus.jsonl", "manifest.json", "dev", False, True),
        "holdout_second_v2": ("holdout_second_v2_corpus.jsonl", "holdout_second_v2_manifest.json", "holdout", True, True),
        "dev_generalization": ("dev_generalization_corpus.jsonl", "dev_generalization_manifest.json", "dev", True, True),
    }
    jsonl_name, manifest_name, manifest_split, use_extended, strict_rules = split_specs[split]
    jsonl_path = EVAL_DIR / jsonl_name
    manifest_path = EVAL_DIR / manifest_name

    registry = PolicyRegistry(Path(policy_dir_str))
    if use_extended:
        ext_dir = get_extended_policy_dir()
        if ext_dir.is_dir():
            registry.load_directory(ext_dir)
    packs = registry.resolve_packs()
    raw_bytes, specs = load_adversarial_corpus(
        jsonl_path,
        manifest_path,
        split=manifest_split,  # type: ignore[arg-type]
        verify_manifest_sha256=True,
    )
    report = evaluate_adversarial_corpus(
        raw_bytes,
        specs,
        packs,
        split_name=split,
        strict_rule_ids=strict_rules if use_extended else False,
    )

    manifest_raw = orjson.loads(manifest_path.read_bytes())
    prov = manifest_raw.get("provenance", {})
    base_dir = repo_checkout_root()
    corpus_label = (
        str(jsonl_path.relative_to(base_dir))
        if base_dir is not None and jsonl_path.is_relative_to(base_dir)
        else jsonl_path.name
    )
    manifest_label = (
        str(manifest_path.relative_to(base_dir))
        if base_dir is not None and manifest_path.is_relative_to(base_dir)
        else manifest_path.name
    )
    meta = {
        "corpus_file": corpus_label,
        "manifest_file": manifest_label,
        "corpus_sha256_live": hashlib.sha256(jsonl_path.read_bytes()).hexdigest(),
        "manifest_sha256_live": hashlib.sha256(manifest_path.read_bytes()).hexdigest(),
        "generator_seed": manifest_raw.get("generator_seed", "n/a"),
        "corpus_version": manifest_raw.get("corpus_version", "n/a"),
        "recorded_corpus_sha256": prov.get("corpus_sha256", "not recorded"),
        "recorded_generator_sha256": prov.get("generator_sha256", "not recorded"),
        "recorded_engine_bundle_sha256": prov.get("engine_bundle_sha256", "not recorded"),
        "software_version": prov.get("software_version", __version__),
        "git_base_commit": prov.get("git_base_commit", "not recorded"),
        "git_working_tree_disclosure": prov.get("git_working_tree_disclosure", ""),
    }
    return report, meta
