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

REPO_ROOT = Path(__file__).resolve().parents[3]
SAMPLES_DIR = REPO_ROOT / "data" / "samples"
EVAL_DIR = REPO_ROOT / "data" / "eval"
ASSETS_DIR = Path(__file__).resolve().parent / "assets"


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
    split: Literal["dev", "validation", "final_test"],
    policy_dir_str: str,
) -> tuple[EvaluationReport, dict[str, str | int]]:
    """Run read-only evaluation on an adversarial split and collect SHA-256 provenance."""
    jsonl_name = "final_test_corpus.jsonl" if split == "final_test" else "adversarial_corpus.jsonl"
    manifest_name = "final_test_manifest.json" if split == "final_test" else "manifest.json"
    jsonl_path = EVAL_DIR / jsonl_name
    manifest_path = EVAL_DIR / manifest_name

    packs = PolicyRegistry(Path(policy_dir_str)).resolve_packs()
    raw_bytes, specs = load_adversarial_corpus(jsonl_path, manifest_path, split=split)
    report = evaluate_adversarial_corpus(raw_bytes, specs, packs, split_name=split)

    manifest_raw = orjson.loads(manifest_path.read_bytes())
    prov = manifest_raw.get("provenance", {})
    meta = {
        "corpus_file": str(jsonl_path.relative_to(REPO_ROOT)),
        "manifest_file": str(manifest_path.relative_to(REPO_ROOT)),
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
