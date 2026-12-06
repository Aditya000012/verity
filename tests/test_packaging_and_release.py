"""Tests for packaged resource resolution, non-repo fallback, and CLI --run-sample execution."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

from verity import cli, resources
from verity.policies import PolicyRegistry
from verity.storage import AuditRepository, write_transaction

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_bundled_resources_match_canonical_repository_files() -> None:
    bundled = REPO_ROOT / "src" / "verity" / "_bundled"
    pairs = [
        (REPO_ROOT / "policies" / "packs", bundled / "policies" / "packs"),
        (REPO_ROOT / "policies" / "extended_packs", bundled / "policies" / "extended_packs"),
        (REPO_ROOT / "data" / "samples", bundled / "data" / "samples"),
        (REPO_ROOT / "data" / "eval", bundled / "data" / "eval"),
    ]
    for src_dir, dst_dir in pairs:
        src_files = sorted(p.name for p in src_dir.iterdir() if p.is_file())
        dst_files = sorted(p.name for p in dst_dir.iterdir() if p.is_file())
        assert src_files == dst_files and len(src_files) > 0
        for name in src_files:
            assert (src_dir / name).read_bytes() == (dst_dir / name).read_bytes()


def test_resource_resolution_without_repository_checkout(monkeypatch) -> None:
    monkeypatch.setattr(resources, "repo_checkout_root", lambda: None)
    policy_dir = resources.get_policy_dir()
    ext_dir = resources.get_extended_policy_dir()
    samples_dir = resources.get_samples_dir()
    eval_dir = resources.get_eval_dir()
    assets_dir = resources.get_assets_dir()
    db_path = resources.get_default_db_path()

    assert policy_dir.is_dir()
    assert ext_dir.is_dir()
    assert samples_dir.is_dir()
    assert eval_dir.is_dir()
    assert (assets_dir / "verity_logo.svg").is_file()
    assert db_path.name == "verity.db"
    assert "site-packages" not in str(db_path).lower()

    packs = PolicyRegistry(policy_dir).resolve_packs()
    assert {p.pack_id for p in packs} == {"baseline_safety_v1", "fintech_collections_in_v1"}


def test_cli_run_sample_success_exports_and_failure_paths(tmp_path: Path, capsys) -> None:
    db_path = tmp_path / "sample.db"
    out_json = tmp_path / "exports" / "report.json"
    out_csv = tmp_path / "exports" / "findings.csv"

    rc = cli.main(
        [
            "--run-sample",
            "--db",
            str(db_path),
            "--export-json",
            str(out_json),
            "--export-csv",
            str(out_csv),
            "--json",
        ]
    )
    out = capsys.readouterr().out
    assert rc == 0
    payload = json.loads(out)
    assert payload["lifecycle_state"] == "completed"
    assert payload["accepted_count"] == 10
    assert payload["rejected_count"] == 0
    assert payload["outcome_counts"]["clean_count"] == 3
    assert payload["outcome_counts"]["violating_count"] == 7
    assert payload["outcome_counts"]["total_findings"] == 20
    assert payload["integrity_verification"]["valid"] is True
    assert out_json.is_file() and out_csv.is_file()
    rows = list(csv.DictReader(io.StringIO(out_csv.read_text(encoding="utf-8"))))
    assert len(rows) == 20

    # Failure path 1: missing policy directory fails closed with exit code 1
    rc_bad_pol = cli.main(["--run-sample", "--policy-dir", str(tmp_path / "missing_pol")])
    _ = capsys.readouterr()
    assert rc_bad_pol == 1

    # Failure path 2: tampered persisted row causes non-zero verification exit code 3
    with write_transaction(db_path) as conn:
        conn.execute(
            "UPDATE audit_lifecycle_runs SET state = 'failed' WHERE audit_id = ?;",
            (payload["audit_id"],),
        )
    rc_tamper = cli.main(["--verify-log", "--db", str(db_path)])
    _ = capsys.readouterr()
    assert rc_tamper == 3
