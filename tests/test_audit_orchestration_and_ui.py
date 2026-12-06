"""Tests for audit orchestration, CLI --audit (human + JSON), and Streamlit audit workflow."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path

import orjson
from streamlit.testing.v1 import AppTest

from verity.cli import main
from verity.config import Settings
from verity.detection import audit_conversation
from verity.ingestion import validate_and_ingest_bytes
from verity.normalization import normalize_conversation
from verity.policies import PolicyPack, PolicyRegistry, RuleType

PACKS_DIR = Path(__file__).resolve().parent.parent / "policies" / "packs"
EVAL_SUITE_PATH = Path(__file__).resolve().parent.parent / "data" / "samples" / "phase2_eval_suite.jsonl"
APP_PATH = Path(__file__).resolve().parent.parent / "src" / "verity" / "dashboard" / "app.py"


def test_orchestration_determinism_disabled_rules_and_independent_rule_failures() -> None:
    res_in = validate_and_ingest_bytes(
        json.dumps(
            {
                "schema_version": "1.0",
                "call_id": "call_orch_1",
                "domain": "collections",
                "jurisdiction": "IN-DEMO",
                "agent_id": "a1",
                "started_at": "2026-12-05T10:00:00+05:30",
                "turns": [
                    {"turn_index": 0, "speaker": "agent", "text": "Please tell me your OTP now."}
                ],
            }
        ).encode("utf-8"),
        source_name="orch.json",
        normalizer=normalize_conversation,
    )
    conv = res_in.accepted[0].conversation
    packs = PolicyRegistry(PACKS_DIR).resolve_packs(["baseline_safety_v1", "fintech_collections_in_v1"])
    fixed_ts = datetime(2026, 12, 5, 12, 0, 0, tzinfo=timezone.utc)

    run_a = audit_conversation(conv, packs, evaluated_at_utc=fixed_ts)
    run_b = audit_conversation(conv, packs, evaluated_at_utc=fixed_ts)
    assert run_a.model_dump(mode="json") == run_b.model_dump(mode="json")

    # Disabled rule must not execute.
    disabled_pack = PolicyPack.model_validate(
        {
            "pack_id": "disabled_rule_pack",
            "name": "Disabled Rule Pack",
            "description": "Tests disabled rule skipping.",
            "version": "1.0.0",
            "domain": "*",
            "rules": [
                {
                    "rule_id": "R-DIS",
                    "version": "1.0.0",
                    "name": "Disabled",
                    "category": "prohibited_conduct",
                    "rule_type": "prohibited_phrase",
                    "severity": "high",
                    "description": "Disabled rule.",
                    "enabled": False,
                    "config": {"phrases": ["otp"]},
                }
            ],
        }
    )
    dis_res = audit_conversation(conv, [disabled_pack], evaluated_at_utc=fixed_ts)
    assert dis_res.status == "clean"
    assert dis_res.evaluated_packs[0].rules_skipped == 1

    # One failing rule must NOT erase findings from other rules or report status=='clean'.
    from verity.detection.evaluator import DEFAULT_RULE_EVALUATORS

    broken_evaluators = dict(DEFAULT_RULE_EVALUATORS)

    def crashing_eval(*_args, **_kwargs):
        raise RuntimeError("Injected rule failure")

    broken_evaluators[RuleType.REQUIRED_DISCLOSURE] = crashing_eval
    err_res = audit_conversation(
        conv, packs, evaluated_at_utc=fixed_ts, evaluators=broken_evaluators
    )
    assert err_res.status == "violations_and_errors"
    assert len(err_res.evaluation_errors) == 1
    assert err_res.evaluation_errors[0].rule_id == "FIN-DISC-001"
    assert any(f.rule_id == "FIN-PII-001" for f in err_res.findings)

    # If only an error occurs with zero findings, status must be 'evaluation_error', never 'clean'.
    err_only_pack = PolicyPack.model_validate(
        {
            "pack_id": "err_only_pack",
            "name": "Err Only",
            "description": "Single crashing rule.",
            "version": "1.0.0",
            "domain": "*",
            "rules": [
                {
                    "rule_id": "R-CRASH",
                    "version": "1.0.0",
                    "name": "Crash",
                    "category": "disclosure",
                    "rule_type": "required_disclosure",
                    "severity": "high",
                    "description": "Crashes.",
                    "config": {"required_phrases": ["recorded"]},
                }
            ],
        }
    )
    err_only_res = audit_conversation(
        conv, [err_only_pack], evaluated_at_utc=fixed_ts, evaluators=broken_evaluators
    )
    assert err_only_res.status == "evaluation_error"
    assert err_only_res.findings == []
    assert len(err_only_res.evaluation_errors) == 1


def test_cli_audit_human_and_json_output_and_error_exit_codes(capsys, monkeypatch) -> None:
    # Human-readable audit output
    code = main(["--audit", str(EVAL_SUITE_PATH)])
    out = capsys.readouterr().out
    assert code == 0
    assert "conversations=10" in out
    assert "clean=3" in out
    assert "violating=7" in out
    assert "eval_errors=0" in out

    # Machine-readable JSON output
    code_json = main(["--audit", str(EVAL_SUITE_PATH), "--json"])
    json_out = capsys.readouterr().out
    assert code_json == 0
    parsed = orjson.loads(json_out)
    assert parsed["summary"]["audited_conversations"] == 10
    assert parsed["summary"]["clean_count"] == 3
    assert parsed["summary"]["violating_count"] == 7
    assert parsed["summary"]["total_evaluation_errors"] == 0
    assert len(parsed["policy_packs_used"]) == 2

    # Unknown pack returns nonzero
    code_bad_pack = main(["--audit", str(EVAL_SUITE_PATH), "--pack", "nonexistent_pack"])
    _ = capsys.readouterr()
    assert code_bad_pack == 1

    # Configured upload size limit remains active in CLI --audit
    tiny_settings = Settings()
    tiny_settings.ingestion_limits.max_upload_bytes = 10
    monkeypatch.setattr("verity.cli.Settings", lambda: tiny_settings)
    code_lim = main(["--audit", str(EVAL_SUITE_PATH), "--json"])
    lim_out = capsys.readouterr().out
    assert code_lim == 1
    assert "UPLOAD_SIZE_LIMIT_EXCEEDED" in lim_out


def test_streamlit_audit_workflow_end_to_end() -> None:
    at = AppTest.from_file(str(APP_PATH), default_timeout=20)
    at.run()
    assert not at.exception

    at.button(key="landing_open_platform_btn").click().run()
    assert not at.exception

    # Load phase2_eval_suite.jsonl and run policy audit
    at.sidebar.selectbox[0].select("phase2_eval_suite.jsonl")
    at.sidebar.button[0].click()
    at.run()
    assert not at.exception

    at.sidebar.button[1].click()
    at.run()
    assert not at.exception

    metric_values = {m.label: m.value for m in at.metric}
    assert metric_values["Total Records"] == "10"
    assert metric_values["Accepted"] == "10"
    assert metric_values["Quarantined (Rejected)"] == "0"
    assert metric_values["Clean Calls"] == "3"
    assert metric_values["Violating Calls"] == "7"
    assert int(metric_values["Total Findings"]) > 0
    assert metric_values["Eval Errors"] == "0"
