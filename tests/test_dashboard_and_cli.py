"""Tests for dashboard presenters, CLI --ingest, and Streamlit Upload & Quarantine app."""

from __future__ import annotations

from pathlib import Path

from streamlit.testing.v1 import AppTest

from verity.cli import main
from verity.config import Settings
from verity.dashboard import app as dashboard_app
from verity.dashboard.presenters import (
    build_accepted_dataframe,
    build_rejected_dataframe,
    build_turns_dataframe,
)
from verity.ingestion import validate_and_ingest_bytes
from verity.normalization import normalize_conversation

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "data" / "samples"
APP_PATH = Path(__file__).resolve().parent.parent / "src" / "verity" / "dashboard" / "app.py"


def test_presenters_on_mixed_sample() -> None:
    res = validate_and_ingest_bytes(
        (SAMPLES_DIR / "mixed_eval_batch.jsonl").read_bytes(),
        source_name="mixed_eval_batch.jsonl",
        normalizer=normalize_conversation,
    )
    accepted_df = build_accepted_dataframe(res)
    rejected_df = build_rejected_dataframe(res)
    turns_df = build_turns_dataframe(res.accepted[0].conversation)

    assert len(accepted_df) == 2
    assert len(rejected_df) == 7
    assert "DUPLICATE_CALL_ID" in set(rejected_df["error_codes"])
    assert not turns_df.empty
    assert set(turns_df["content_trust"]) == {"UNTRUSTED_TRANSCRIPT_TEXT"}


def test_cli_ingest_command(capsys) -> None:
    sample_path = SAMPLES_DIR / "mixed_eval_batch.jsonl"
    code = main(["--ingest", str(sample_path)])
    out = capsys.readouterr().out
    assert code == 0
    assert "total=9 accepted=2 rejected=7" in out


def test_streamlit_app_renders_and_loads_sample_batch() -> None:
    at = AppTest.from_file(str(APP_PATH), default_timeout=15)
    at.run()
    assert not at.exception
    html_text = "\n".join(h.body for h in at.get("html"))
    assert "Trust every conversation." in html_text

    # Enter the operational workspace from the root product landing page
    at.button(key="landing_open_platform_btn").click().run()
    assert not at.exception

    # Select mixed_eval_batch.jsonl (if not default) and click Load Sample Batch.
    at.sidebar.selectbox[0].select("mixed_eval_batch.jsonl")
    at.sidebar.button[0].click()
    at.run()

    assert not at.exception
    metric_values = {m.label: m.value for m in at.metric}
    assert metric_values["Total Records"] == "9"
    assert metric_values["Accepted"] == "2"
    assert metric_values["Quarantined (Rejected)"] == "7"


def test_cli_and_dashboard_honor_configured_ingestion_limits(monkeypatch, capsys) -> None:
    sample_path = SAMPLES_DIR / "valid_conversations.jsonl"
    tiny_settings = Settings()
    tiny_settings.ingestion_limits.max_upload_bytes = 10

    monkeypatch.setattr("verity.cli.Settings", lambda: tiny_settings)
    code = main(["--ingest", str(sample_path)])
    out = capsys.readouterr().out
    assert code == 1
    assert "UPLOAD_SIZE_LIMIT_EXCEEDED" in out

    monkeypatch.setattr("verity.dashboard.app.Settings", lambda: tiny_settings)
    dash_res = dashboard_app._run_ingestion(sample_path.read_bytes(), sample_path.name)
    assert dash_res.accepted_count == 0
    assert dash_res.rejected_count == 1
    assert dash_res.rejected[0].errors[0].code == "UPLOAD_SIZE_LIMIT_EXCEEDED"
