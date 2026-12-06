"""Comprehensive tests for the light enterprise VERITY Streamlit multipage workbench."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

from streamlit.testing.v1 import AppTest

from verity.dashboard.presenters import (
    build_policy_packs_dataframe,
    build_policy_rules_dataframe,
    build_structured_events_dataframe,
    decide_upload_ingestion,
    export_batch_audit_json,
    export_findings_csv,
    sort_findings,
)
from verity.detection import BatchAuditResult, audit_batch
from verity.evaluation import evaluate_adversarial_corpus, load_adversarial_corpus
from verity.ingestion import validate_and_ingest_bytes
from verity.normalization import normalize_conversation
from verity.policies import PolicyRegistry

REPO_ROOT = Path(__file__).resolve().parent.parent
APP_PATH = REPO_ROOT / "src" / "verity" / "dashboard" / "app.py"
SAMPLES_DIR = REPO_ROOT / "data" / "samples"
EVAL_DIR = REPO_ROOT / "data" / "eval"
PACKS_DIR = REPO_ROOT / "policies" / "packs"


def test_decide_upload_ingestion_state_transitions() -> None:
    raw_a = b'{"call_id":"a"}\n'
    raw_b = b'{"call_id":"b"}\n'

    d1 = decide_upload_ingestion(
        uploaded_filename="batch.jsonl",
        uploaded_bytes=raw_a,
        last_uploaded_sig=None,
        load_sample_clicked=False,
    )
    assert d1.should_ingest is True
    assert d1.source_kind == "upload"
    assert d1.new_uploaded_sig is not None

    # Subsequent rerun with same uploaded file MUST NOT re-ingest
    d2 = decide_upload_ingestion(
        uploaded_filename="batch.jsonl",
        uploaded_bytes=raw_a,
        last_uploaded_sig=d1.new_uploaded_sig,
        load_sample_clicked=False,
    )
    assert d2.should_ingest is False
    assert d2.source_kind == "keep"
    assert d2.new_uploaded_sig == d1.new_uploaded_sig

    # Changing upload content triggers fresh ingestion
    d3 = decide_upload_ingestion(
        uploaded_filename="batch.jsonl",
        uploaded_bytes=raw_b,
        last_uploaded_sig=d1.new_uploaded_sig,
        load_sample_clicked=False,
    )
    assert d3.should_ingest is True
    assert d3.source_kind == "upload"
    assert d3.new_uploaded_sig != d1.new_uploaded_sig

    # Sample button clicked even while file sits in uploader -> sample wins
    d4 = decide_upload_ingestion(
        uploaded_filename="batch.jsonl",
        uploaded_bytes=raw_b,
        last_uploaded_sig=d3.new_uploaded_sig,
        load_sample_clicked=True,
    )
    assert d4.should_ingest is True
    assert d4.source_kind == "sample"


def test_upload_persistence_filters_pages_quarantine_and_stale_audit_invalidation() -> None:
    eval_bytes = (SAMPLES_DIR / "phase2_eval_suite.jsonl").read_bytes()
    mixed_bytes = (SAMPLES_DIR / "mixed_eval_batch.jsonl").read_bytes()

    at = AppTest.from_file(str(APP_PATH), default_timeout=25).run()
    assert not at.exception
    at.button(key="landing_open_platform_btn").click().run()
    assert not at.exception

    # 1. Upload phase2_eval_suite.jsonl via st.file_uploader
    at.file_uploader(key="sidebar_file_uploader").upload("custom_eval.jsonl", eval_bytes).run()
    assert not at.exception
    initial_result = at.session_state["last_result"]
    initial_batch_id = initial_result.batch_id
    assert initial_result.accepted_count == 10
    assert "last_audit" not in at.session_state

    # 2. Run audit explicitly
    at.button(key="sidebar_run_audit_btn").click().run()
    assert not at.exception
    assert at.session_state["last_result"].batch_id == initial_batch_id
    audit_after_run = at.session_state["last_audit"]
    initial_audit_id = audit_after_run.audit_id
    assert audit_after_run.total_findings == 20

    # 3. Repeated reruns & page switches must preserve batch_id, audit_id, and filter selections
    at.run()
    assert at.session_state["last_result"].batch_id == initial_batch_id
    assert at.session_state["last_audit"].audit_id == initial_audit_id

    at.switch_page("app_pages/findings_explorer.py").run()
    assert not at.exception
    assert at.session_state["last_result"].batch_id == initial_batch_id
    assert at.session_state["last_audit"].audit_id == initial_audit_id
    assert len(at.dataframe[0].value) == 20

    # Filter by Severity inside Findings Explorer
    at.multiselect(key="fx_filter_sev").select("critical").run()
    assert not at.exception
    assert at.session_state["last_result"].batch_id == initial_batch_id
    assert at.session_state["last_audit"].audit_id == initial_audit_id
    filtered_df = at.dataframe[0].value
    assert not filtered_df.empty
    assert set(filtered_df["severity"]) == {"critical"}

    # Switch to Audit Integrity & verify chain, then inspect Provenance, then return to Findings Explorer
    at.switch_page("app_pages/audit_integrity.py").run()
    assert not at.exception
    at.button(key="integrity_verify_btn").click().run()
    assert not at.exception
    assert any("Chain VALID" in s.value for s in at.success)
    assert at.session_state["last_result"].batch_id == initial_batch_id
    assert at.session_state["last_audit"].audit_id == initial_audit_id

    at.switch_page("app_pages/provenance_inspector.py").run()
    assert not at.exception
    assert any("ineligible to elevate state" in m.value.lower() for m in at.info)

    at.switch_page("app_pages/findings_explorer.py").run()
    assert not at.exception
    assert set(at.dataframe[0].value["severity"]) == {"critical"}

    # 4. Upload a different file (mixed_eval_batch.jsonl): MUST re-ingest and invalidate stale audit
    at.file_uploader(key="sidebar_file_uploader").upload("mixed_batch.jsonl", mixed_bytes).run()
    assert not at.exception
    new_result = at.session_state["last_result"]
    assert new_result.batch_id != initial_batch_id
    assert new_result.accepted_count == 2
    assert new_result.rejected_count == 7
    assert "last_audit" not in at.session_state

    # Verify Quarantine evidence preserved on Audit Workbench
    at.switch_page("app_pages/audit_workbench.py").run()
    assert not at.exception
    assert len(at.dataframe) >= 2
    assert any("File SHA-256" in c.value for c in at.caption)


def test_findings_sorting_exports_and_provenance_table_presenters() -> None:
    packs = PolicyRegistry(PACKS_DIR).resolve_packs()
    val = validate_and_ingest_bytes(
        (SAMPLES_DIR / "phase2_eval_suite.jsonl").read_bytes(),
        source_name="phase2_eval_suite.jsonl",
        normalizer=normalize_conversation,
    )
    batch_audit = audit_batch(val, packs)
    all_findings = [f for cr in batch_audit.conversation_results for f in cr.findings]

    sorted_rule = sort_findings(all_findings, sort_by="rule_id", descending=False)
    assert [f.rule_id for f in sorted_rule] == sorted(f.rule_id for f in all_findings)

    exported_json = export_batch_audit_json(batch_audit)
    round_trip = BatchAuditResult.model_validate(json.loads(exported_json))
    assert round_trip.audit_id == batch_audit.audit_id
    assert round_trip.total_findings == batch_audit.total_findings

    critical_only = [f for f in all_findings if f.severity.value == "critical"]
    csv_text = export_findings_csv(critical_only)
    rows = list(csv.DictReader(io.StringIO(csv_text)))
    assert len(rows) == len(critical_only)
    assert {r["finding_id"] for r in rows} == {f.finding_id for f in critical_only}
    assert all(r["severity"] == "critical" for r in rows)

    # Verify structured events summary presenter on record with events
    for rec in val.accepted:
        ev_df = build_structured_events_dataframe(rec.conversation)
        assert len(ev_df) == len(rec.conversation.structured_events)
        if not ev_df.empty:
            assert set(ev_df["effective_trust"]) == {"UNVERIFIED_CLIENT"}


def test_evaluation_lab_matches_backend_evaluation_api() -> None:
    packs = PolicyRegistry(PACKS_DIR).resolve_packs()
    raw_ft, specs_ft = load_adversarial_corpus(
        EVAL_DIR / "final_test_corpus.jsonl",
        EVAL_DIR / "final_test_manifest.json",
        split="final_test",
    )
    expected_ft = evaluate_adversarial_corpus(raw_ft, specs_ft, packs, split_name="final_test")

    at = AppTest.from_file(str(APP_PATH), default_timeout=25).run()
    at.button(key="landing_open_platform_btn").click().run()
    assert not at.exception
    at.switch_page("app_pages/evaluation_lab.py").run()
    assert not at.exception

    metrics_map = {m.label: m.value for m in at.metric}
    assert metrics_map["Total Cases"] == str(expected_ft.total_cases)
    assert metrics_map["Unambiguous Positive"] == str(expected_ft.unambiguous_positive_cases)
    assert metrics_map["Unambiguous Negative"] == str(expected_ft.unambiguous_negative_cases)
    assert metrics_map["Ambiguous (Excluded)"] == str(expected_ft.ambiguous_cases)

    per_pack_df = at.dataframe[0].value
    ft_row = per_pack_df[per_pack_df["scope"] == "fintech_collections_in_v1"].iloc[0]
    expected_pack = next(p for p in expected_ft.per_pack if p.scope_id == "fintech_collections_in_v1")
    assert int(ft_row["tp"]) == expected_pack.tp
    assert int(ft_row["tn"]) == expected_pack.tn
    assert int(ft_row["excluded_inapplicable"]) == expected_pack.excluded_inapplicable_cells

    at.segmented_control(key="eval_lab_split").set_value("validation").run()
    assert not at.exception
    val_metrics = {m.label: m.value for m in at.metric}
    assert val_metrics["Total Cases"] == "52"
    assert val_metrics["Unambiguous Positive"] == "33"


def test_performance_lab_executes_benchmark_matching_backend() -> None:
    at = AppTest.from_file(str(APP_PATH), default_timeout=30).run()
    at.button(key="landing_open_platform_btn").click().run()
    assert not at.exception
    at.switch_page("app_pages/performance_lab.py").run()
    assert not at.exception

    at.number_input(key="perf_bench_size").set_value(20)
    at.number_input(key="perf_bench_batch").set_value(10)
    at.number_input(key="perf_bench_seed").set_value(7)
    at.button(key="perf_run_btn").click().run()
    assert not at.exception

    rep = at.session_state["last_live_benchmark"]
    assert rep.summary["total_conversations"] == 20
    assert rep.summary["batches"] == 2
    assert rep.summary["integrity_verified"] is True
    assert "end_to_end" in rep.stages
    assert any(m.label == "Conversations" and m.value == "20" for m in at.metric)
    assert any(m.label == "Chain Integrity" and m.value == "Verified" for m in at.metric)


def test_policy_explorer_and_empty_error_states_do_not_crash(monkeypatch, tmp_path) -> None:
    packs = PolicyRegistry(PACKS_DIR).resolve_packs()
    assert len(build_policy_packs_dataframe(packs)) == len(packs)
    assert len(build_policy_rules_dataframe(packs[0])) == len(packs[0].rules)

    at = AppTest.from_file(str(APP_PATH), default_timeout=20).run()
    at.button(key="landing_open_platform_btn").click().run()
    assert not at.exception
    at.switch_page("app_pages/policy_explorer.py").run()
    assert not at.exception
    packs_df = at.dataframe[0].value
    assert set(packs_df["pack_id"]) == {p.pack_id for p in packs}

    at.switch_page("app_pages/audit_integrity.py").run()
    assert not at.exception
    at.button(key="integrity_verify_btn").click().run()
    assert not at.exception
    assert any("does not exist yet" in w.value for w in at.warning)

    missing_dir = tmp_path / "missing_policies"
    monkeypatch.setenv("VERITY_POLICY_DIR", str(missing_dir))
    at_missing = AppTest.from_file(str(APP_PATH), default_timeout=20).run()
    at_missing.button(key="landing_open_platform_btn").click().run()
    assert not at_missing.exception

    bad_dir = tmp_path / "bad_policies"
    bad_dir.mkdir(parents=True, exist_ok=True)
    (bad_dir / "broken.json").write_text("{not valid json", encoding="utf-8")
    monkeypatch.setenv("VERITY_POLICY_DIR", str(bad_dir))
    at_err = AppTest.from_file(str(APP_PATH), default_timeout=20).run()
    at_err.button(key="landing_open_platform_btn").click().run()
    assert not at_err.exception
    assert len(at_err.error) >= 1


def test_holdout_v2_and_call_trace_inspector_pages(monkeypatch, tmp_path: Path) -> None:
    from verity.integrations import VoiceIngestionGateway, build_sample_voice_call_events
    from verity.storage import AuditRepository
    from verity.streaming import ContinuousAuditWorker, StreamResourceLimits

    db_path = tmp_path / "ui_trace.db"
    monkeypatch.setenv("VERITY_DB_PATH", str(db_path))

    repo = AuditRepository(db_path)
    gw = VoiceIngestionGateway(repo, stream_id="ui_stream")
    for ev in build_sample_voice_call_events("ui_call_trace_1", violating=True):
        gw.submit_payload(ev)

    reg = PolicyRegistry(PACKS_DIR)
    packs = reg.resolve_packs()
    w = ContinuousAuditWorker(
        repo,
        packs,
        stream_id="ui_stream",
        limits=StreamResourceLimits(batch_size=10),
    )
    w.start(background=False)
    w.process_once()
    w.stop(graceful=True)

    at = AppTest.from_file(str(APP_PATH), default_timeout=25).run()
    at.button(key="landing_open_platform_btn").click().run()
    assert not at.exception
    at.switch_page("app_pages/audit_integrity.py").run()
    assert not at.exception
    assert any("call_trace_lifecycle" in m.value for m in at.markdown)
    assert any(sb.key == "integrity_selected_call_trace_id" for sb in at.selectbox)

    at.switch_page("app_pages/call_traces.py").run()
    assert not at.exception
    assert any(sb.key == "ct_selected_call_id" for sb in at.selectbox)

    at.switch_page("app_pages/integrations.py").run()
    assert not at.exception
    at.button(key="integ_validate_btn").click().run()
    assert any("UNVERIFIED_CLIENT" in s.value for s in at.success)

    at.switch_page("app_pages/system_health.py").run()
    assert not at.exception
    assert any(m.label == "Completed Calls" and m.value == "1" for m in at.metric)

    at.switch_page("app_pages/settings.py").run()
    assert not at.exception
    assert any("Resolved Runtime" in m.value for m in at.markdown)

    at.switch_page("app_pages/evaluation_lab.py").run()
    assert not at.exception
    at.segmented_control(key="eval_lab_split").set_value("holdout_second_v2").run()
    assert not at.exception
    metrics_map = {m.label: m.value for m in at.metric}
    assert metrics_map["Total Cases"] == "18"
    assert len(at.warning) >= 1

    # Return cleanly to root landing page from workspace sidebar
    at.button(key="workspace_back_to_landing_btn").click().run()
    assert not at.exception
    assert st_has_landing_sections(at)


def test_landing_page_and_grouped_navigation_empty_db(monkeypatch, tmp_path: Path) -> None:
    empty_db = tmp_path / "nonexistent.db"
    monkeypatch.setenv("VERITY_DB_PATH", str(empty_db))

    at = AppTest.from_file(str(APP_PATH), default_timeout=25).run()
    assert not at.exception
    assert st_has_landing_sections(at)

    # Verify zero academic / challenge phrasing on public landing page
    full_landing_text = "\n".join(
        [
            *(h.body for h in at.get("html")),
            *(m.value for m in at.markdown),
            *(c.value for c in at.caption),
            *(b.label for b in at.button),
        ]
    ).lower()
    for forbidden in ("yubi", "problem 4", "campus challenge", "assignment", "submission"):
        assert forbidden not in full_landing_text

    # Switch through every Product Showcase surface
    for tab_name in (
        "Violation Findings",
        "Conversation Evidence",
        "10-Stage Call Trace",
        "Chain Integrity",
        "Eval & Benchmarks",
        "Audit Overview",
    ):
        at.segmented_control(key="landing_showcase_tab").set_value(tab_name).run()
        assert not at.exception

    # Verify Top & Footer Explore Platform CTAs enter workspace cleanly
    at_top = AppTest.from_file(str(APP_PATH), default_timeout=20).run()
    at_top.button(key="landing_top_open_btn").click().run()
    assert not at_top.exception
    assert any("Overview" in h.value for h in at_top.markdown)

    at_footer = AppTest.from_file(str(APP_PATH), default_timeout=20).run()
    at_footer.button(key="landing_footer_open_platform_btn").click().run()
    assert not at_footer.exception
    assert any("Overview" in h.value for h in at_footer.markdown)

    at.button(key="landing_explore_eval_btn").click().run()
    assert not at.exception
    assert any("Evaluation Lab" in h.value for h in at.markdown)

    for subpage in (
        "app_pages/overview.py",
        "app_pages/call_traces.py",
        "app_pages/system_health.py",
        "app_pages/integrations.py",
        "app_pages/settings.py",
    ):
        at.switch_page(subpage).run()
        assert not at.exception


def st_has_landing_sections(at: AppTest) -> bool:
    html_text = "\n".join(h.body for h in at.get("html"))
    return (
        "Trust every conversation." in html_text
        and "Product Workspace Showcase" in html_text
        and "Why spot-checks miss multi-turn compliance risk" in html_text
        and "How every voice event becomes verifiable evidence" in html_text
        and "Operational Boundaries" in html_text
    )
