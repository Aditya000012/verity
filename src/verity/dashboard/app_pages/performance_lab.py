"""Performance Lab — Phase 4 throughput, latency percentiles, memory telemetry, and concurrency."""

from __future__ import annotations

from pathlib import Path
import tempfile

import streamlit as st

from verity.benchmark import BenchmarkReport, WorkloadConfig, run_benchmark
from verity.config import Settings
from verity.dashboard.components import render_clean_bar_chart, render_workspace_header
from verity.dashboard.presenters import (
    build_benchmark_stages_dataframe,
    build_concurrency_dataframe,
    discover_saved_benchmark_reports,
    load_saved_benchmark_report,
)
from verity.dashboard.services import load_available_packs
from verity.detection import BatchAuditResult
from verity.ingestion.models import ValidationResult

settings = Settings()
result: ValidationResult | None = st.session_state.get("last_result")
batch_audit: BatchAuditResult | None = st.session_state.get("last_audit")

render_workspace_header(
    "Performance Lab",
    "Finite controlled batch throughput, latency distribution, RSS memory, and SQLite WAL concurrency telemetry (distinct from continuous 24h production operation).",
    section="Evaluation",
    result=result,
    batch_audit=batch_audit,
)


def _render_report_view(report: BenchmarkReport, *, provenance_note: str) -> None:
    st.caption(provenance_note)
    summary = report.summary
    ver_stage = report.stages.get("verification")
    with st.container(horizontal=True, gap="large"):
        st.metric("Conversations", summary.get("total_conversations", 0), width="content")
        st.metric("End-to-End TPS", f"{summary.get('e2e_throughput_conv_per_sec', 0)}/s", width="content")
        st.metric("Elapsed (s)", summary.get("e2e_seconds", 0), width="content")
        db_bytes = summary.get("db_size_bytes")
        st.metric(
            "SQLite DB Size",
            f"{round(db_bytes / 1024, 1)} KiB" if db_bytes is not None else "n/a",
            width="content",
        )
        st.metric(
            "Chain Integrity",
            "Verified" if summary.get("integrity_verified") else ("Skipped" if not report.verify_enabled else "FAILED"),
            width="content",
        )

    stage_df = build_benchmark_stages_dataframe(report)
    if not stage_df.empty:
        st.space("small")
        render_clean_bar_chart(
            stage_df,
            x="stage",
            y="throughput_conv_s",
            title="Measured stage throughput (conversations/sec)",
            x_label="Pipeline stage",
            y_label="Throughput (calls/sec)",
            value_unit="calls/s",
            alt="Stage throughput bar chart across ingestion, evaluation, persistence, verification, and end-to-end",
            height=240,
        )
        st.dataframe(
            stage_df,
            hide_index=True,
            alt="Detailed stage timings, p50/p95/p99 latencies, tracemalloc heap, OS RSS, and DB footprint",
        )

    if report.concurrency:
        st.space("small")
        st.markdown("**SQLite WAL concurrency experiment results**")
        st.dataframe(
            build_concurrency_dataframe(report.concurrency),
            hide_index=True,
            alt="SQLite WAL sequential, multi-reader, and multi-writer concurrency measurements",
        )

    if ver_stage is not None:
        st.caption(f"Verification events checked: `{ver_stage.events_checked}`")
    with st.expander("Hardware & software environment metadata", expanded=False):
        st.json(report.environment.model_dump(mode="json"))


st.warning(
    "Measured baseline (`seed=42`, `batch_size=500`, `verity --benchmark --size 100000 --with-concurrency`): "
    "**100,000 conversations completed end-to-end in 437.31 seconds (~7.3 minutes)** (`228.67 conv/s`, "
    "`218,068` findings, `377.9 MB` / `360.4 MiB` DB, `132.4 MiB` peak RSS). The 100k workload does **not** complete within "
    "three minutes; run large `10,000–100,000` workloads via CLI and keep interactive UI benchmarks small (`<= 1,000`).",
    title="Measured 100k scalability disclosure",
    icon=":material/timer:",
)

packs, pack_err = load_available_packs(settings, enabled_only=True)
if pack_err:
    st.error(f"Cannot load policy packs: {pack_err}")
else:
    with st.container(border=True):
        st.markdown("**Run live synthetic benchmark (`verity.benchmark.run_benchmark`)**")
        with st.grid(3, min_column_width=150, gap="small"):
            bench_size = st.number_input(
                "Conversations (size)",
                min_value=10,
                max_value=5000,
                value=100,
                step=50,
                key="perf_bench_size",
            )
            bench_batch = st.number_input(
                "Batch size",
                min_value=10,
                max_value=2000,
                value=50,
                step=50,
                key="perf_bench_batch",
            )
            bench_seed = st.number_input(
                "Random seed",
                min_value=0,
                max_value=99999999,
                value=42,
                step=1,
                key="perf_bench_seed",
            )

        with st.container(horizontal=True, gap="large"):
            persist_bench = st.checkbox("Persist to TEMP SQLite", value=True, key="perf_persist")
            verify_bench = st.checkbox(
                "Verify chain",
                value=True,
                disabled=not persist_bench,
                key="perf_verify",
            )
            include_conc = st.checkbox(
                "Run 1,000-conv concurrency suite (opt-in)",
                value=False,
                disabled=not persist_bench,
                key="perf_conc",
            )

        large_opt_in = True
        if bench_size > 1000 or include_conc:
            st.warning(
                "Selected workload exceeds 1,000 conversations or enables multi-threaded SQLite concurrency, "
                "which blocks this UI session for several seconds."
            )
            large_opt_in = st.checkbox(
                "Confirm execution of expensive benchmark workload",
                value=False,
                key="perf_large_confirm",
            )

        run_bench_clicked = st.button(
            "Run Benchmark",
            type="primary",
            disabled=(not large_opt_in) or (not packs),
            key="perf_run_btn",
            icon=":material/play_arrow:",
        )

    if run_bench_clicked and packs and large_opt_in:
        cfg = WorkloadConfig(size=int(bench_size), batch_size=int(bench_batch), seed=int(bench_seed))
        bench_dir = Path(tempfile.gettempdir()) / "verity_benchmarks"
        bench_dir.mkdir(parents=True, exist_ok=True)
        bench_db = bench_dir / f"ui_bench_{cfg.size}_seed{cfg.seed}.db"
        with st.spinner(f"Executing {cfg.size}-conversation benchmark..."):
            live_report = run_benchmark(
                cfg,
                packs,
                db_path=bench_db if persist_bench else None,
                persist=persist_bench,
                verify=bool(persist_bench and verify_bench),
                include_concurrency=bool(persist_bench and include_conc),
                limits=settings.ingestion_limits,
            )
        st.session_state["last_live_benchmark"] = live_report

    live_rep: BenchmarkReport | None = st.session_state.get("last_live_benchmark")
    if live_rep is not None:
        st.space("small")
        st.markdown("**Live benchmark result**")
        _render_report_view(
            live_rep,
            provenance_note=(
                f"Live run measured at `{live_rep.environment.measured_at_utc}` · "
                f"Temporary DB: `{live_rep.db_path or 'none'}`"
            ),
        )

st.space("medium")
st.markdown("**Stored historical benchmark reports**")
saved_paths = discover_saved_benchmark_reports()
if not saved_paths:
    st.caption("No historical `benchmark_report_*.json` files present in system TEMP (`verity_benchmarks`).")
else:
    chosen_path = st.selectbox(
        "Select stored benchmark artifact",
        options=saved_paths,
        format_func=lambda p: p.name,
        key="perf_saved_report_path",
    )
    try:
        hist_rep = load_saved_benchmark_report(chosen_path)
    except Exception as exc:
        st.error(f"Could not load {chosen_path.name}: {exc}")
    else:
        _render_report_view(
            hist_rep,
            provenance_note=(
                f"Stored historical artifact `{chosen_path.name}` · "
                f"Recorded `{hist_rep.environment.measured_at_utc}` · Commit `{hist_rep.environment.git_commit}`"
            ),
        )
