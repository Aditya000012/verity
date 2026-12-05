"""CLI entry point for VERITY."""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import sys
import tempfile
from typing import Any, Sequence
import uuid

import orjson

from verity import __version__
from verity.benchmark import BenchmarkReport, WorkloadConfig, run_benchmark
from verity.config import Settings
from verity.detection import BatchAuditResult, audit_batch
from verity.ingestion import validate_and_ingest_bytes
from verity.ingestion.loader import _infer_format_from_filename
from verity.normalization import normalize_conversation
from verity.policies import PolicyLoadError, PolicyRegistry
from verity.storage import (
    AuditRepository,
    ChainVerificationResult,
    PersistAuditOutcome,
    StorageError,
    StoredAuditRecord,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="verity",
        description="VERITY — Voice Agent Safety, Compliance & Invariant Verification",
    )
    parser.add_argument(
        "--version",
        action="store_true",
        help="Print VERITY version and exit.",
    )
    parser.add_argument(
        "--show-config",
        action="store_true",
        help="Print default runtime configuration paths and exit.",
    )
    parser.add_argument(
        "--db",
        type=Path,
        help="Path to SQLite audit database (defaults to Settings.db_path).",
    )
    parser.add_argument(
        "--ingest",
        type=Path,
        help="Validate and normalize a JSON or JSONL transcript file and print a summary.",
    )
    parser.add_argument(
        "--audit",
        type=Path,
        help="Validate, normalize, audit, and persist a JSON or JSONL transcript file.",
    )
    parser.add_argument(
        "--no-persist",
        action="store_true",
        help="Run --audit without persisting results to SQLite.",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="When passed with --audit, independently verify persisted audit-log integrity before exiting.",
    )
    parser.add_argument(
        "--pack",
        action="append",
        dest="packs",
        help="Policy pack ID to apply (repeatable or comma-separated). Defaults to all enabled packs.",
    )
    parser.add_argument(
        "--policy-dir",
        type=Path,
        help="Directory containing declarative JSON policy packs (defaults to Settings.policy_dir).",
    )
    parser.add_argument(
        "--history",
        action="store_true",
        help="List persisted audit runs from SQLite.",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=20,
        help="Maximum rows to return for --history (default: 20).",
    )
    parser.add_argument(
        "--show-audit",
        type=str,
        metavar="AUDIT_ID",
        help="Retrieve and display a persisted audit run by audit_id.",
    )
    parser.add_argument(
        "--verify-log",
        action="store_true",
        help="Independently verify the audit_events SHA-256 hash chain.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Emit machine-readable JSON output for --audit, --history, --show-audit, --verify-log, or --benchmark.",
    )
    parser.add_argument(
        "--benchmark",
        action="store_true",
        help="Run reproducible Phase 4 multi-stage performance benchmark.",
    )
    parser.add_argument("--size", type=int, default=1000, help="Synthetic benchmark workload size (default: 1000).")
    parser.add_argument("--batch-size", type=int, default=500, help="Conversations per benchmark batch (default: 500).")
    parser.add_argument("--seed", type=int, default=42, help="Random seed for synthetic benchmark generation (default: 42).")
    parser.add_argument("--min-turns", type=int, default=3, help="Minimum turns per synthetic conversation (default: 3).")
    parser.add_argument("--max-turns", type=int, default=10, help="Maximum turns per synthetic conversation (default: 10).")
    parser.add_argument("--clean-ratio", type=float, default=0.45, help="Fraction of clean synthetic conversations.")
    parser.add_argument("--violation-ratio", type=float, default=0.35, help="Fraction of single-violation conversations.")
    parser.add_argument("--multi-violation-ratio", type=float, default=0.15, help="Fraction of multi-violation conversations.")
    parser.add_argument("--anomaly-ratio", type=float, default=0.05, help="Fraction of integrity/provenance-claim conversations.")
    parser.add_argument("--rejected-ratio", type=float, default=0.0, help="Fraction of malformed/rejected records (default: 0.0).")
    parser.add_argument(
        "--output-dir",
        type=Path,
        help="Directory for temporary benchmark DB and JSON report (defaults outside repo under system temp).",
    )
    parser.add_argument(
        "--no-verify",
        action="store_true",
        help="Skip audit-log integrity verification stage during --benchmark.",
    )
    parser.add_argument(
        "--with-concurrency",
        action="store_true",
        help="Run SQLite multi-reader / multi-writer concurrency experiments during --benchmark.",
    )
    return parser


def _resolve_db_path(args: argparse.Namespace, settings: Settings) -> Path:
    if getattr(args, "db", None) is not None:
        return Path(args.db).expanduser().resolve()
    return settings.db_path


def _parse_pack_ids(raw_packs: list[str] | None) -> list[str] | None:
    if not raw_packs:
        return None
    resolved: list[str] = []
    for entry in raw_packs:
        for item in entry.split(","):
            cleaned = item.strip()
            if cleaned and cleaned not in resolved:
                resolved.append(cleaned)
    return resolved or None


def build_cli_audit_payload(
    result: BatchAuditResult,
    *,
    persistence: PersistAuditOutcome | None = None,
    verification: ChainVerificationResult | None = None,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Serialize BatchAuditResult without dumping full raw transcript files."""
    vr = result.validation_result
    payload: dict[str, Any] = {
        "audit_id": result.audit_id,
        "evaluated_at_utc": result.evaluated_at_utc.isoformat(),
        "policy_packs_used": result.policy_packs_used,
        "ingestion": {
            "batch_id": vr.batch_id,
            "source_name": vr.source_name,
            "source_format": vr.source_format,
            "file_sha256": vr.file_sha256,
            "total_records": vr.total_records,
            "accepted_count": vr.accepted_count,
            "rejected_count": vr.rejected_count,
            "rejected": [
                {
                    "record_index": r.record_index,
                    "source_line": r.source_line,
                    "call_id_hint": r.call_id_hint,
                    "evidence_kind": r.record_evidence.evidence_kind,
                    "errors": [e.model_dump(mode="json") for e in r.errors],
                }
                for r in vr.rejected
            ],
        },
        "summary": {
            "audited_conversations": len(result.conversation_results),
            "clean_count": result.clean_count,
            "violating_count": result.violating_count,
            "error_count": result.error_count,
            "total_findings": result.total_findings,
            "total_evaluation_errors": result.total_evaluation_errors,
            "findings_by_severity": result.findings_by_severity,
            "findings_by_rule": result.findings_by_rule,
        },
        "conversations": [c.model_dump(mode="json") for c in result.conversation_results],
    }
    if persistence is not None:
        payload["persistence"] = {
            "persisted": True,
            "db_path": str(db_path) if db_path else None,
            "status": persistence.status,
            "events_appended": persistence.events_appended,
            "latest_chain_hash": persistence.latest_chain_hash,
        }
    else:
        payload["persistence"] = {"persisted": False}
    if verification is not None:
        payload["integrity_verification"] = verification.model_dump(mode="json")
    return payload


def _print_human_audit_report(
    result: BatchAuditResult,
    *,
    persistence: PersistAuditOutcome | None = None,
    verification: ChainVerificationResult | None = None,
    db_path: Path | None = None,
) -> None:
    vr = result.validation_result
    pack_labels = ", ".join(f"{p['pack_id']}@{p['version']}" for p in result.policy_packs_used)
    print(
        f"audit_id={result.audit_id} source={vr.source_name} format={vr.source_format} "
        f"packs=[{pack_labels}]"
    )
    print(
        f"ingestion: total={vr.total_records} accepted={vr.accepted_count} rejected={vr.rejected_count}"
    )
    print(
        f"audit: conversations={len(result.conversation_results)} clean={result.clean_count} "
        f"violating={result.violating_count} eval_errors={result.total_evaluation_errors} "
        f"findings={result.total_findings}"
    )
    if persistence is not None:
        print(
            f"persistence: status={persistence.status} db={db_path} "
            f"events_appended={persistence.events_appended} chain_tip={persistence.latest_chain_hash}"
        )
    if verification is not None:
        v_label = "VALID" if verification.valid else f"CORRUPTED ({verification.failure_category})"
        print(
            f"integrity_verification: status={v_label} events_checked={verification.events_checked} "
            f"tip_hash={verification.tip_hash}"
        )

    if result.findings_by_severity:
        sev_str = ", ".join(f"{k}={v}" for k, v in sorted(result.findings_by_severity.items()))
        print(f"findings_by_severity: {sev_str}")
    if result.findings_by_rule:
        rule_str = ", ".join(f"{k}={v}" for k, v in result.findings_by_rule.items())
        print(f"findings_by_rule: {rule_str}")

    for conv_res in result.conversation_results:
        if conv_res.findings:
            print(
                f"  call_id={conv_res.call_id} status={conv_res.status} "
                f"findings={len(conv_res.findings)}"
            )
            for f in conv_res.findings:
                print(
                    f"    - [{f.severity.value.upper()}] {f.rule_id} ({f.policy_pack_id}): "
                    f"{f.title} | turns={f.turn_indices} events={f.event_ids}"
                )
        if conv_res.evaluation_errors:
            print(f"  EVALUATION_ERRORS call_id={conv_res.call_id}:")
            for err in conv_res.evaluation_errors:
                print(
                    f"    ! {err.policy_pack_id}/{err.rule_id} [{err.error_type}]: {err.message}"
                )


def _run_audit_command(args: argparse.Namespace) -> int:
    settings = Settings()
    limits = settings.ingestion_limits
    audit_path: Path = args.audit
    policy_dir: Path = args.policy_dir or settings.policy_dir
    db_path = _resolve_db_path(args, settings)

    if args.verify and args.no_persist:
        msg = "--verify requires persistence and cannot be combined with --no-persist."
        if args.json_output:
            print(orjson.dumps({"error": "INVALID_ARGUMENTS", "message": msg}).decode("utf-8"))
        else:
            print(msg, file=sys.stderr)
        return 1

    if not audit_path.exists() or not audit_path.is_file():
        msg = f"Input file not found: {audit_path}"
        if args.json_output:
            print(orjson.dumps({"error": "INPUT_NOT_FOUND", "message": msg}).decode("utf-8"))
        else:
            print(msg, file=sys.stderr)
        return 1

    try:
        registry = PolicyRegistry(policy_dir)
        packs = registry.resolve_packs(_parse_pack_ids(args.packs))
        if not packs:
            raise PolicyLoadError(f"No enabled policy packs found in {policy_dir}.")
    except PolicyLoadError as exc:
        if args.json_output:
            print(orjson.dumps({"error": "POLICY_LOAD_ERROR", "message": str(exc)}).decode("utf-8"))
        else:
            print(f"Policy error: {exc}", file=sys.stderr)
        return 1

    file_size = audit_path.stat().st_size
    if file_size > limits.max_upload_bytes:
        with audit_path.open("rb") as fh:
            file_sha256 = hashlib.file_digest(fh, "sha256").hexdigest()
        fmt = _infer_format_from_filename(audit_path.name) or "json"
        batch_id = f"batch_{uuid.uuid4().hex[:12]}"
        if args.json_output:
            print(
                orjson.dumps(
                    {
                        "error": "UPLOAD_SIZE_LIMIT_EXCEEDED",
                        "batch_id": batch_id,
                        "format": fmt,
                        "file_sha256": file_sha256,
                        "max_upload_bytes": limits.max_upload_bytes,
                    }
                ).decode("utf-8")
            )
        else:
            print(
                f"batch_id={batch_id} format={fmt} total=1 accepted=0 rejected=1 "
                f"error=UPLOAD_SIZE_LIMIT_EXCEEDED file_sha256={file_sha256}"
            )
        return 1

    raw_bytes = audit_path.read_bytes()
    validation_result = validate_and_ingest_bytes(
        raw_bytes,
        source_name=audit_path.name,
        boundary_id="verity-cli-audit",
        normalizer=normalize_conversation,
        limits=limits,
    )
    audit_result = audit_batch(validation_result, packs)

    persistence_outcome: PersistAuditOutcome | None = None
    verification_outcome: ChainVerificationResult | None = None
    if not args.no_persist:
        try:
            repo = AuditRepository(db_path)
            persistence_outcome = repo.save_batch_audit(audit_result)
            if args.verify:
                verification_outcome = repo.verify_audit_log()
        except StorageError as exc:
            if args.json_output:
                print(
                    orjson.dumps({"error": "STORAGE_ERROR", "message": str(exc)}).decode("utf-8")
                )
            else:
                print(f"Storage error: {exc}", file=sys.stderr)
            return 4

    if args.json_output:
        payload = build_cli_audit_payload(
            audit_result,
            persistence=persistence_outcome,
            verification=verification_outcome,
            db_path=db_path,
        )
        print(orjson.dumps(payload, option=orjson.OPT_INDENT_2).decode("utf-8"))
    else:
        _print_human_audit_report(
            audit_result,
            persistence=persistence_outcome,
            verification=verification_outcome,
            db_path=db_path,
        )

    if verification_outcome is not None and not verification_outcome.valid:
        return 3
    if audit_result.total_evaluation_errors > 0:
        return 2
    if validation_result.accepted_count == 0 and validation_result.rejected_count > 0:
        return 1
    return 0


def _run_history_command(args: argparse.Namespace) -> int:
    settings = Settings()
    db_path = _resolve_db_path(args, settings)
    if args.limit < 1:
        print("--limit must be >= 1", file=sys.stderr)
        return 1
    try:
        repo = AuditRepository(db_path)
        runs = repo.list_audit_runs(limit=args.limit)
    except StorageError as exc:
        if args.json_output:
            print(orjson.dumps({"error": "STORAGE_ERROR", "message": str(exc)}).decode("utf-8"))
        else:
            print(f"Storage error: {exc}", file=sys.stderr)
        return 4

    if args.json_output:
        payload = {
            "db_path": str(db_path),
            "runs": [r.model_dump(mode="json") for r in runs],
        }
        print(orjson.dumps(payload, option=orjson.OPT_INDENT_2).decode("utf-8"))
        return 0

    if not runs:
        print(f"No persisted audit runs found (db={db_path}).")
        return 0

    print(f"Persisted audit runs (db={db_path}):")
    for r in runs:
        print(
            f"  audit_id={r.audit_id} status={r.overall_status} "
            f"evaluated_at={r.evaluated_at_utc.isoformat()} source={r.source_name or '-'} "
            f"convs={r.total_conversations} clean={r.clean_count} violating={r.violating_count} "
            f"findings={r.total_findings} eval_errors={r.total_evaluation_errors}"
        )
    return 0


def _print_stored_audit(record: StoredAuditRecord, db_path: Path) -> None:
    s = record.summary
    packs_str = ", ".join(f"{p['pack_id']}@{p['version']}" for p in s.policy_packs_used)
    print(
        f"audit_id={s.audit_id} status={s.overall_status} source=stored_historical_snapshot "
        f"(loaded from SQLite, not re-evaluated) db={db_path} "
        f"evaluated_at={s.evaluated_at_utc.isoformat()} packs=[{packs_str}]"
    )
    if record.batch is not None:
        b = record.batch
        print(
            f"batch: batch_id={b.batch_id} source={b.source_name} format={b.source_format} "
            f"total={b.total_records} accepted={b.accepted_count} rejected={b.rejected_count}"
        )
    print(
        f"summary: conversations={s.total_conversations} clean={s.clean_count} "
        f"violating={s.violating_count} findings={s.total_findings} "
        f"eval_errors={s.total_evaluation_errors}"
    )
    for cr in record.conversation_results:
        if cr.findings or cr.evaluation_errors:
            print(
                f"  call_id={cr.call_id} status={cr.status} "
                f"findings={len(cr.findings)} errors={len(cr.evaluation_errors)}"
            )
            for f in cr.findings:
                print(
                    f"    - [{f.severity.value.upper()}] {f.rule_id} ({f.policy_pack_id}@{f.policy_pack_version}): "
                    f"{f.title} | turns={f.turn_indices} events={f.event_ids}"
                )
            for err in cr.evaluation_errors:
                print(f"    ! {err.policy_pack_id}/{err.rule_id} [{err.error_type}]: {err.message}")


def _run_show_audit_command(args: argparse.Namespace) -> int:
    settings = Settings()
    db_path = _resolve_db_path(args, settings)
    audit_id = str(args.show_audit).strip()
    if not audit_id:
        print("--show-audit requires a non-empty audit_id.", file=sys.stderr)
        return 1

    try:
        repo = AuditRepository(db_path)
        record = repo.get_audit_run(audit_id)
    except StorageError as exc:
        if args.json_output:
            print(orjson.dumps({"error": "STORAGE_ERROR", "message": str(exc)}).decode("utf-8"))
        else:
            print(f"Storage error: {exc}", file=sys.stderr)
        return 4

    if record is None:
        msg = f"Audit run {audit_id!r} not found in {db_path}."
        if args.json_output:
            print(orjson.dumps({"error": "AUDIT_NOT_FOUND", "message": msg}).decode("utf-8"))
        else:
            print(msg, file=sys.stderr)
        return 1

    if args.json_output:
        payload = {
            "db_path": str(db_path),
            "snapshot_mode": "stored_historical_record",
            "record": record.model_dump(mode="json"),
        }
        print(orjson.dumps(payload, option=orjson.OPT_INDENT_2).decode("utf-8"))
    else:
        _print_stored_audit(record, db_path)
    return 0


def _run_verify_log_command(args: argparse.Namespace) -> int:
    settings = Settings()
    db_path = _resolve_db_path(args, settings)
    if not db_path.exists():
        msg = f"SQLite audit database does not exist: {db_path}"
        if args.json_output:
            print(orjson.dumps({"error": "DB_NOT_FOUND", "message": msg}).decode("utf-8"))
        else:
            print(msg, file=sys.stderr)
        return 1

    try:
        repo = AuditRepository(db_path)
        ver = repo.verify_audit_log()
    except StorageError as exc:
        if args.json_output:
            print(orjson.dumps({"error": "STORAGE_ERROR", "message": str(exc)}).decode("utf-8"))
        else:
            print(f"Storage error: {exc}", file=sys.stderr)
        return 4

    if args.json_output:
        payload = {"db_path": str(db_path), "verification": ver.model_dump(mode="json")}
        print(orjson.dumps(payload, option=orjson.OPT_INDENT_2).decode("utf-8"))
    else:
        status_label = "VALID" if ver.valid else f"CORRUPTED ({ver.failure_category})"
        print(
            f"verify_log: status={status_label} events_checked={ver.events_checked} "
            f"first_failing_seq_id={ver.first_failing_seq_id} tip_hash={ver.tip_hash} db={db_path}"
        )
        print(f"message: {ver.message}")

    return 0 if ver.valid else 3


def _print_benchmark_report(report: BenchmarkReport) -> None:
    env = report.environment
    cfg = report.workload_config
    print(
        f"VERITY Benchmark v{env.verity_version} (commit={env.git_commit or 'unavailable'}) | "
        f"Python {env.python_version} | {env.machine_arch} ({env.cpu_logical_count or '?'} logical CPUs)"
    )
    print(
        f"workload: size={cfg.size} batch_size={cfg.batch_size} seed={cfg.seed} "
        f"turns={cfg.min_turns}..{cfg.max_turns} persist={report.persist_enabled} verify={report.verify_enabled}"
    )
    for name in ("ingestion", "evaluation", "persistence", "verification", "end_to_end"):
        st_m = report.stages.get(name)
        if st_m is None:
            continue
        p95 = f"{st_m.latency.p95_ms:.3f}ms" if st_m.latency.p95_ms is not None else "n/a"
        p99 = f"{st_m.latency.p99_ms:.3f}ms" if st_m.latency.p99_ms is not None else "n/a"
        peak_mb = (
            f"{st_m.memory.tracemalloc_peak_bytes / (1024 * 1024):.2f}MB"
            if st_m.memory.tracemalloc_peak_bytes is not None
            else "n/a"
        )
        print(
            f"  stage={name:<12} convs={st_m.conversations_processed} elapsed={st_m.elapsed_seconds:.4f}s "
            f"tps={st_m.throughput_conv_per_sec:.2f}/s avg={st_m.avg_ms_per_conversation:.3f}ms "
            f"p95({st_m.latency.granularity})={p95} p99={p99} heap_peak={peak_mb}"
        )
    if report.summary.get("db_size_bytes") is not None:
        print(
            f"storage: db_size={report.summary['db_size_bytes']} bytes "
            f"integrity_verified={report.summary.get('integrity_verified')} report={report.report_path}"
        )
    for ce in report.concurrency:
        print(
            f"  concurrency={ce.experiment_name} writers={ce.writers} readers={ce.readers} "
            f"ok={ce.succeeded_writes}/{ce.batches_submitted} errors={ce.lock_or_storage_errors} "
            f"write_tps={ce.throughput_conv_per_sec:.2f}/s reads={ce.reads_completed} "
            f"read_qps={ce.read_throughput_qps:.2f}/s valid={ce.chain_valid_after}"
        )


def _run_benchmark_command(args: argparse.Namespace) -> int:
    settings = Settings()
    policy_dir: Path = args.policy_dir or settings.policy_dir
    try:
        registry = PolicyRegistry(policy_dir)
        packs = registry.resolve_packs(_parse_pack_ids(args.packs))
        if not packs:
            raise PolicyLoadError(f"No enabled policy packs found in {policy_dir}.")
        cfg = WorkloadConfig(
            size=args.size,
            batch_size=args.batch_size,
            seed=args.seed,
            min_turns=args.min_turns,
            max_turns=args.max_turns,
            clean_ratio=args.clean_ratio,
            violation_ratio=args.violation_ratio,
            multi_violation_ratio=args.multi_violation_ratio,
            anomaly_ratio=args.anomaly_ratio,
            rejected_ratio=args.rejected_ratio,
        )
    except (PolicyLoadError, ValueError) as exc:
        if args.json_output:
            print(orjson.dumps({"error": "BENCHMARK_CONFIG_ERROR", "message": str(exc)}).decode("utf-8"))
        else:
            print(f"Benchmark configuration error: {exc}", file=sys.stderr)
        return 1

    persist = not args.no_persist
    verify = persist and not args.no_verify
    out_dir = (
        Path(args.output_dir).expanduser().resolve()
        if args.output_dir is not None
        else (Path(tempfile.gettempdir()) / "verity_benchmarks").resolve()
    )
    out_dir.mkdir(parents=True, exist_ok=True)
    bench_db = (
        Path(args.db).expanduser().resolve()
        if args.db is not None
        else out_dir / f"bench_{cfg.size}_seed{cfg.seed}.db"
    )
    report_file = out_dir / f"benchmark_report_{cfg.size}_seed{cfg.seed}.json"

    try:
        report = run_benchmark(
            cfg,
            packs,
            db_path=bench_db if persist else None,
            persist=persist,
            verify=verify,
            include_concurrency=args.with_concurrency,
        )
    except StorageError as exc:
        if args.json_output:
            print(orjson.dumps({"error": "STORAGE_ERROR", "message": str(exc)}).decode("utf-8"))
        else:
            print(f"Benchmark storage error: {exc}", file=sys.stderr)
        return 4
    report = report.model_copy(update={"report_path": str(report_file)})
    report_bytes = orjson.dumps(report.model_dump(mode="json"), option=orjson.OPT_INDENT_2)
    report_file.write_bytes(report_bytes)

    if args.json_output:
        print(report_bytes.decode("utf-8"))
    else:
        _print_benchmark_report(report)

    if report.summary.get("integrity_verified") is False:
        return 3
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.version:
        print(f"verity {__version__}")
        return 0

    if args.show_config:
        settings = Settings()
        db_path = _resolve_db_path(args, settings)
        print(
            f"app={settings.app_name} db_path={db_path} "
            f"policy_dir={settings.policy_dir} default_policy_pack={settings.default_policy_pack}"
        )
        return 0

    if args.ingest is not None:
        settings = Settings()
        limits = settings.ingestion_limits
        if not args.ingest.exists() or not args.ingest.is_file():
            print(f"Input file not found: {args.ingest}", file=sys.stderr)
            return 1
        file_size = args.ingest.stat().st_size
        if file_size > limits.max_upload_bytes:
            with args.ingest.open("rb") as fh:
                file_sha256 = hashlib.file_digest(fh, "sha256").hexdigest()
            fmt = _infer_format_from_filename(args.ingest.name) or "json"
            batch_id = f"batch_{uuid.uuid4().hex[:12]}"
            print(
                f"batch_id={batch_id} format={fmt} total=1 accepted=0 rejected=1 "
                f"error=UPLOAD_SIZE_LIMIT_EXCEEDED file_sha256={file_sha256}"
            )
            return 1

        raw_bytes = args.ingest.read_bytes()
        result = validate_and_ingest_bytes(
            raw_bytes,
            source_name=args.ingest.name,
            boundary_id="verity-cli-ingest",
            normalizer=normalize_conversation,
            limits=limits,
        )
        print(
            f"batch_id={result.batch_id} format={result.source_format} "
            f"total={result.total_records} accepted={result.accepted_count} "
            f"rejected={result.rejected_count}"
        )
        return 0

    if args.audit is not None:
        return _run_audit_command(args)

    if args.history:
        return _run_history_command(args)

    if args.show_audit is not None:
        return _run_show_audit_command(args)

    if args.verify_log:
        return _run_verify_log_command(args)

    if args.benchmark:
        return _run_benchmark_command(args)

    parser.print_help()
    return 0
