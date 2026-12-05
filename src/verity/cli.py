"""CLI entry point for VERITY."""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import sys
from typing import Any, Sequence
import uuid

import orjson

from verity import __version__
from verity.config import Settings
from verity.detection import BatchAuditResult, audit_batch
from verity.ingestion import validate_and_ingest_bytes
from verity.ingestion.loader import _infer_format_from_filename
from verity.normalization import normalize_conversation
from verity.policies import PolicyLoadError, PolicyRegistry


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
        "--ingest",
        type=Path,
        help="Validate and normalize a JSON or JSONL transcript file and print a summary.",
    )
    parser.add_argument(
        "--audit",
        type=Path,
        help="Validate, normalize, and audit a JSON or JSONL transcript file against policy packs.",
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
        "--json",
        action="store_true",
        dest="json_output",
        help="Emit machine-readable JSON output for --audit.",
    )
    return parser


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


def build_cli_audit_payload(result: BatchAuditResult) -> dict[str, Any]:
    """Serialize BatchAuditResult without dumping full raw transcript files."""
    vr = result.validation_result
    return {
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


def _print_human_audit_report(result: BatchAuditResult) -> None:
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

    if args.json_output:
        payload = build_cli_audit_payload(audit_result)
        print(orjson.dumps(payload, option=orjson.OPT_INDENT_2).decode("utf-8"))
    else:
        _print_human_audit_report(audit_result)

    if audit_result.total_evaluation_errors > 0:
        return 2
    if validation_result.accepted_count == 0 and validation_result.rejected_count > 0:
        return 1
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.version:
        print(f"verity {__version__}")
        return 0

    if args.show_config:
        settings = Settings()
        print(
            f"app={settings.app_name} db_path={settings.db_path} "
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

    parser.print_help()
    return 0
