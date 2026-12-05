"""CLI entry point for VERITY."""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
from typing import Sequence
import uuid

from verity import __version__
from verity.config import Settings
from verity.ingestion import validate_and_ingest_bytes
from verity.ingestion.loader import _infer_format_from_filename
from verity.normalization import normalize_conversation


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
    return parser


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

    parser.print_help()
    return 0
