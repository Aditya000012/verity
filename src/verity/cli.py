"""Minimal CLI entry point for VERITY."""

from __future__ import annotations

import argparse
from typing import Sequence

from verity import __version__
from verity.config import Settings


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

    parser.print_help()
    return 0
