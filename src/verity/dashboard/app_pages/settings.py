"""Settings — read-only runtime configuration, storage path resolution, and resource limits."""

from __future__ import annotations

import os
import sys

import streamlit as st

from verity import __version__
from verity.config import Settings
from verity.dashboard.components import render_workspace_header
from verity.detection import BatchAuditResult
from verity.ingestion.models import ValidationResult
from verity.resources import (
    get_assets_dir,
    get_eval_dir,
    get_extended_policy_dir,
    get_samples_dir,
    repo_checkout_root,
)

settings = Settings()
result: ValidationResult | None = st.session_state.get("last_result")
batch_audit: BatchAuditResult | None = st.session_state.get("last_audit")

render_workspace_header(
    "Settings",
    "Inspect active environment overrides, resource paths, ingestion caps, and streaming execution limits.",
    section="Platform",
    result=result,
    batch_audit=batch_audit,
)

st.info(
    "VERITY runtime limits are configured via code defaults and environment variables (`VERITY_DB_PATH`, `VERITY_POLICY_DIR`) "
    "to keep deployment immutable. This view reports resolved settings transparently without exposing secrets.",
    title="Immutable read-only runtime configuration",
    icon=":material/settings:",
)

c1, c2 = st.columns(2, gap="large")
with c1:
    with st.container(border=True, height="stretch"):
        st.markdown("**Resolved Runtime & Storage Paths**")
        st.table(
            {
                "VERITY Version": __version__,
                "Python Version": sys.version.split()[0],
                "Execution Mode": "Repository Checkout" if repo_checkout_root() else "Standalone Bundled Package",
                "VERITY_DB_PATH": str(settings.db_path),
                "VERITY_DB_PATH Env Override": os.environ.get("VERITY_DB_PATH", "<unset — using default>"),
                "VERITY_POLICY_DIR": str(settings.policy_dir),
                "VERITY_POLICY_DIR Env Override": os.environ.get("VERITY_POLICY_DIR", "<unset — using default>"),
                "Extended Policy Dir": str(get_extended_policy_dir()),
                "Samples Dir": str(get_samples_dir()),
                "Evaluation Dir": str(get_eval_dir()),
                "Assets Dir": str(get_assets_dir()),
            },
            border="horizontal",
            alt="Active resolved filesystem paths and environment variable overrides",
        )

with c2:
    with st.container(border=True, height="stretch"):
        st.markdown("**Ingestion & Streaming Safety Limits**")
        st.markdown("Ingestion validation limits (`IngestionLimits`)")
        st.json(settings.ingestion_limits.model_dump(mode="json"))
        st.markdown("Streaming & worker bounds (`StreamResourceLimits`)")
        st.json(settings.stream_limits.model_dump(mode="json"))
