"""Public-facing VERITY product landing page introducing voice-agent verification and workspace entry."""

from __future__ import annotations

import streamlit as st

from verity import __version__
from verity.dashboard.landing_views import (
    LANDING_SCOPED_CSS,
    SHOWCASE_MODES,
    render_capabilities_matrix_html,
    render_engineering_evidence_html,
    render_footer_html,
    render_hero_left_html,
    render_hero_preview_window_html,
    render_hero_specs_html,
    render_how_it_works_html,
    render_limitations_html,
    render_problem_solution_html,
    render_showcase_view_html,
    render_top_nav_html,
)


def _enter_workspace(target_page: str = "overview") -> None:
    st.session_state["verity_view_mode"] = "workspace"
    st.session_state["verity_requested_page"] = target_page
    st.rerun()


st.html(LANDING_SCOPED_CSS)

# 1. Top Navigation Bar
with st.container(horizontal=True, vertical_alignment="center", gap="medium", key="landing_nav_row"):
    st.html(render_top_nav_html(__version__), width="stretch")
    if st.button(
        "Explore Platform",
        type="primary",
        key="landing_top_open_btn",
        icon=":material/arrow_forward:",
        width="content",
    ):
        _enter_workspace("overview")

st.html('<div class="vl-scope vl-hairline"></div>')

# 2. Asymmetric Hero + Live Product Preview
hero_left, hero_right = st.columns([1.08, 1.0], gap="large", vertical_alignment="center")
with hero_left:
    st.html(render_hero_left_html())
    with st.container(horizontal=True, vertical_alignment="center", gap="small", key="landing_hero_ctas"):
        if st.button(
            "Explore Platform",
            type="primary",
            key="landing_open_platform_btn",
            icon=":material/arrow_forward:",
        ):
            _enter_workspace("overview")
        st.html('<a class="vl-btn-secondary" href="#how-it-works">See How It Works &rarr;</a>')
    st.html(render_hero_specs_html())

with hero_right:
    st.html(render_hero_preview_window_html())

st.space("large")

# 3. Interactive Product Showcase ("Show the product, not an essay")
st.html(
    """
    <div id="showcase" class="vl-scope vl-section-head">
      <div>
        <div class="vl-section-kicker">Product Workspace Showcase</div>
        <h2 class="vl-h2">Built for inspection, not blind alerts</h2>
        <p class="vl-section-sub">
          Inspect all six verification surfaces using baseline fixture outputs, then launch the interactive workspace to audit your own batches.
        </p>
      </div>
    </div>
    """
)

selected_showcase = st.segmented_control(
    "Workspace surface preview",
    options=list(SHOWCASE_MODES),
    default="Audit Overview",
    required=True,
    label_visibility="collapsed",
    key="landing_showcase_tab",
)
st.html(render_showcase_view_html(selected_showcase))

with st.container(horizontal=True, vertical_alignment="center", gap="small", key="landing_showcase_actions"):
    if st.button(
        "Open Evaluation Lab",
        key="landing_explore_eval_btn",
        icon=":material/science:",
    ):
        _enter_workspace("evaluation_lab")
    st.caption("Showcase tabs display static sample fixtures (`phase2_eval_suite.jsonl`). Enter the workspace to inspect live SQLite runs.")

st.space("large")

# 4. Problem & Solution (Asymmetric Editorial Contrast)
st.html(render_problem_solution_html())

st.space("large")

# 5. How It Works (Connected Signal Pipeline)
st.html(render_how_it_works_html())

st.space("large")

# 6. Core Capabilities (Hairline Specification Matrix)
st.html(render_capabilities_matrix_html())

st.space("large")

# 7. Engineering Evidence (Telemetry Ledger)
st.html(render_engineering_evidence_html())

st.space("large")

# 8. Limitations & Deployment Transparency
st.html(render_limitations_html())

st.space("large")

# 9. Closing CTA & Restrained Footer
with st.container(key="landing_closing_band"):
    cta_left, cta_right = st.columns([3.4, 1.1], vertical_alignment="center", gap="medium")
    with cta_left:
        st.html(
            """
            <div class="vl-scope">
              <div class="vl-closing-title">Verify every voice interaction in the operational workspace.</div>
              <p class="vl-closing-sub">
                Ingest batches, trace 10-stage call lifecycles, inspect rule evidence, and verify SHA-256 audit logs locally.
              </p>
            </div>
            """
        )
    with cta_right:
        if st.button(
            "Explore Platform",
            type="primary",
            width="stretch",
            key="landing_footer_open_platform_btn",
            icon=":material/arrow_forward:",
        ):
            _enter_workspace("overview")

st.space("medium")
st.html(render_footer_html(__version__))
