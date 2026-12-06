"""Root Streamlit Cloud / PaaS entrypoint launching VERITY Enterprise Workbench."""

from __future__ import annotations

from pathlib import Path
import sys

_SRC_DIR = Path(__file__).resolve().parent / "src"
if _SRC_DIR.is_dir() and str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from verity.dashboard.app import main  # noqa: E402

main()
