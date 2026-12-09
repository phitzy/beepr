"""Compatibility shim so `streamlit run app.py` still works from a checkout.

Prefer `beepr dashboard`.
"""

import runpy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

# Re-executed by Streamlit on every rerun, so run the dashboard script each time
# (a plain import would only run it once).
runpy.run_module("beepr.dashboard", run_name="__main__")
