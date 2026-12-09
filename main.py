#!/usr/bin/env python3
"""Compatibility shim: `python main.py ...` behaves like the `beepr` command.

Prefer installing Beepr (`pip install -e .`) and running `beepr` directly.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from beepr.cli import main  # noqa: E402

if __name__ == "__main__":
    main()
