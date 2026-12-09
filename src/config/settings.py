"""Central configuration: API keys, timeouts and paths.

Values come from the environment (optionally loaded from a `.env` file at the
project root). Read them through the helpers below rather than calling
``os.getenv`` throughout the codebase, so tests can override them easily.
"""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / ".env")

# Network behaviour
HTTP_TIMEOUT = float(os.getenv("BEEPR_HTTP_TIMEOUT", "20"))
HTTP_RETRIES = int(os.getenv("BEEPR_HTTP_RETRIES", "2"))

# AbuseIPDB: how far back to consider reports
ABUSEIPDB_MAX_AGE_DAYS = int(os.getenv("ABUSEIPDB_MAX_AGE_DAYS", "90"))

# Where exported reports go by default (git-ignored)
REPORTS_DIR = Path(os.getenv("BEEPR_REPORTS_DIR", PROJECT_ROOT / "reports"))


def get_api_key(name: str) -> str | None:
    """Return an API key from the environment, or None if unset/blank."""
    value = os.getenv(name, "").strip()
    return value or None
