"""Central configuration: API keys, timeouts and paths.

API keys and settings are read from environment variables. To make the
``beepr`` command usable from any folder, ``.env`` files are also loaded from
these places, in priority order (a variable already set is never overwritten):

1. real environment variables
2. the file named by ``BEEPR_ENV_FILE``
3. ``.env`` in the current directory or the nearest parent that has one
4. the per-user config file (see ``user_env_file()``)
5. ``.env`` in the source checkout (when running from a clone / editable install)

Read values through this module rather than calling ``os.getenv`` throughout the
codebase, so tests can override them easily.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from dotenv import find_dotenv, load_dotenv

# Root of the source checkout, if we are running from one (contains pyproject.toml).
_CANDIDATE_ROOT = Path(__file__).resolve().parents[3]
PROJECT_ROOT: Path | None = (
    _CANDIDATE_ROOT if (_CANDIDATE_ROOT / "pyproject.toml").is_file() else None
)


def user_config_dir() -> Path:
    """Per-user config folder: %APPDATA%\\beepr on Windows, ~/.config/beepr elsewhere."""
    if sys.platform == "win32":
        base = Path(os.environ.get("APPDATA") or Path.home() / "AppData" / "Roaming")
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    return base / "beepr"


def user_env_file() -> Path:
    return user_config_dir() / ".env"


def env_file_candidates() -> list[Path]:
    """Every .env location Beepr checks, highest priority first."""
    out: list[Path] = []
    if os.environ.get("BEEPR_ENV_FILE"):
        out.append(Path(os.environ["BEEPR_ENV_FILE"]).expanduser())
    found = find_dotenv(usecwd=True)
    if found:
        out.append(Path(found))
    out.append(user_env_file())
    if PROJECT_ROOT is not None:
        out.append(PROJECT_ROOT / ".env")
    # De-duplicate while keeping order
    seen: dict[Path, None] = {}
    for p in out:
        seen.setdefault(p.resolve(), None)
    return list(seen)


LOADED_ENV_FILES: list[Path] = []
for _path in env_file_candidates():
    if _path.is_file():
        load_dotenv(_path, override=False)
        LOADED_ENV_FILES.append(_path)

# Network behaviour
HTTP_TIMEOUT = float(os.getenv("BEEPR_HTTP_TIMEOUT", "20"))
HTTP_RETRIES = int(os.getenv("BEEPR_HTTP_RETRIES", "2"))

# AbuseIPDB: how far back to consider reports
ABUSEIPDB_MAX_AGE_DAYS = int(os.getenv("ABUSEIPDB_MAX_AGE_DAYS", "90"))

# Where exported reports go by default: ./reports relative to where beepr is run
REPORTS_DIR = Path(os.getenv("BEEPR_REPORTS_DIR") or Path.cwd() / "reports")

API_KEY_VARS = ("VT_API_KEY", "ABUSEIPDB_API_KEY", "SHODAN_API_KEY")


def get_api_key(name: str) -> str | None:
    """Return an API key from the environment, or None if unset/blank."""
    value = os.getenv(name, "").strip()
    return value or None
