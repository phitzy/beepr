"""AbuseIPDB client (placeholder).

Next implementation step:
- Look up IP reputation / confidence score
- Normalize into the common findings dict used by risk.py
"""

from __future__ import annotations

from typing import Any


def lookup_ip(ip: str) -> dict[str, Any]:
    """Query AbuseIPDB for the given IP. Not yet implemented."""
    raise NotImplementedError("AbuseIPDB integration coming next")
