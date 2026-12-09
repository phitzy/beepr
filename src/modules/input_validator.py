"""Classify and validate indicators: IP, domain, URL, file hashes."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse


def classify_indicator(val: str) -> str:
    """
    Return one of: "ip", "domain", "url", "md5", "sha1", "sha256", "unknown".
    """
    val = val.strip()
    if not val:
        return "unknown"

    # IP (v4 or v6)
    try:
        ipaddress.ip_address(val)
        return "ip"
    except ValueError:
        pass

    # File hashes
    if re.fullmatch(r"[a-fA-F0-9]{32}", val):
        return "md5"
    if re.fullmatch(r"[a-fA-F0-9]{40}", val):
        return "sha1"
    if re.fullmatch(r"[a-fA-F0-9]{64}", val):
        return "sha256"

    # URL
    if val.startswith(("http://", "https://")):
        parsed = urlparse(val)
        if parsed.hostname:
            return "url"

    # Domain (simple but practical)
    if re.fullmatch(
        r"(?=.{1,253}$)"
        r"(?:[a-zA-Z0-9]"
        r"(?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
        r"[a-zA-Z]{2,63}",
        val,
    ):
        return "domain"

    return "unknown"


def is_valid(val: str) -> bool:
    """True if the value can be classified as a supported indicator."""
    return classify_indicator(val) != "unknown"


def parse_indicator_list(text: str, is_csv: bool = False) -> list[str]:
    """Parse a bulk indicator list, de-duplicated in original order.

    - Plain text: one indicator per line; blank lines and ``#`` comments ignored.
    - CSV: the ``indicator`` column if a header names it, else the first column
      (a header row is skipped when its first cell is not an indicator).
    """
    import csv

    text = text.lstrip("﻿")
    if is_csv:
        rows = [r for r in csv.reader(text.splitlines()) if r]
        if not rows:
            return []
        header = [h.strip().lower() for h in rows[0]]
        has_col = "indicator" in header
        col = header.index("indicator") if has_col else 0
        start = 1 if has_col or classify_indicator(rows[0][0]) == "unknown" else 0
        values = [r[col] for r in rows[start:] if len(r) > col]
    else:
        values = text.splitlines()

    seen: dict[str, None] = {}
    for v in values:
        v = v.strip()
        if v and not v.startswith("#"):
            seen.setdefault(v, None)
    return list(seen)
