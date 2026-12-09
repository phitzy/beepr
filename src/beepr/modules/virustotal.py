"""VirusTotal API v3 client (IP, domain, URL, file hash).

Note: VirusTotal may add queried indicators to its dataset. Do not submit
confidential internal indicators without checking your data-handling rules.
This client only performs lookups (GET); it never submits files or URLs for
scanning.
"""

from __future__ import annotations

import base64
from datetime import datetime, timezone
from typing import Any

from beepr.config import settings
from beepr.modules.http_client import MissingAPIKey, get_json

BASE_URL = "https://www.virustotal.com/api/v3"
SOURCE = "virustotal"
SUPPORTED_TYPES = {"ip", "domain", "url", "md5", "sha1", "sha256"}


def url_id(url: str) -> str:
    """VirusTotal URL identifier: unpadded URL-safe base64 of the URL."""
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


def _endpoint(indicator: str, indicator_type: str) -> str:
    if indicator_type == "ip":
        return f"/ip_addresses/{indicator}"
    if indicator_type == "domain":
        return f"/domains/{indicator}"
    if indicator_type == "url":
        return f"/urls/{url_id(indicator)}"
    if indicator_type in ("md5", "sha1", "sha256"):
        return f"/files/{indicator}"
    raise ValueError(f"Unsupported indicator type for VirusTotal: {indicator_type}")


def lookup_indicator(indicator: str, indicator_type: str) -> dict[str, Any]:
    """Query VirusTotal and return the raw JSON response.

    Raises ValueError for unsupported types, MissingAPIKey if VT_API_KEY is
    unset, and ProviderError subclasses (incl. NotFound) on API failures.
    """
    path = _endpoint(indicator, indicator_type)
    api_key = settings.get_api_key("VT_API_KEY")
    if not api_key:
        raise MissingAPIKey("VT_API_KEY is not set in environment / .env")

    return get_json(
        BASE_URL + path,
        headers={"x-apikey": api_key, "accept": "application/json"},
        provider="VirusTotal",
    )


def _epoch_to_iso(value: Any) -> str | None:
    if isinstance(value, (int, float)) and value > 0:
        return datetime.fromtimestamp(value, tz=timezone.utc).isoformat()
    return None


def extract_virustotal_data(response: dict[str, Any]) -> dict[str, Any]:
    """Normalize the most useful fields from a VT response."""
    attributes = response.get("data", {}).get("attributes", {}) or {}
    stats = attributes.get("last_analysis_stats", {}) or {}

    # Names of engines that flagged the indicator (useful in reports)
    results = attributes.get("last_analysis_results", {}) or {}
    flagged = sorted(
        name
        for name, r in results.items()
        if isinstance(r, dict) and r.get("category") in ("malicious", "suspicious")
    )

    total_engines = sum(int(v or 0) for v in stats.values() if isinstance(v, (int, float)))

    data = {
        "malicious": int(stats.get("malicious", 0) or 0),
        "suspicious": int(stats.get("suspicious", 0) or 0),
        "harmless": int(stats.get("harmless", 0) or 0),
        "undetected": int(stats.get("undetected", 0) or 0),
        "total_engines": total_engines,
        "reputation": attributes.get("reputation", 0),
        "last_analysis_stats": stats,
        "last_analysis_date": _epoch_to_iso(attributes.get("last_analysis_date")),
        "flagged_by": flagged[:25],
        "as_owner": attributes.get("as_owner"),
        "asn": attributes.get("asn"),
        "country": attributes.get("country"),
        "network": attributes.get("network"),
        "tags": attributes.get("tags") or [],
        "categories": attributes.get("categories") or {},
        # File-specific
        "meaningful_name": attributes.get("meaningful_name"),
        "type_description": attributes.get("type_description"),
        "popular_threat_classification": (
            (attributes.get("popular_threat_classification") or {}).get("suggested_threat_label")
        ),
    }
    return {k: v for k, v in data.items() if v not in (None, "", {}, [])} | {
        # Always keep the counters, even when zero
        k: data[k] for k in ("malicious", "suspicious", "harmless", "undetected", "total_engines")
    }
