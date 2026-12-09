"""AbuseIPDB client – IP reputation / abuse confidence score."""

from __future__ import annotations

from typing import Any

from beepr.config import settings
from beepr.modules.http_client import MissingAPIKey, get_json

BASE_URL = "https://api.abuseipdb.com/api/v2"
SOURCE = "abuseipdb"
SUPPORTED_TYPES = {"ip"}


def lookup_ip(ip: str, max_age_days: int | None = None) -> dict[str, Any]:
    """Query AbuseIPDB's /check endpoint and return the raw JSON."""
    api_key = settings.get_api_key("ABUSEIPDB_API_KEY")
    if not api_key:
        raise MissingAPIKey("ABUSEIPDB_API_KEY is not set in environment / .env")

    return get_json(
        f"{BASE_URL}/check",
        headers={"Key": api_key, "Accept": "application/json"},
        params={
            "ipAddress": ip,
            "maxAgeInDays": max_age_days or settings.ABUSEIPDB_MAX_AGE_DAYS,
        },
        provider="AbuseIPDB",
    )


def extract_abuseipdb_data(response: dict[str, Any]) -> dict[str, Any]:
    """Normalize the AbuseIPDB /check response."""
    d = response.get("data") or {}
    data = {
        "abuse_confidence": int(d.get("abuseConfidenceScore") or 0),
        "total_reports": int(d.get("totalReports") or 0),
        "distinct_reporters": int(d.get("numDistinctUsers") or 0),
        "last_reported_at": d.get("lastReportedAt"),
        "is_whitelisted": d.get("isWhitelisted"),
        "is_tor": d.get("isTor"),
        "is_public": d.get("isPublic"),
        "usage_type": d.get("usageType"),
        "isp": d.get("isp"),
        "domain": d.get("domain"),
        "hostnames": d.get("hostnames") or [],
        "country_code": d.get("countryCode"),
    }
    keep_always = ("abuse_confidence", "total_reports", "distinct_reporters")
    return {k: v for k, v in data.items() if v not in (None, "", []) or k in keep_always}
