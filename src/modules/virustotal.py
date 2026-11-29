"""VirusTotal API v3 client (IP, domain, URL, file hash)."""

from __future__ import annotations

import os
from typing import Any

import requests
from dotenv import load_dotenv

load_dotenv()

API_KEY = os.getenv("VT_API_KEY")
BASE_URL = "https://www.virustotal.com/api/v3"

HEADERS = {
    "x-apikey": API_KEY or "",
    "accept": "application/json",
}


def lookup_indicator(indicator: str, indicator_type: str) -> dict[str, Any]:
    """
    Query VirusTotal for the given indicator.
    Raises RuntimeError if API key is missing, ValueError for bad type,
    or requests exceptions on network/HTTP errors.
    """
    endpoints = {
        "ip": f"/ip_addresses/{indicator}",
        "domain": f"/domains/{indicator}",
        "url": f"/urls/{indicator}",  # note: VT expects a URL id (base64) for full support
        "md5": f"/files/{indicator}",
        "sha1": f"/files/{indicator}",
        "sha256": f"/files/{indicator}",
    }

    if indicator_type not in endpoints:
        raise ValueError(f"Unsupported indicator type for VirusTotal: {indicator_type}")

    if not API_KEY:
        raise RuntimeError("VT_API_KEY is not set in environment / .env")

    url = BASE_URL + endpoints[indicator_type]
    response = requests.get(url, headers=HEADERS, timeout=20)
    response.raise_for_status()
    return response.json()


def extract_virustotal_data(response: dict[str, Any]) -> dict[str, Any]:
    """Normalize the most useful fields from a VT response."""
    attributes = response.get("data", {}).get("attributes", {})
    stats = attributes.get("last_analysis_stats", {}) or {}

    return {
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
        "undetected": stats.get("undetected", 0),
        "reputation": attributes.get("reputation", 0),
        "last_analysis_stats": stats,
        "as_owner": attributes.get("as_owner"),
        "country": attributes.get("country"),
        "tags": attributes.get("tags") or [],
    }
