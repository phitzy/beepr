"""Shodan client – passive host lookup only (no active scanning).

Uses ``GET /shodan/host/{ip}``, which returns what Shodan has already
observed for an IP: open ports, banners, hosting/ASN details, known CVEs.
"""

from __future__ import annotations

from typing import Any

from beepr.config import settings
from beepr.modules.http_client import MissingAPIKey, get_json

BASE_URL = "https://api.shodan.io"
SOURCE = "shodan"
SUPPORTED_TYPES = {"ip"}

# Ports that are commonly abused or should rarely be exposed to the internet.
# Exposure is an *infrastructure* signal, not evidence of malice.
NOTABLE_PORTS: dict[int, str] = {
    21: "FTP",
    23: "Telnet",
    135: "MS-RPC",
    139: "NetBIOS",
    445: "SMB",
    1080: "SOCKS proxy",
    1433: "MSSQL",
    2375: "Docker API (unauthenticated)",
    3306: "MySQL",
    3389: "RDP",
    4444: "Metasploit default",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    6667: "IRC",
    9200: "Elasticsearch",
    11211: "Memcached",
    27017: "MongoDB",
    31337: "Back Orifice",
}


def lookup_ip(ip: str) -> dict[str, Any]:
    """Query Shodan's passive host lookup and return the raw JSON.

    Raises MissingAPIKey if SHODAN_API_KEY is unset and ProviderError
    subclasses (incl. NotFound when Shodan has no data for the IP).
    """
    api_key = settings.get_api_key("SHODAN_API_KEY")
    if not api_key:
        raise MissingAPIKey("SHODAN_API_KEY is not set in environment / .env")

    return get_json(
        f"{BASE_URL}/shodan/host/{ip}",
        params={"key": api_key, "minify": "false"},
        provider="Shodan",
    )


def extract_shodan_data(response: dict[str, Any]) -> dict[str, Any]:
    """Normalize a Shodan host response into a compact dict."""
    ports = sorted({int(p) for p in response.get("ports") or []})

    services: list[dict[str, Any]] = []
    for item in response.get("data") or []:
        if not isinstance(item, dict):
            continue
        services.append(
            {
                "port": item.get("port"),
                "transport": item.get("transport"),
                "product": item.get("product"),
                "version": item.get("version"),
                "timestamp": item.get("timestamp"),
            }
        )

    vulns = response.get("vulns") or []
    if isinstance(vulns, dict):  # older API shape
        vulns = list(vulns.keys())

    data = {
        "ip": response.get("ip_str"),
        "ports": ports,
        "notable_ports": {p: NOTABLE_PORTS[p] for p in ports if p in NOTABLE_PORTS},
        "services": services[:50],
        "vulns": sorted(vulns),
        "tags": response.get("tags") or [],
        "hostnames": response.get("hostnames") or [],
        "domains": response.get("domains") or [],
        "org": response.get("org"),
        "isp": response.get("isp"),
        "asn": response.get("asn"),
        "os": response.get("os"),
        "country": response.get("country_name"),
        "country_code": response.get("country_code"),
        "city": response.get("city"),
        "latitude": response.get("latitude"),
        "longitude": response.get("longitude"),
        "last_update": response.get("last_update"),
    }
    return {k: v for k, v in data.items() if v not in (None, "", [], {})} | {"ports": ports}
