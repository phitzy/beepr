"""WHOIS + DNS enrichment.

WHOIS: registrar, creation/expiration dates, nameservers, org, country, status.
DNS:   A, AAAA, MX, NS, TXT records.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import dns.resolver
import whois


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _to_iso(value: Any) -> str | None:
    """Normalize a date (or list of dates) to an ISO-8601 string."""
    if value is None:
        return None
    if isinstance(value, list):
        value = value[0] if value else None
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


def _as_list(value: Any) -> list[str]:
    """Coerce a whois field that may be str | list | None into a clean list."""
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return [str(v).strip() for v in value if v]
    return [str(value).strip()]


def extract_domain(indicator: str, indicator_type: str) -> str | None:
    """
    Return a bare domain suitable for WHOIS/DNS lookup, or None if not applicable.
    """
    if indicator_type == "domain":
        return indicator.lower().rstrip(".")
    if indicator_type == "url":
        host = urlparse(indicator).hostname
        return host.lower().rstrip(".") if host else None
    return None


# ---------------------------------------------------------------------------
# WHOIS
# ---------------------------------------------------------------------------

def whois_lookup(domain_or_ip: str) -> dict[str, Any]:
    """
    Query WHOIS and return a normalized dict of useful fields.

    Works for domains and (with limited data) IPs depending on the server.
    Raises on hard failures; callers should catch and turn into EnrichmentResult.
    """
    raw = whois.whois(domain_or_ip)

    # python-whois returns a WhoisEntry (dict-like); some fields can be lists
    creation = _to_iso(raw.creation_date)
    expiration = _to_iso(raw.expiration_date)
    updated = _to_iso(raw.updated_date)

    # Age in days (useful for risk heuristics)
    age_days: int | None = None
    if creation:
        try:
            created = datetime.fromisoformat(creation.replace("Z", "+00:00"))
            # Make both naive or both aware for subtraction
            if created.tzinfo:
                now = datetime.now(created.tzinfo)
            else:
                now = datetime.now(timezone.utc).replace(tzinfo=None)
            age_days = (now - created).days
        except (ValueError, TypeError):
            age_days = None

    result = {
        "domain_name": _as_list(raw.domain_name),
        "registrar": str(raw.registrar).strip() if raw.registrar else None,
        "org": str(raw.org).strip() if getattr(raw, "org", None) else None,
        "country": str(raw.country).strip() if getattr(raw, "country", None) else None,
        "creation_date": creation,
        "expiration_date": expiration,
        "updated_date": updated,
        "age_days": age_days,
        "name_servers": sorted({ns.lower().rstrip(".") for ns in _as_list(raw.name_servers)}),
        "status": _as_list(raw.status),
        "emails": _as_list(getattr(raw, "emails", None)),
        "dnssec": getattr(raw, "dnssec", None),
    }

    # Drop empty/None noise so the report stays clean
    return {k: v for k, v in result.items() if v not in (None, [], "")}


def extract_whois_signals(whois_data: dict[str, Any]) -> dict[str, Any]:
    """
    Pull a few lightweight signals that risk.py can optionally use.
    Missing data must not increase risk (per project design).
    """
    signals: dict[str, Any] = {}
    age = whois_data.get("age_days")
    if isinstance(age, int):
        signals["domain_age_days"] = age
        # Very new domains are weakly interesting, not automatically malicious
        if age < 30:
            signals["newly_registered"] = True
    return signals


# ---------------------------------------------------------------------------
# DNS
# ---------------------------------------------------------------------------

_RESOLVER = dns.resolver.Resolver(configure=True)
_RESOLVER.lifetime = 5.0
_RESOLVER.timeout = 3.0


def _query(domain: str, rdtype: str) -> list[str]:
    try:
        answers = _RESOLVER.resolve(domain, rdtype, raise_on_no_answer=False)
        if answers is None or answers.rrset is None:
            return []
        return sorted({str(r).rstrip(".") for r in answers})
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers,
            dns.exception.Timeout, dns.resolver.LifetimeError):
        return []
    except Exception:  # noqa: BLE001 – keep enrichment resilient
        return []


def dns_lookup(domain: str) -> dict[str, Any]:
    """
    Resolve common record types for a domain.
    Returns only the record types that produced answers.
    """
    domain = domain.lower().rstrip(".")
    records = {
        "A": _query(domain, "A"),
        "AAAA": _query(domain, "AAAA"),
        "MX": _query(domain, "MX"),
        "NS": _query(domain, "NS"),
        "TXT": _query(domain, "TXT"),
    }
    return {k: v for k, v in records.items() if v}
