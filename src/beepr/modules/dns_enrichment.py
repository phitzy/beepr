"""DNS enrichment for IPs and hostnames.

- IPs: reverse DNS (PTR) lookup.
- Domains/URLs: forward records via ``whois_dns.dns_lookup`` plus the set of
  resolved IPs, which the correlation step can pivot on.
"""

from __future__ import annotations

from typing import Any

import dns.exception
import dns.resolver
import dns.reversename

from beepr.modules import whois_dns


def reverse_lookup(ip: str) -> list[str]:
    """Return PTR hostnames for an IP (empty list if none / on failure)."""
    try:
        rev = dns.reversename.from_address(ip)
        answers = whois_dns._RESOLVER.resolve(rev, "PTR", raise_on_no_answer=False)
        if answers is None or answers.rrset is None:
            return []
        return sorted({str(r).rstrip(".").lower() for r in answers})
    except (dns.exception.DNSException, ValueError):
        return []


def enrich(indicator: str, indicator_type: str) -> dict[str, Any]:
    """DNS enrichment appropriate to the indicator type."""
    if indicator_type == "ip":
        return {"ptr": reverse_lookup(indicator)}

    domain = whois_dns.extract_domain(indicator, indicator_type)
    if not domain:
        raise ValueError(f"DNS enrichment not applicable to type {indicator_type!r}")

    records = whois_dns.dns_lookup(domain)
    resolved = sorted(set(records.get("A", [])) | set(records.get("AAAA", [])))
    return {
        "domain": domain,
        "records": records,
        "resolved_ips": resolved,
        "resolves": bool(resolved),
    }
