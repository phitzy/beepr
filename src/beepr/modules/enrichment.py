"""Investigation pipeline: classify -> enrich (in parallel) -> score.

Each provider is wrapped so that any failure becomes an ``EnrichmentResult``
with a status, never an exception that aborts the investigation.
"""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable

from beepr.modules import abuseipdb, dns_enrichment, shodan_client, virustotal, whois_dns
from beepr.modules.http_client import MissingAPIKey, NotFound
from beepr.modules.input_validator import classify_indicator
from beepr.modules.models import (
    STATUS_ERROR,
    STATUS_NOT_FOUND,
    STATUS_OK,
    STATUS_SKIPPED,
    EnrichmentResult,
    Indicator,
    Investigation,
)
from beepr.modules.risk import score_enrichments


def _vt(value: str, itype: str) -> dict[str, Any]:
    return virustotal.extract_virustotal_data(virustotal.lookup_indicator(value, itype))


def _abuse(value: str, itype: str) -> dict[str, Any]:
    return abuseipdb.extract_abuseipdb_data(abuseipdb.lookup_ip(value))


def _shodan(value: str, itype: str) -> dict[str, Any]:
    return shodan_client.extract_shodan_data(shodan_client.lookup_ip(value))


def _whois(value: str, itype: str) -> dict[str, Any]:
    domain = whois_dns.extract_domain(value, itype)
    if not domain:
        raise ValueError("WHOIS needs a domain")
    data = whois_dns.whois_lookup(domain)
    if not data:
        raise NotFound("WHOIS: no registration data returned")
    return data


def _dns(value: str, itype: str) -> dict[str, Any]:
    return dns_enrichment.enrich(value, itype)


# name -> (callable, indicator types it applies to)
PROVIDERS: dict[str, tuple[Callable[[str, str], dict[str, Any]], set[str]]] = {
    "virustotal": (_vt, virustotal.SUPPORTED_TYPES),
    "abuseipdb": (_abuse, abuseipdb.SUPPORTED_TYPES),
    "shodan": (_shodan, shodan_client.SUPPORTED_TYPES),
    "whois": (_whois, {"domain", "url"}),
    "dns": (_dns, {"ip", "domain", "url"}),
}


def applicable_sources(indicator_type: str) -> list[str]:
    return [name for name, (_, types) in PROVIDERS.items() if indicator_type in types]


def run_provider(name: str, value: str, itype: str) -> EnrichmentResult:
    fn, _ = PROVIDERS[name]
    start = time.perf_counter()

    def done(**kw: Any) -> EnrichmentResult:
        ms = int((time.perf_counter() - start) * 1000)
        return EnrichmentResult(source=name, duration_ms=ms, **kw)

    try:
        data = fn(value, itype)
        return done(success=True, status=STATUS_OK, data=data)
    except NotFound as exc:
        return done(success=True, status=STATUS_NOT_FOUND, error=str(exc))
    except MissingAPIKey as exc:
        return done(success=False, status=STATUS_SKIPPED, error=str(exc))
    except Exception as exc:  # noqa: BLE001 – one provider must not break the rest
        return done(success=False, status=STATUS_ERROR, error=f"{exc.__class__.__name__}: {exc}")


def investigate(value: str, skip: set[str] | None = None, notes: str = "") -> Investigation:
    """Run a full investigation for one indicator.

    Raises ValueError if the indicator cannot be classified.
    """
    value = value.strip()
    itype = classify_indicator(value)
    if itype == "unknown":
        raise ValueError(f"Could not classify indicator: {value!r}")

    skip = {s.lower() for s in (skip or set())}
    inv = Investigation(indicator=Indicator(value=value, type=itype), notes=notes)

    sources = applicable_sources(itype)
    to_run = [s for s in sources if s not in skip]

    with ThreadPoolExecutor(max_workers=max(1, len(to_run))) as pool:
        futures = {s: pool.submit(run_provider, s, value, itype) for s in to_run}

    for s in sources:  # keep a stable order
        if s in futures:
            inv.enrichments.append(futures[s].result())
        else:
            inv.enrichments.append(EnrichmentResult(
                source=s, success=False, status=STATUS_SKIPPED, error="Skipped by user",
            ))

    apply_score(inv)
    return inv


def apply_score(inv: Investigation) -> Investigation:
    result = score_enrichments(inv.indicator.type, inv.enrichments)
    inv.risk_score = int(result["risk_score"])
    inv.risk_level = result["risk_level"]
    inv.confidence = result["confidence"]
    inv.confidence_score = result["confidence_score"]
    inv.rationale = result["rationale"]
    inv.evidence = result["evidence"]
    inv.breakdown = result["breakdown"]
    return inv
