"""Risk scoring and correlation engine.

Design rules (from the project README):

* **No double counting.** Each finding carries a ``key``. When several sources
  report the same underlying finding (e.g. "Tor exit node" from both AbuseIPDB
  and Shodan), it is counted once and attributed to all of them.
* **Missing data never raises risk.** A provider that failed, was skipped or has
  no record lowers *confidence*, not the score.
* **Malicious evidence vs. unusual infrastructure.** Reputation findings
  (AV detections, abuse reports) can drive the score up to Critical.
  Infrastructure findings (exposed ports, CVEs, young domain, Tor) are capped at
  ``INFRA_CAP`` points so they alone can never exceed "Low".
* **Corroboration.** Independent sources agreeing on malicious evidence add a
  bonus and raise confidence.
* **Explainability.** Every point is backed by an evidence item with its source,
  timestamp and a human-readable reason.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Iterable

MALICIOUS = "malicious"
INFRASTRUCTURE = "infrastructure"
MITIGATING = "mitigating"

INFRA_CAP = 20
CORROBORATION_BONUS = 10

# Which providers give *reputation* verdicts for each indicator type.
# Coverage of these drives confidence.
REPUTATION_SOURCES: dict[str, set[str]] = {
    "ip": {"virustotal", "abuseipdb"},
    "domain": {"virustotal"},
    "url": {"virustotal"},
    "md5": {"virustotal"},
    "sha1": {"virustotal"},
    "sha256": {"virustotal"},
}

SHODAN_MALICIOUS_TAGS = {"malware", "c2", "compromised", "botnet"}


@dataclass
class Evidence:
    key: str  # identity of the underlying finding, used for de-duplication
    category: str  # MALICIOUS | INFRASTRUCTURE | MITIGATING
    points: int
    reason: str
    sources: list[str] = field(default_factory=list)
    observed_at: str | None = None
    strong: bool = False  # strong enough to stand on its own

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# ---------------------------------------------------------------------------
# Per-provider evidence extraction
# ---------------------------------------------------------------------------

def _vt_evidence(data: dict[str, Any], ts: str | None) -> list[Evidence]:
    out: list[Evidence] = []
    mal = int(data.get("malicious") or 0)
    sus = int(data.get("suspicious") or 0)
    total = int(data.get("total_engines") or 0)
    ratio = f"{mal}/{total}" if total else str(mal)
    when = data.get("last_analysis_date") or ts

    if mal >= 10:
        pts, strong, desc = 45, True, "High"
    elif mal >= 5:
        pts, strong, desc = 35, True, "Significant"
    elif mal >= 3:
        pts, strong, desc = 25, False, "Multiple"
    elif mal >= 1:
        pts, strong, desc = 12, False, "Isolated"
    else:
        pts = 0
    if pts:
        label = data.get("popular_threat_classification")
        extra = f"; threat label '{label}'" if label else ""
        out.append(Evidence(
            key="vt.detections", category=MALICIOUS, points=pts, strong=strong,
            reason=f"{desc} VirusTotal detections: {ratio} engines flag it malicious{extra}",
            sources=["virustotal"], observed_at=when,
        ))

    # Suspicious verdicts come from different engines than malicious ones,
    # so they are a separate (weaker) finding.
    if sus >= 3:
        out.append(Evidence(
            key="vt.suspicious", category=MALICIOUS, points=6,
            reason=f"{sus} VirusTotal engines flag it suspicious",
            sources=["virustotal"], observed_at=when,
        ))
    elif sus >= 1:
        out.append(Evidence(
            key="vt.suspicious", category=MALICIOUS, points=3,
            reason=f"{sus} VirusTotal engine(s) flag it suspicious",
            sources=["virustotal"], observed_at=when,
        ))
    return out


def _abuse_evidence(data: dict[str, Any], ts: str | None) -> list[Evidence]:
    out: list[Evidence] = []
    conf = int(data.get("abuse_confidence") or 0)
    reports = int(data.get("total_reports") or 0)
    users = int(data.get("distinct_reporters") or 0)
    when = data.get("last_reported_at") or ts

    if conf >= 90:
        pts, strong, desc = 40, True, "Very high"
    elif conf >= 75:
        pts, strong, desc = 30, True, "High"
    elif conf >= 50:
        pts, strong, desc = 20, False, "Moderate"
    elif conf >= 25:
        pts, strong, desc = 10, False, "Low-moderate"
    else:
        pts = 0
    if pts:
        out.append(Evidence(
            key="abuseipdb.confidence", category=MALICIOUS, points=pts, strong=strong,
            reason=(f"{desc} AbuseIPDB abuse confidence ({conf}%) from "
                    f"{reports} reports by {users} distinct reporters"),
            sources=["abuseipdb"], observed_at=when,
        ))

    if data.get("is_tor"):
        out.append(Evidence(
            key="infra.tor", category=INFRASTRUCTURE, points=8,
            reason="Tor exit node (anonymising infrastructure, not malicious by itself)",
            sources=["abuseipdb"], observed_at=ts,
        ))
    if data.get("is_whitelisted"):
        out.append(Evidence(
            key="abuseipdb.whitelisted", category=MITIGATING, points=-10,
            reason="IP is on AbuseIPDB's whitelist",
            sources=["abuseipdb"], observed_at=ts,
        ))
    return out


def _shodan_evidence(data: dict[str, Any], ts: str | None) -> list[Evidence]:
    out: list[Evidence] = []
    when = data.get("last_update") or ts
    tags = {str(t).lower() for t in data.get("tags") or []}

    bad_tags = sorted(tags & SHODAN_MALICIOUS_TAGS)
    if bad_tags:
        out.append(Evidence(
            key="shodan.malicious_tags", category=MALICIOUS, points=20,
            reason=f"Shodan tags the host as: {', '.join(bad_tags)}",
            sources=["shodan"], observed_at=when,
        ))
    if "tor" in tags:
        out.append(Evidence(
            key="infra.tor", category=INFRASTRUCTURE, points=8,
            reason="Tor exit node (anonymising infrastructure, not malicious by itself)",
            sources=["shodan"], observed_at=when,
        ))

    notable = data.get("notable_ports") or {}
    if notable:
        names = ", ".join(f"{p}/{n}" for p, n in sorted(notable.items(), key=lambda x: int(x[0])))
        out.append(Evidence(
            key="infra.exposed_services", category=INFRASTRUCTURE,
            points=min(3 * len(notable), 9),
            reason=f"Commonly-abused services exposed to the internet: {names}",
            sources=["shodan"], observed_at=when,
        ))

    vulns = data.get("vulns") or []
    if vulns:
        shown = ", ".join(vulns[:5]) + (" ..." if len(vulns) > 5 else "")
        out.append(Evidence(
            key="infra.known_vulns", category=INFRASTRUCTURE,
            points=8 if len(vulns) >= 5 else 5,
            reason=f"{len(vulns)} known CVE(s) on exposed services ({shown})",
            sources=["shodan"], observed_at=when,
        ))
    return out


def _whois_evidence(data: dict[str, Any], ts: str | None) -> list[Evidence]:
    age = data.get("age_days")
    if not isinstance(age, int):
        return []  # unknown age must not add risk
    when = data.get("creation_date") or ts
    if age < 30:
        return [Evidence(
            key="infra.domain_age", category=INFRASTRUCTURE, points=10,
            reason=f"Newly registered domain ({age} days old)",
            sources=["whois"], observed_at=when,
        )]
    if age < 90:
        return [Evidence(
            key="infra.domain_age", category=INFRASTRUCTURE, points=4,
            reason=f"Recently registered domain ({age} days old)",
            sources=["whois"], observed_at=when,
        )]
    return []


EXTRACTORS = {
    "virustotal": _vt_evidence,
    "abuseipdb": _abuse_evidence,
    "shodan": _shodan_evidence,
    "whois": _whois_evidence,
}


# ---------------------------------------------------------------------------
# Correlation + scoring
# ---------------------------------------------------------------------------

def _merge(evidence: Iterable[Evidence]) -> list[Evidence]:
    """Collapse evidence with the same key: keep the strongest, union sources."""
    merged: dict[str, Evidence] = {}
    for ev in evidence:
        cur = merged.get(ev.key)
        if cur is None:
            merged[ev.key] = Evidence(**{**asdict(ev), "sources": list(ev.sources)})
            continue
        sources = sorted(set(cur.sources) | set(ev.sources))
        if abs(ev.points) > abs(cur.points):
            cur = Evidence(**{**asdict(ev), "sources": sources})
        else:
            cur.sources = sources
        cur.strong = cur.strong or ev.strong
        merged[ev.key] = cur
    for ev in merged.values():
        if len(ev.sources) > 1:
            ev.reason += f" [reported by {', '.join(ev.sources)}; counted once]"
    return list(merged.values())


def _level(score: int) -> str:
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 25:
        return "Medium"
    return "Low"


def score_enrichments(
    indicator_type: str,
    enrichments: Iterable[Any],
) -> dict[str, Any]:
    """Score an investigation from its enrichment results.

    ``enrichments`` are ``EnrichmentResult`` objects (or dicts with the same
    fields: source, status/success, data, fetched_at).
    """
    raw: list[Evidence] = []
    answered: set[str] = set()  # providers that returned an answer (incl. "no record")
    unavailable: list[str] = []

    for e in enrichments:
        e = e if isinstance(e, dict) else e.to_dict()
        source = e["source"]
        status = e.get("status") or ("ok" if e.get("success") else "error")
        if status == "not_found":
            # A provider having no record is an answer, but carries no evidence.
            answered.add(source)
            continue
        if status != "ok":
            unavailable.append(source)
            continue
        answered.add(source)
        extractor = EXTRACTORS.get(source)
        if extractor:
            raw.extend(extractor(e.get("data") or {}, e.get("fetched_at")))

    evidence = _merge(raw)

    malicious = [ev for ev in evidence if ev.category == MALICIOUS]
    infra = [ev for ev in evidence if ev.category == INFRASTRUCTURE]
    mitigating = [ev for ev in evidence if ev.category == MITIGATING]

    mal_points = sum(ev.points for ev in malicious)
    infra_raw = sum(ev.points for ev in infra)
    infra_points = min(infra_raw, INFRA_CAP)
    mitig_points = sum(ev.points for ev in mitigating)

    # Corroboration: distinct providers with malicious evidence
    mal_sources = {s for ev in malicious for s in ev.sources}
    corroborated = len(mal_sources) >= 2
    bonus = CORROBORATION_BONUS if corroborated else 0

    score = max(0, min(100, mal_points + infra_points + bonus + mitig_points))
    level = _level(score)

    # ---- Confidence -----------------------------------------------------
    rep_expected = REPUTATION_SOURCES.get(indicator_type, set())
    rep_answered = rep_expected & answered
    coverage = len(rep_answered) / len(rep_expected) if rep_expected else 0.0
    any_strong = any(ev.strong for ev in malicious)

    conf = 0.15 + 0.5 * coverage
    if corroborated:
        conf += 0.35
    elif any_strong:
        conf += 0.2
    elif not malicious and coverage == 1.0:
        conf += 0.25  # every reputation source answered and none flagged it
    if malicious and not corroborated and not any_strong:
        conf -= 0.1  # weak, single-source evidence
    conf = round(max(0.0, min(1.0, conf)), 2)
    conf_label = "High" if conf >= 0.75 else "Medium" if conf >= 0.45 else "Low"

    # ---- Rationale --------------------------------------------------------
    rationale: list[str] = []
    for ev in sorted(malicious, key=lambda x: -x.points):
        rationale.append(f"+{ev.points} {ev.reason}")
    if corroborated:
        rationale.append(
            f"+{bonus} Independent sources agree on malicious activity "
            f"({', '.join(sorted(mal_sources))})"
        )
    for ev in sorted(infra, key=lambda x: -x.points):
        rationale.append(f"+{ev.points} {ev.reason}")
    if infra_raw > INFRA_CAP:
        rationale.append(
            f"Infrastructure findings capped at {INFRA_CAP} points (raw {infra_raw}): "
            "unusual infrastructure alone is not evidence of malice"
        )
    for ev in mitigating:
        rationale.append(f"{ev.points} {ev.reason}")
    if not malicious:
        if rep_answered:
            rationale.append(
                f"No malicious reputation findings from {', '.join(sorted(rep_answered))}"
            )
        else:
            rationale.append(
                "No reputation source returned data; score reflects infrastructure only"
            )
    missing_rep = sorted(rep_expected - answered)
    if missing_rep:
        rationale.append(
            f"Reputation data unavailable from {', '.join(missing_rep)} "
            "(lowers confidence, does not raise risk)"
        )

    return {
        "risk_score": score,
        "risk_level": level,
        "confidence": conf_label,
        "confidence_score": conf,
        "rationale": rationale,
        "evidence": [ev.to_dict() for ev in evidence],
        "breakdown": {
            "malicious": mal_points,
            "infrastructure": infra_points,
            "infrastructure_uncapped": infra_raw,
            "corroboration_bonus": bonus,
            "mitigating": mitig_points,
        },
        "sources_answered": sorted(answered),
        "sources_unavailable": sorted(unavailable),
    }


def calculate_risk(data: dict[str, Any]) -> dict[str, Any]:
    """Backwards-compatible helper taking a flat findings dict.

    Keys: malicious, suspicious (VirusTotal), abuse_confidence (AbuseIPDB).
    Prefer ``score_enrichments`` for new code.
    """
    enrichments = []
    if "malicious" in data or "suspicious" in data:
        enrichments.append({"source": "virustotal", "status": "ok", "data": data})
    if "abuse_confidence" in data:
        enrichments.append({"source": "abuseipdb", "status": "ok", "data": data})
    return score_enrichments("ip", enrichments)
