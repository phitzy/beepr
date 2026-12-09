from beepr.modules.models import EnrichmentResult
from beepr.modules.risk import INFRA_CAP, score_enrichments


def ok(source, **data):
    return EnrichmentResult(source=source, success=True, data=data)


def failed(source):
    return EnrichmentResult(source=source, success=False, error="timeout")


def test_vt_and_abuse_agreement_beats_single_open_port():
    """README example: strong VT + AbuseIPDB > only an unusual open port."""
    bad = score_enrichments("ip", [
        ok("virustotal", malicious=14, suspicious=0, total_engines=90),
        ok("abuseipdb", abuse_confidence=100, total_reports=300, distinct_reporters=80),
    ])
    port_only = score_enrichments("ip", [
        ok("virustotal", malicious=0, suspicious=0, total_engines=90),
        ok("abuseipdb", abuse_confidence=0),
        ok("shodan", ports=[3389], notable_ports={3389: "RDP"}),
    ])
    assert bad["risk_level"] == "Critical"
    assert bad["confidence"] == "High"
    assert bad["breakdown"]["corroboration_bonus"] > 0
    assert port_only["risk_level"] == "Low"
    assert bad["risk_score"] > port_only["risk_score"]


def test_infrastructure_alone_is_capped_below_medium():
    r = score_enrichments("ip", [
        ok("shodan", ports=[21, 23, 445, 3389, 6379],
           notable_ports={21: "FTP", 23: "Telnet", 445: "SMB", 3389: "RDP", 6379: "Redis"},
           vulns=[f"CVE-2020-{i}" for i in range(10)], tags=["tor"]),
        ok("abuseipdb", abuse_confidence=0, is_tor=True),
    ])
    assert r["breakdown"]["infrastructure"] == INFRA_CAP
    assert r["risk_score"] < 25
    assert r["risk_level"] == "Low"
    assert any("capped" in line for line in r["rationale"])


def test_missing_data_does_not_raise_risk_but_lowers_confidence():
    full = score_enrichments("ip", [
        ok("virustotal", malicious=0, total_engines=90), ok("abuseipdb", abuse_confidence=0),
    ])
    missing = score_enrichments("ip", [failed("virustotal"), failed("abuseipdb")])
    assert missing["risk_score"] == 0 == full["risk_score"]
    assert missing["confidence"] == "Low"
    assert full["confidence"] == "High"
    assert set(missing["sources_unavailable"]) == {"virustotal", "abuseipdb"}


def test_same_finding_from_two_sources_counted_once():
    r = score_enrichments("ip", [
        ok("abuseipdb", abuse_confidence=0, is_tor=True),
        ok("shodan", tags=["tor"]),
    ])
    tor = [e for e in r["evidence"] if e["key"] == "infra.tor"]
    assert len(tor) == 1
    assert tor[0]["sources"] == ["abuseipdb", "shodan"]
    assert r["breakdown"]["infrastructure"] == 8


def test_not_found_counts_as_answer_not_evidence():
    r = score_enrichments("sha256", [
        EnrichmentResult(source="virustotal", success=True, status="not_found"),
    ])
    assert r["risk_score"] == 0
    assert "virustotal" in r["sources_answered"]


def test_evidence_has_timestamps_and_rationale_explains_points():
    r = score_enrichments("domain", [
        ok("virustotal", malicious=6, total_engines=90, last_analysis_date="2026-12-01T00:00:00+00:00"),
        ok("whois", age_days=5, creation_date="2026-12-04T00:00:00"),
    ])
    assert r["risk_level"] == "Medium"  # 35 + 10
    for ev in r["evidence"]:
        assert ev["observed_at"]
    assert any(line.startswith("+35") and "6/90" in line for line in r["rationale"])


def test_whitelist_mitigates():
    r = score_enrichments("ip", [
        ok("virustotal", malicious=1, total_engines=90),
        ok("abuseipdb", abuse_confidence=0, is_whitelisted=True),
    ])
    assert r["risk_score"] == 2  # 12 - 10
