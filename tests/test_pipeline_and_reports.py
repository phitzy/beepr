import csv
import io
import json

import pytest
from click.testing import CliRunner

from beepr.modules import enrichment, report_gen
from beepr.modules.http_client import NotFound, RateLimited


@pytest.fixture
def fake_providers(monkeypatch):
    def vt(v, t):
        return {"malicious": 12, "suspicious": 2, "total_engines": 90}

    def abuse(v, t):
        return {"abuse_confidence": 95, "total_reports": 120, "distinct_reporters": 40}

    def shodan(v, t):
        raise RateLimited("Shodan: rate limit exceeded (HTTP 429)")

    def dns(v, t):
        return {"ptr": ["bad.example"]}

    def whois(v, t):
        raise NotFound("no data")

    providers = {
        "virustotal": (vt, enrichment.PROVIDERS["virustotal"][1]),
        "abuseipdb": (abuse, enrichment.PROVIDERS["abuseipdb"][1]),
        "shodan": (shodan, enrichment.PROVIDERS["shodan"][1]),
        "whois": (whois, enrichment.PROVIDERS["whois"][1]),
        "dns": (dns, enrichment.PROVIDERS["dns"][1]),
    }
    monkeypatch.setattr(enrichment, "PROVIDERS", providers)


def test_investigate_ip_handles_failures(fake_providers):
    inv = enrichment.investigate("1.2.3.4")
    statuses = {e.source: e.status for e in inv.enrichments}
    assert statuses == {"virustotal": "ok", "abuseipdb": "ok", "shodan": "error", "dns": "ok"}
    assert inv.risk_level == "Critical"
    assert inv.confidence == "High"


def test_investigate_skip_and_not_found(fake_providers):
    inv = enrichment.investigate("example.com", skip={"virustotal"})
    statuses = {e.source: e.status for e in inv.enrichments}
    assert statuses == {"virustotal": "skipped", "whois": "not_found", "dns": "ok"}
    assert inv.risk_score == 0
    assert inv.confidence == "Low"


def test_investigate_rejects_unknown():
    with pytest.raises(ValueError):
        enrichment.investigate("???")


def test_reports(fake_providers, tmp_path):
    inv = enrichment.investigate("1.2.3.4", notes="seen in FW alert")
    assert json.loads(report_gen.to_json(inv))["risk_level"] == "Critical"

    rows = list(csv.DictReader(io.StringIO(report_gen.to_csv([inv, inv]))))
    assert len(rows) == 2 and rows[0]["vt_malicious"] == "12"
    assert rows[0]["sources_failed"] == "shodan"

    pdf = report_gen.to_pdf(inv)
    assert pdf.startswith(b"%PDF")

    path = report_gen.write_report(inv, "json", directory=tmp_path)
    assert path.exists() and path.suffix == ".json"


def test_cli_lookup_and_bulk(fake_providers, tmp_path):
    from beepr import cli as main

    runner = CliRunner()
    res = runner.invoke(main.cli, ["lookup", "1.2.3.4", "--json"])
    assert res.exit_code == 0, res.output
    assert json.loads(res.output)["risk_level"] == "Critical"

    res = runner.invoke(main.cli, ["lookup", "garbage!!"])
    assert res.exit_code == 1

    src = tmp_path / "iocs.csv"
    src.write_text("indicator,comment\n1.2.3.4,fw\nexample.com,mail\n1.2.3.4,dup\n")
    out = tmp_path / "out.csv"
    res = runner.invoke(main.cli, ["bulk", str(src), "--out", str(out)])
    assert res.exit_code == 0, res.output
    assert len(list(csv.DictReader(io.StringIO(out.read_text())))) == 2  # de-duplicated
