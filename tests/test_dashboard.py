"""Dashboard tests: pure UI helpers + headless Streamlit AppTest runs."""

from pathlib import Path

import pytest

from beepr.modules import enrichment
from beepr.modules.input_validator import parse_indicator_list
from beepr.ui import components as ui

APP = str(Path(__file__).resolve().parents[1] / "src" / "beepr" / "dashboard.py")


@pytest.fixture
def fake_providers(monkeypatch):
    def vt(v, t):
        if v == "8.8.8.8":
            return {"malicious": 0, "suspicious": 0, "total_engines": 90}
        return {"malicious": 12, "suspicious": 0, "total_engines": 90}

    def abuse(v, t):
        return {"abuse_confidence": 0 if v == "8.8.8.8" else 95,
                "total_reports": 3, "distinct_reporters": 2}

    def shodan(v, t):
        return {"ports": [53, 3389], "notable_ports": {3389: "RDP"}, "org": "ACME",
                "country": "Netherlands", "latitude": 52.37, "longitude": 4.89}

    def dns(v, t):
        return {"ptr": ["host.example"]} if t == "ip" else {"resolved_ips": ["1.2.3.4"]}

    def whois(v, t):
        return {"registrar": "R", "age_days": 4, "creation_date": "2026-12-05"}

    fakes = {"virustotal": vt, "abuseipdb": abuse, "shodan": shodan, "whois": whois, "dns": dns}
    monkeypatch.setattr(enrichment, "PROVIDERS",
                        {k: (fakes[k], types) for k, (_, types) in enrichment.PROVIDERS.items()})


# --- pure helpers ----------------------------------------------------------

def test_parse_indicator_list():
    assert parse_indicator_list("8.8.8.8\n# c\n\nexample.com\n8.8.8.8\n") == ["8.8.8.8", "example.com"]
    assert parse_indicator_list("note,indicator\nx,1.1.1.1\n", is_csv=True) == ["1.1.1.1"]
    assert parse_indicator_list("1.1.1.1,a\n2.2.2.2,b\n", is_csv=True) == ["1.1.1.1", "2.2.2.2"]
    assert parse_indicator_list("﻿value\n3.3.3.3\n", is_csv=True) == ["3.3.3.3"]


def test_components(fake_providers):
    bad = enrichment.investigate("1.2.3.4")
    good = enrichment.investigate("8.8.8.8")

    html = ui.hero(bad)
    assert 'aria-valuenow="' in html and "Critical risk" in html and "✕" in html
    assert "/ 20 cap" in ui.breakdown_rows(bad)
    assert ui.level_badge("Medium").count("!") == 1  # icon travels with colour

    assert list(ui.evidence_frame(bad)["Points"]) == sorted(ui.evidence_frame(bad)["Points"], key=lambda p: -abs(p))
    assert set(ui.sources_frame(bad)["Status"]) == {"● answered"}
    assert ui.geo_point(bad) == {"lat": 52.37, "lon": 4.89}
    assert ("Reverse DNS", "host.example") in ui.context_facts(bad)

    df = ui.results_frame([bad, good])
    assert list(df["Risk"]) == ["✕ Critical", "✓ Low"]
    assert ui.level_counts([bad, good]) == {"Critical": 1, "High": 0, "Medium": 0, "Low": 1}


# --- headless app ----------------------------------------------------------

def _app():
    from streamlit.testing.v1 import AppTest
    return AppTest.from_file(APP, default_timeout=30)


def test_app_initial_render():
    at = _app().run()
    assert not at.exception
    assert [c.label for c in at.sidebar.checkbox] == ["VirusTotal", "AbuseIPDB", "Shodan", "WHOIS", "DNS"]
    assert any("Enter an indicator" in i.value for i in at.info)


def test_app_single_investigation(fake_providers):
    at = _app().run()
    at.text_input[0].input("1.2.3.4")
    at.button[0].click().run()
    assert not at.exception, at.exception
    assert any("Critical risk" in m.value for m in at.markdown)
    assert at.session_state["current"].risk_level == "Critical"
    assert len(at.session_state["history"]) == 1


def test_app_rejects_invalid_indicator(fake_providers):
    at = _app().run()
    at.text_input[0].input("not an indicator")
    at.button[0].click().run()
    assert not at.exception
    assert at.error and "Not a recognised indicator" in at.error[0].value


def test_app_respects_disabled_sources(fake_providers):
    at = _app().run()
    at.sidebar.checkbox(key="src-virustotal").uncheck()
    at.text_input[0].input("1.2.3.4")
    at.button[0].click().run()
    inv = at.session_state["current"]
    assert inv.get("virustotal").status == "skipped"


def test_app_bulk(fake_providers):
    at = _app().run()
    paste = next(t for t in at.text_area if "paste" in t.label)
    paste.input("1.2.3.4\n8.8.8.8\nexample.com\ngarbage!!")
    at.run()
    run_btn = next(b for b in at.button if b.label == "Run bulk analysis")
    run_btn.click().run()
    assert not at.exception, at.exception
    bulk = at.session_state["bulk"]
    assert [i.indicator.value for i in bulk] == ["1.2.3.4", "8.8.8.8", "example.com"]
    assert len(at.session_state["history"]) == 3


def test_fmt_ts():
    assert ui.fmt_ts("2026-12-08T11:02:00+00:00") == "2026-12-08 11:02 UTC"
    assert ui.fmt_ts("2026-12-07T22:10:00.123456") == "2026-12-07 22:10 UTC"
    assert ui.fmt_ts("2026-12-09T08:15:00Z") == "2026-12-09 08:15 UTC"
    assert ui.fmt_ts(None) == "" and ui.fmt_ts("garbage") == "garbage"
