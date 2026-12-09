import base64

import pytest
import requests

from beepr.modules import abuseipdb, http_client, shodan_client, virustotal
from beepr.modules.input_validator import classify_indicator


class FakeResp:
    def __init__(self, status, payload=None, text=""):
        self.status_code = status
        self._payload = payload
        self.text = text

    def json(self):
        if self._payload is None:
            raise ValueError("no json")
        return self._payload


def capture(monkeypatch, resp):
    calls = []

    def fake_get(url, **kw):
        calls.append((url, kw))
        return resp

    monkeypatch.setattr(requests, "get", fake_get)
    return calls


@pytest.mark.parametrize("value,expected", [
    ("8.8.8.8", "ip"), ("2001:4860:4860::8888", "ip"), ("example.com", "domain"),
    ("https://evil.example/x?y=1", "url"), ("d41d8cd98f00b204e9800998ecf8427e", "md5"),
    ("a" * 40, "sha1"), ("b" * 64, "sha256"), ("not an ioc", "unknown"), ("", "unknown"),
])
def test_classify(value, expected):
    assert classify_indicator(value) == expected


def test_vt_url_lookup_uses_base64_id(monkeypatch):
    calls = capture(monkeypatch, FakeResp(200, {"data": {}}))
    virustotal.lookup_indicator("http://x.test/a", "url")
    expected = base64.urlsafe_b64encode(b"http://x.test/a").decode().rstrip("=")
    assert calls[0][0].endswith(f"/urls/{expected}")
    assert calls[0][1]["headers"]["x-apikey"] == "test-key"


def test_vt_missing_key(monkeypatch):
    monkeypatch.delenv("VT_API_KEY")
    with pytest.raises(http_client.MissingAPIKey):
        virustotal.lookup_indicator("8.8.8.8", "ip")


def test_vt_extract():
    raw = {"data": {"attributes": {
        "last_analysis_stats": {"malicious": 3, "suspicious": 1, "harmless": 60, "undetected": 20},
        "last_analysis_date": 1700000000,
        "last_analysis_results": {"EngA": {"category": "malicious"}, "EngB": {"category": "harmless"}},
        "as_owner": "ACME",
    }}}
    d = virustotal.extract_virustotal_data(raw)
    assert d["malicious"] == 3 and d["total_engines"] == 84
    assert d["flagged_by"] == ["EngA"]
    assert d["last_analysis_date"].startswith("2023-11-14")


@pytest.mark.parametrize("status,exc", [
    (404, http_client.NotFound), (429, http_client.RateLimited),
    (401, http_client.AuthError), (400, http_client.ProviderError),
])
def test_http_error_mapping(monkeypatch, status, exc):
    capture(monkeypatch, FakeResp(status, text="nope"))
    with pytest.raises(exc):
        http_client.get_json("https://x.test", provider="X", retries=0)


def test_http_retries_server_errors(monkeypatch):
    seq = [FakeResp(503), FakeResp(200, {"ok": True})]
    monkeypatch.setattr(requests, "get", lambda url, **kw: seq.pop(0))
    monkeypatch.setattr(http_client.time, "sleep", lambda s: None)
    assert http_client.get_json("https://x.test", retries=1) == {"ok": True}


def test_http_timeout(monkeypatch):
    def boom(url, **kw):
        raise requests.Timeout()
    monkeypatch.setattr(requests, "get", boom)
    with pytest.raises(http_client.ProviderError, match="timed out"):
        http_client.get_json("https://x.test", retries=0)


def test_abuseipdb(monkeypatch):
    calls = capture(monkeypatch, FakeResp(200, {"data": {
        "abuseConfidenceScore": 87, "totalReports": 42, "numDistinctUsers": 9,
        "isTor": False, "usageType": "Data Center/Web Hosting/Transit", "countryCode": "NL",
    }}))
    d = abuseipdb.extract_abuseipdb_data(abuseipdb.lookup_ip("1.2.3.4"))
    assert calls[0][1]["params"]["ipAddress"] == "1.2.3.4"
    assert calls[0][1]["headers"]["Key"] == "test-key"
    assert d["abuse_confidence"] == 87 and d["distinct_reporters"] == 9
    assert d["is_tor"] is False


def test_shodan(monkeypatch):
    capture(monkeypatch, FakeResp(200, {
        "ip_str": "1.2.3.4", "ports": [443, 3389, 22], "vulns": ["CVE-2019-0708"],
        "org": "ACME", "country_name": "Netherlands", "tags": ["cloud"],
        "data": [{"port": 3389, "transport": "tcp", "product": "RDP"}],
    }))
    d = shodan_client.extract_shodan_data(shodan_client.lookup_ip("1.2.3.4"))
    assert d["ports"] == [22, 443, 3389]
    assert d["notable_ports"] == {3389: "RDP"}
    assert d["vulns"] == ["CVE-2019-0708"]
