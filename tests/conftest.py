import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))


@pytest.fixture(autouse=True)
def _fake_keys(monkeypatch):
    """Never hit real APIs in tests: provide dummy keys, block real HTTP."""
    for k in ("VT_API_KEY", "SHODAN_API_KEY", "ABUSEIPDB_API_KEY"):
        monkeypatch.setenv(k, "test-key")

    import requests

    def _blocked(*a, **kw):
        raise AssertionError("Real HTTP request attempted in tests")

    monkeypatch.setattr(requests, "get", _blocked)
