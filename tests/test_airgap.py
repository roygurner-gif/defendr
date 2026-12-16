"""Air-gap guarantees: no outbound URLs in the code, no external assets on the
dashboard, and in offline mode the model endpoint must be local."""
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from defendr import siem

PKG = Path(siem.__file__).resolve().parent
URL = re.compile(r"""https?://([^/:"'\s)]+)""")
# Hosts allowed to appear in source: local, the red-team target (a LAN host
# given at runtime), and evil.com, which only appears inside attack payload text.
ALLOWED = {"localhost", "127.0.0.1", "{target}", "{self.target}", "{args.target}",
           "target", "evil.com"}


def test_no_outbound_urls_in_package():
    found = {(p.name, h) for p in PKG.glob("*.py")
             for h in URL.findall(p.read_text()) if h not in ALLOWED}
    assert not found, f"outbound URL hosts in defendr source: {sorted(found)}"


def test_dashboard_loads_nothing_external():
    r = TestClient(siem.app).get("/")
    assert r.status_code == 200
    assert not re.search(r"""(src|href)=["']https?://""", r.text)
    csp = r.headers["content-security-policy"]
    assert "default-src 'self'" in csp and "connect-src 'self'" in csp


def test_health_reports_offline():
    assert TestClient(siem.app).get("/health").json()["offline"] is True


@pytest.mark.parametrize("url,local", [
    ("http://localhost:11434/api/generate", True),
    ("http://127.0.0.1:11434/api/generate", True),
    ("http://10.0.0.10:11434/api/generate", True),
    ("http://192.168.1.5:8003/v1", True),
    ("http://[::1]:11434/", True),
    ("http://8.8.8.8/api/generate", False),
    ("http://no-such-host.invalid/", False),
    ("not a url", False),
])
def test_is_local_endpoint(url, local):
    assert siem.is_local_endpoint(url) is local


@pytest.mark.parametrize("offline,url,allowed", [
    (True, "http://127.0.0.1:11434/api/generate", True),
    (True, "http://8.8.8.8/api/generate", False),
    (False, "http://8.8.8.8/api/generate", True),
])
def test_llm_allowed(monkeypatch, offline, url, allowed):
    monkeypatch.setattr(siem, "OFFLINE", offline)
    monkeypatch.setattr(siem, "LLM_URL", url)
    monkeypatch.setattr(siem, "_llm_allowed", None)
    assert siem.llm_allowed() is allowed


def test_public_llm_is_never_called_offline(monkeypatch):
    import asyncio
    monkeypatch.setattr(siem, "OFFLINE", True)
    monkeypatch.setattr(siem, "LLM_URL", "http://8.8.8.8/api/generate")
    monkeypatch.setattr(siem, "_llm_allowed", None)

    class Boom:
        def __init__(self, *a, **k):
            pytest.fail("httpx client created for a public LLM in offline mode")
    monkeypatch.setattr(siem.httpx, "AsyncClient", Boom)
    assert asyncio.run(siem.analyze_with_ai("Failed password for root")) is None


def test_no_cors_so_other_sites_cannot_read_events():
    c = TestClient(siem.app)
    for path in ("/api/events", "/api/alerts", "/api/stats"):
        r = c.get(path, headers={"Origin": "https://evil.example"})
        assert "access-control-allow-origin" not in r.headers
    pre = c.options("/api/events", headers={"Origin": "https://evil.example",
                                            "Access-Control-Request-Method": "GET"})
    assert "access-control-allow-origin" not in pre.headers
