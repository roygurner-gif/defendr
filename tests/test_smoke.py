import stat

import pytest
from fastapi.testclient import TestClient

from defendr import __version__
from defendr.cli import build_parser, main
from defendr import siem


@pytest.fixture(autouse=True)
def isolated_key(tmp_path, monkeypatch):
    """Keep tests out of ~/.defendr and reset the cached key each test."""
    monkeypatch.setenv("DEFENDR_HOME", str(tmp_path))
    monkeypatch.delenv("DEFENDR_API_KEY", raising=False)
    monkeypatch.setattr(siem, "_api_key", None)
    return tmp_path


def test_version_command(capsys):
    assert main(["version"]) == 0
    assert __version__ in capsys.readouterr().out


def test_no_command_prints_help():
    assert main([]) == 1


def test_parser_subcommands():
    p = build_parser()
    a = p.parse_args(["siem", "--port", "9000"])
    assert a.command == "siem" and a.port == 9000
    b = p.parse_args(["redteam", "--target", "10.0.0.5", "--continuous", "--key", "k"])
    assert b.command == "redteam" and b.target == "10.0.0.5" and b.continuous and b.key == "k"


def test_health_is_open():
    # No context manager: startup hook (the macOS log collector) does not run.
    client = TestClient(siem.app)
    assert client.get("/health").json()["status"] == "operational"


def test_log_rejects_missing_or_wrong_key():
    client = TestClient(siem.app)
    assert client.post("/log", json={"message": "x"}).status_code == 401
    assert client.post("/log", json={"message": "x"},
                       headers={"X-API-Key": "wrong"}).status_code == 401


def test_log_accepts_key_header_and_bearer():
    client = TestClient(siem.app)
    key = siem.get_api_key()
    r = client.post("/log", json={"message": "user root ran sudo", "source": "test"},
                    headers={"X-API-Key": key})
    assert r.status_code == 200 and r.json() == {"status": "ingested"}
    events = client.get("/api/events").json()["events"]
    assert events[0]["severity"] == "CRITICAL" and events[0]["mitre"] == "T1548"
    r = client.post("/log", json={"message": "hello"},
                    headers={"Authorization": f"Bearer {key}"})
    assert r.status_code == 200


def test_key_generated_persisted_and_private(isolated_key, monkeypatch, capsys):
    assert main(["key"]) == 0
    key = capsys.readouterr().out.strip()
    path = isolated_key / "api_key"
    assert path.read_text().strip() == key
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    monkeypatch.setattr(siem, "_api_key", None)  # simulate restart
    assert siem.get_api_key() == key


def test_env_key_overrides_file(monkeypatch):
    monkeypatch.setenv("DEFENDR_API_KEY", "from-env")
    assert siem.get_api_key() == "from-env"
