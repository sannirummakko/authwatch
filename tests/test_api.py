from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.api import main as api_main
from app.api.main import create_app

SAMPLE = Path(__file__).resolve().parents[1] / "sample_logs" / "auth_sample.log"


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.delenv("AUTHWATCH_API_KEY", raising=False)
    return TestClient(create_app(f"sqlite:///{tmp_path / 'api.db'}"))


def upload(client, content: bytes | None = None, name="auth_sample.log", year=2026, **kw):
    data = SAMPLE.read_bytes() if content is None else content
    return client.post(
        "/api/ingest", params={"year": year}, files={"file": (name, data, "text/plain")}, **kw
    )


def test_health(client):
    body = client.get("/api/health").json()
    assert body["status"] == "ok"


def test_empty_database_returns_empty_results(client):
    assert client.get("/api/alerts").json()["total"] == 0
    assert client.get("/api/events").json()["items"] == []
    stats = client.get("/api/stats").json()
    assert stats["total_events"] == 0 and stats["top_source_ips"] == []


def test_ingest_then_query_alerts(client):
    r = upload(client)
    assert r.status_code == 200
    assert r.json()["events_parsed"] > 0 and r.json()["alerts_total"] == 4

    page = client.get("/api/alerts").json()
    assert page["total"] == 4
    assert page["items"][0]["severity"] == "critical"
    assert page["items"][0]["source_ip"] == "192.0.2.77"


def test_alert_filters(client):
    upload(client)
    high = client.get("/api/alerts", params={"min_severity": "high"}).json()
    assert {a["severity"] for a in high["items"]} == {"critical", "high"}

    spray = client.get("/api/alerts", params={"rule": "ssh_password_spray"}).json()
    assert [a["source_ip"] for a in spray["items"]] == ["198.51.100.23"]

    by_ip = client.get("/api/alerts", params={"ip": "203.0.113.50"}).json()
    assert by_ip["total"] == 1


def test_event_filters_and_pagination(client):
    upload(client)
    everything = client.get("/api/events", params={"limit": 2}).json()
    assert len(everything["items"]) == 2
    assert everything["total"] > 2

    page2 = client.get("/api/events", params={"limit": 2, "offset": 2}).json()
    assert page2["total"] == everything["total"]
    assert {e["id"] for e in page2["items"]}.isdisjoint({e["id"] for e in everything["items"]})

    by_ip = client.get("/api/events", params={"ip": "192.0.2.77"}).json()
    assert by_ip["total"] == 7  # 6 failures + 1 accepted login
    assert {e["username"] for e in by_ip["items"]} == {"deploy"}

    failed = client.get("/api/events", params={"event_type": "failed_login", "username": "root"}).json()
    assert failed["total"] > 0 and all(e["username"] == "root" for e in failed["items"])


def test_event_time_range_filter(client):
    upload(client)
    r = client.get(
        "/api/events",
        params={"since": "2026-12-19T06:00:00", "until": "2026-12-19T07:00:00"},
    ).json()
    assert r["total"] > 0
    assert all("2026-12-19T06" in e["timestamp"] for e in r["items"])


def test_stats(client):
    upload(client)
    stats = client.get("/api/stats").json()
    assert stats["total_alerts"] == 4
    assert stats["alerts_by_severity"]["critical"] == 1
    assert stats["top_source_ips"][0]["ip"] == "203.0.113.50"
    assert stats["events_by_type"]["failed_login"] > 0
    assert stats["failures_per_hour"]


def test_reingest_is_idempotent(client):
    first = upload(client).json()
    upload(client)
    assert client.get("/api/events", params={"limit": 1}).json()["total"] == first["events_parsed"]
    assert client.get("/api/alerts").json()["total"] == first["alerts_total"]


@pytest.mark.parametrize(
    "params",
    [
        {"event_type": "nonsense"},
        {"limit": 0},
        {"limit": 501},
        {"offset": -1},
        {"since": "not-a-date"},
    ],
)
def test_invalid_event_query_parameters_are_rejected(client, params):
    assert client.get("/api/events", params=params).status_code == 422


def test_invalid_severity_is_rejected(client):
    assert client.get("/api/alerts", params={"min_severity": "extreme"}).status_code == 422


def test_ingest_rejects_invalid_year(client):
    assert upload(client, year=1900).status_code == 422


def test_ingest_rejects_oversized_upload(client, monkeypatch):
    monkeypatch.setattr(api_main, "MAX_UPLOAD_BYTES", 100)
    assert upload(client).status_code == 413


def test_ingest_requires_file(client):
    assert client.post("/api/ingest").status_code == 422


def test_upload_filename_is_sanitised(client):
    r = upload(client, name="../../etc/passwd")
    assert r.json()["source"] == "passwd"


def test_api_key_protects_ingest_when_configured(client, monkeypatch):
    monkeypatch.setenv("AUTHWATCH_API_KEY", "s3cret")
    assert upload(client).status_code == 401
    assert upload(client, headers={"X-API-Key": "wrong"}).status_code == 401
    assert upload(client, headers={"X-API-Key": "s3cret"}).status_code == 200
    # Reads stay open (documented limitation).
    assert client.get("/api/alerts").status_code == 200
