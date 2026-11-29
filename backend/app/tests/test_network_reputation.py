import sqlite3
import time
from fastapi.testclient import TestClient
import pytest

from app.api.security import network_reputation_limiter, rate_limiter
from app.intelligence.threat_feeds import threat_store
from app.services.network_reputation import (
    NetworkReputationService,
    network_reputation_service,
    normalize_domain,
)
from main import app


@pytest.fixture(autouse=True)
def clean_reputation_cache(tmp_path, monkeypatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    network_reputation_service.clear_cache()
    rate_limiter.reset()
    network_reputation_limiter.reset()
    yield
    network_reputation_service.clear_cache()
    rate_limiter.reset()
    network_reputation_limiter.reset()


def test_normalize_domain_handles_idn_and_invalid_inputs():
    assert normalize_domain("  EXAMPLE.COM. ") == "example.com"
    assert normalize_domain("münchen.de") == "xn--mnchen-3ya.de"
    assert normalize_domain("https://user@SUB.Example.COM:8443/path") == "sub.example.com"
    assert normalize_domain("192.168.1.1") == "192.168.1.1"
    assert normalize_domain("") is None
    assert normalize_domain("-bad.com") is None
    assert normalize_domain("a" * 64 + ".com") is None


def test_batch_reputation_api_requires_auth():
    with TestClient(app) as client:
        res = client.post("/api/network/reputation/batch", json={"domains": ["example.com"]})
        assert res.status_code == 401


def test_batch_reputation_api_verdicts_and_subdomain_boundaries():
    threat_store.ensure_initialized()
    threat_store.add_malicious_url("http://evil-phish.example.org/login", threat_type="phishing", source="TestFeed")

    with TestClient(app) as client:
        res = client.post(
            "/api/network/reputation/batch",
            headers={"X-API-Key": "test-api-key"},
            json={
                "domains": [
                    "google.com",
                    "sub.evil-phish.example.org",
                    "notevil-phish.example.org",
                    "unseen-domain-check.test",
                ],
                "client_version": "1.0.5",
            },
        )
        assert res.status_code == 200
        body = res.json()
        assert body["degraded"] is False
        assert "last_synced" in body["feed_freshness"]

        by_domain = {item["domain"]: item for item in body["results"]}
        assert by_domain["google.com"]["verdict"] == "safe"
        assert by_domain["sub.evil-phish.example.org"]["verdict"] == "malicious"
        assert by_domain["sub.evil-phish.example.org"]["matched_domain"] == "evil-phish.example.org"
        assert by_domain["notevil-phish.example.org"]["verdict"] == "unknown"
        assert by_domain["unseen-domain-check.test"]["verdict"] == "unknown"


def test_batch_reputation_api_rejects_empty_and_oversized_batches():
    with TestClient(app) as client:
        empty_res = client.post(
            "/api/network/reputation/batch",
            headers={"X-API-Key": "test-api-key"},
            json={"domains": []},
        )
        assert empty_res.status_code == 422

        oversized_res = client.post(
            "/api/network/reputation/batch",
            headers={"X-API-Key": "test-api-key"},
            json={"domains": [f"d{i}.example.com" for i in range(101)]},
        )
        assert oversized_res.status_code == 422


def test_batch_reputation_api_unavailable_db_never_marks_safe(monkeypatch):
    def broken_conn():
        raise sqlite3.OperationalError("db unavailable")

    monkeypatch.setattr(threat_store, "get_statistics", broken_conn)
    with TestClient(app) as client:
        res = client.post(
            "/api/network/reputation/batch",
            headers={"X-API-Key": "test-api-key"},
            json={"domains": ["google.com", "unknown.example"]},
        )
        assert res.status_code == 200
        body = res.json()
        assert body["degraded"] is True
        assert all(item["verdict"] == "unavailable" for item in body["results"])


def test_batch_reputation_cache_expiry_and_rate_limiting():
    svc = NetworkReputationService(max_cache_entries=128)
    now = time.monotonic()
    from app.models.network_reputation import DomainReputationItem

    item = DomainReputationItem(
        domain="cached.example.com",
        verdict="unknown",
        risk_score=0.0,
        cache_ttl_seconds=1,
        source="test",
    )
    svc._put_cached("cached.example.com", item, now)
    assert svc._get_cached("cached.example.com", now + 0.5) is not None
    assert svc._get_cached("cached.example.com", now + 1.5) is None

    with TestClient(app) as client:
        for _ in range(30):
            r = client.post(
                "/api/network/reputation/batch",
                headers={"X-API-Key": "test-api-key", "X-Forwarded-For": "198.51.100.99"},
                json={"domains": ["google.com"]},
            )
            assert r.status_code == 200
        blocked = client.post(
            "/api/network/reputation/batch",
            headers={"X-API-Key": "test-api-key", "X-Forwarded-For": "198.51.100.99"},
            json={"domains": ["google.com"]},
        )
        assert blocked.status_code == 429


def test_batch_reputation_api_latency_p95_under_500ms():
    with TestClient(app) as client:
        latencies_ms = []
        for _ in range(25):
            t0 = time.perf_counter()
            r = client.post(
                "/api/network/reputation/batch",
                headers={"X-API-Key": "test-api-key"},
                json={"domains": ["google.com", "example.com"]},
            )
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
            assert r.status_code == 200
        latencies_ms.sort()
        p95 = latencies_ms[int(len(latencies_ms) * 0.95) - 1]
        assert p95 < 500.0, f"Expected p95 < 500ms, got {p95:.2f}ms"

