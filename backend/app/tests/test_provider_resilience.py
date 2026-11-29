"""Tests for provider resilience, 429 Retry-After, backoff, dedup, cache, circuit breaker, and partial scan behavior."""

import asyncio
import os
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from main import app
from app.api.security import network_reputation_limiter, rate_limiter
from app.engines.pipeline import UnifiedScanPipeline
from app.engines.url_engine import gsb_resilience
from app.intelligence.provider_resilience import (
    ProviderCallResult,
    ResilientProviderClient,
    parse_retry_after,
)
from app.models.scan_input import ScanInput


def test_parse_retry_after():
    assert parse_retry_after("12", default=2.0) == 12.0
    assert parse_retry_after("999", default=2.0, max_wait=60.0) == 60.0
    assert parse_retry_after(None, default=3.0) == 3.0


@pytest.mark.asyncio
async def test_retry_after_and_exponential_backoff():
    sleeps: list[float] = []

    async def fake_sleep(s: float) -> None:
        sleeps.append(s)

    client = ResilientProviderClient(
        "TEST",
        max_retries=2,
        base_backoff_seconds=0.5,
        max_backoff_seconds=10.0,
        circuit_failure_threshold=5,
        sleep_fn=fake_sleep,
        jitter_fn=lambda a, b: 0.0,
    )

    calls = 0

    async def fn() -> ProviderCallResult:
        nonlocal calls
        calls += 1
        if calls == 1:
            return ProviderCallResult(ok=False, data={}, status_code=429, error="429", retry_after_seconds=3)
        if calls == 2:
            return ProviderCallResult(ok=False, data={}, status_code=503, error="503")
        return ProviderCallResult(ok=True, data={"ok": True}, status_code=200)

    res = await client.execute("key-1", fn)
    assert res.ok is True
    assert calls == 3
    # Attempt 0 respected Retry-After=3s; attempt 1 used exp backoff 0.5 * 2^1 = 1.0s
    assert sleeps == [3.0, 1.0]


@pytest.mark.asyncio
async def test_no_retry_on_permanent_4xx():
    calls = 0
    client = ResilientProviderClient("TEST", max_retries=2)

    async def fn() -> ProviderCallResult:
        nonlocal calls
        calls += 1
        return ProviderCallResult(ok=False, data={}, status_code=400, error="BAD_REQUEST")

    res = await client.execute("bad-key", fn)
    assert res.ok is False
    assert res.status_code == 400
    assert calls == 1


@pytest.mark.asyncio
async def test_cache_hit_and_inflight_dedup():
    calls = 0
    client = ResilientProviderClient("TEST", cache_ttl_seconds=60.0)

    async def fn() -> ProviderCallResult:
        nonlocal calls
        calls += 1
        await asyncio.sleep(0.02)
        return ProviderCallResult(ok=True, data={"score": 0.1}, status_code=200)

    # 5 concurrent identical requests -> only 1 upstream call
    results = await asyncio.gather(*(client.execute("same-url", fn) for _ in range(5)))
    assert calls == 1
    assert all(r.ok for r in results)
    assert sum(1 for r in results if r.deduplicated) == 4

    # Subsequent call -> cache hit
    cached = await client.execute("same-url", fn)
    assert cached.from_cache is True
    assert calls == 1


@pytest.mark.asyncio
async def test_circuit_breaker_opens_on_repeated_429():
    now = [100.0]
    calls = 0

    async def fake_sleep(_: float) -> None:
        return None

    client = ResilientProviderClient(
        "TEST",
        max_retries=0,
        circuit_failure_threshold=2,
        circuit_cooldown_seconds=30.0,
        sleep_fn=fake_sleep,
        clock_fn=lambda: now[0],
    )

    async def fn() -> ProviderCallResult:
        nonlocal calls
        calls += 1
        return ProviderCallResult(ok=False, data={}, status_code=429, error="429")

    await client.execute("k1", fn)
    await client.execute("k2", fn)
    assert calls == 2
    assert client.circuit_remaining_seconds() == 30

    # Circuit open -> fails fast without calling fn
    fast_fail = await client.execute("k3", fn)
    assert fast_fail.ok is False
    assert fast_fail.error == "TEST_CIRCUIT_OPEN"
    assert calls == 2

    # Explicit Retry-After >= 5s opens cooldown immediately on first 429
    client.reset()
    calls = 0

    async def fn_retry_after() -> ProviderCallResult:
        nonlocal calls
        calls += 1
        return ProviderCallResult(ok=False, data={}, status_code=429, error="429", retry_after_seconds=20)

    await client.execute("k4", fn_retry_after)
    assert client.circuit_remaining_seconds() == 20
    fast_fail2 = await client.execute("k5", fn_retry_after)
    assert fast_fail2.error == "TEST_CIRCUIT_OPEN"
    assert calls == 1


@pytest.mark.asyncio
async def test_pipeline_runs_other_engines_when_gsb_rate_limited(monkeypatch):
    gsb_resilience.reset()
    monkeypatch.setattr("app.config.config.settings.GOOGLE_SAFE_BROWSING_API_KEY", "fake-gsb-key")

    mock_resp = MagicMock()
    mock_resp.status_code = 429
    mock_resp.headers = {"Retry-After": "120"}

    mock_client = AsyncMock()
    mock_client.__aenter__.return_value = mock_client
    mock_client.__aexit__.return_value = False
    mock_client.post.return_value = mock_resp

    with patch("app.engines.url_engine.httpx.AsyncClient", return_value=mock_client):
        pipeline = UnifiedScanPipeline()
        results = await pipeline.run(
            ScanInput(url="http://secure-login-verify.tk/auth", text="Urgent verify your account now")
        )

    by_name = {r.engine_name: r for r in results}
    assert by_name["url_engine"].status == "partial"
    assert "GSB_API_ERROR_429" in (by_name["url_engine"].error_message or "")
    # URL engine still scored suspicious lexical heuristics (not marked 0/safe)
    assert by_name["url_engine"].risk_score > 0
    # Independent NLP engine still succeeded
    assert by_name["nlp_engine"].status == "success"


def test_network_reputation_rate_limit_does_not_starve_scan(monkeypatch):
    monkeypatch.setenv("API_KEY", "test-api-key")
    rate_limiter.reset()
    network_reputation_limiter.reset()

    with TestClient(app) as client:
        headers = {"X-API-Key": "test-api-key", "X-Forwarded-For": "198.51.100.77"}
        # Exhaust /api/network/reputation/batch (30 req)
        for _ in range(30):
            r = client.post("/api/network/reputation/batch", headers=headers, json={"domains": ["google.com"]})
            assert r.status_code == 200
        blocked = client.post("/api/network/reputation/batch", headers=headers, json={"domains": ["google.com"]})
        assert blocked.status_code == 429

        # /api/scan must still succeed (isolated bucket)
        scan_res = client.post("/api/scan", headers=headers, json={"text": "Hello team, meeting at 3pm."})
        assert scan_res.status_code == 200
