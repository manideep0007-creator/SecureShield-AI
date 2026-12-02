"""
Provider resilience utilities for external threat intelligence APIs.

Provides:
- Per-provider TTL caching (never caches transient or permanent errors)
- In-flight request deduplication for identical keys
- Per-provider concurrency limits (asyncio.Semaphore)
- Retry-After header parsing + exponential backoff with jitter
- Circuit breaker on repeated 429 / 5xx failures
- No retries on permanently invalid 4xx requests (400, 401, 403, 404, 422)
"""

from __future__ import annotations

import asyncio
import email.utils
import random
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

from cachetools import TTLCache


NON_RETRYABLE_STATUS_CODES = frozenset({400, 401, 403, 404, 422})


def parse_retry_after(header_value: str | None, default: float = 1.0, max_wait: float = 120.0) -> float:
    """Parse an HTTP Retry-After header (seconds or HTTP-date) into bounded seconds."""
    if not header_value:
        return default
    raw = header_value.strip()
    if not raw:
        return default
    try:
        seconds = float(raw)
        return max(0.0, min(seconds, max_wait))
    except ValueError:
        pass
    try:
        dt = email.utils.parsedate_to_datetime(raw)
        delta = dt.timestamp() - time.time()
        return max(0.0, min(delta, max_wait))
    except Exception:
        return default


@dataclass
class ProviderCallResult:
    ok: bool
    data: dict[str, Any] = field(default_factory=dict)
    status_code: int | None = None
    error: str | None = None
    retry_after_seconds: int | None = None
    from_cache: bool = False
    deduplicated: bool = False


class ResilientProviderClient:
    """Coordinates caching, deduplication, concurrency, backoff, and circuit breaking."""

    def __init__(
        self,
        name: str,
        *,
        cache_maxsize: int = 1000,
        cache_ttl_seconds: float = 600.0,
        max_concurrency: int = 4,
        max_retries: int = 2,
        base_backoff_seconds: float = 0.5,
        max_backoff_seconds: float = 8.0,
        circuit_failure_threshold: int = 3,
        circuit_cooldown_seconds: float = 30.0,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
        jitter_fn: Callable[[float, float], float] = random.uniform,
        clock_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        self.name = name
        self._cache: TTLCache = TTLCache(maxsize=cache_maxsize, ttl=cache_ttl_seconds)
        self._max_concurrency = max(1, max_concurrency)
        self._max_retries = max(0, max_retries)
        self._base_backoff = max(0.01, base_backoff_seconds)
        self._max_backoff = max(self._base_backoff, max_backoff_seconds)
        self._failure_threshold = max(1, circuit_failure_threshold)
        self._circuit_cooldown = max(1.0, circuit_cooldown_seconds)
        self._sleep = sleep_fn
        self._jitter = jitter_fn
        self._clock = clock_fn

        self._inflight: dict[str, asyncio.Future] = {}
        self._semaphore_loop: asyncio.AbstractEventLoop | None = None
        self._semaphore: asyncio.Semaphore | None = None

        self._consecutive_failures = 0
        self._circuit_open_until: float = 0.0

    def _get_semaphore(self) -> asyncio.Semaphore:
        loop = asyncio.get_running_loop()
        if self._semaphore is None or self._semaphore_loop is not loop:
            self._semaphore = asyncio.Semaphore(self._max_concurrency)
            self._semaphore_loop = loop
        return self._semaphore

    def reset(self) -> None:
        self._cache.clear()
        self._inflight.clear()
        self._consecutive_failures = 0
        self._circuit_open_until = 0.0

    def circuit_remaining_seconds(self) -> int:
        now = self._clock()
        if now < self._circuit_open_until:
            return max(1, int(self._circuit_open_until - now + 0.999))
        return 0

    def _record_success(self) -> None:
        self._consecutive_failures = 0
        self._circuit_open_until = 0.0

    def _record_retryable_failure(self, retry_after: float | None = None) -> None:
        self._consecutive_failures += 1
        if retry_after and retry_after >= 5.0:
            self._circuit_open_until = max(self._circuit_open_until, self._clock() + retry_after)
        if self._consecutive_failures >= self._failure_threshold:
            cooldown = max(self._circuit_cooldown, retry_after or 0.0)
            self._circuit_open_until = max(self._circuit_open_until, self._clock() + cooldown)

    async def execute(
        self,
        cache_key: str,
        fn: Callable[[], Awaitable[ProviderCallResult]],
    ) -> ProviderCallResult:
        if cache_key in self._cache:
            cached: ProviderCallResult = self._cache[cache_key]
            return ProviderCallResult(
                ok=cached.ok,
                data=dict(cached.data),
                status_code=cached.status_code,
                error=cached.error,
                retry_after_seconds=cached.retry_after_seconds,
                from_cache=True,
                deduplicated=False,
            )

        remaining = self.circuit_remaining_seconds()
        if remaining > 0:
            return ProviderCallResult(
                ok=False,
                data={},
                status_code=429,
                error=f"{self.name}_CIRCUIT_OPEN",
                retry_after_seconds=remaining,
            )

        existing = self._inflight.get(cache_key)
        if existing is not None:
            shared: ProviderCallResult = await existing
            return ProviderCallResult(
                ok=shared.ok,
                data=dict(shared.data),
                status_code=shared.status_code,
                error=shared.error,
                retry_after_seconds=shared.retry_after_seconds,
                from_cache=shared.from_cache,
                deduplicated=True,
            )

        loop = asyncio.get_running_loop()
        future: asyncio.Future = loop.create_future()
        self._inflight[cache_key] = future

        try:
            result = await self._execute_with_retries(cache_key, fn)
            if not future.done():
                future.set_result(result)
            return result
        except asyncio.CancelledError:
            if not future.done():
                future.cancel()
            raise
        except Exception as exc:
            err_result = ProviderCallResult(ok=False, data={}, error=str(exc))
            if not future.done():
                future.set_result(err_result)
            return err_result
        finally:
            self._inflight.pop(cache_key, None)

    async def _execute_with_retries(
        self,
        cache_key: str,
        fn: Callable[[], Awaitable[ProviderCallResult]],
    ) -> ProviderCallResult:
        sem = self._get_semaphore()
        last_result: ProviderCallResult | None = None

        for attempt in range(self._max_retries + 1):
            remaining = self.circuit_remaining_seconds()
            if remaining > 0:
                return ProviderCallResult(
                    ok=False,
                    data={},
                    status_code=429,
                    error=f"{self.name}_CIRCUIT_OPEN",
                    retry_after_seconds=remaining,
                )

            async with sem:
                res = await fn()

            if res.ok:
                self._record_success()
                self._cache[cache_key] = res
                return res

            last_result = res

            # Never retry permanently invalid 4xx responses
            if res.status_code in NON_RETRYABLE_STATUS_CODES:
                return res

            is_retryable = res.status_code == 429 or (res.status_code is not None and res.status_code >= 500) or res.status_code is None
            if not is_retryable:
                return res

            self._record_retryable_failure(
                retry_after=float(res.retry_after_seconds) if res.retry_after_seconds else None
            )

            if attempt < self._max_retries:
                exp_delay = min(self._max_backoff, self._base_backoff * (2 ** attempt))
                jitter = self._jitter(0.0, exp_delay * 0.25)
                wait_s = max(float(res.retry_after_seconds or 0), exp_delay + jitter)
                # Cap inline retry wait so API responses stay bounded; circuit breaker covers longer cooldowns
                if wait_s > self._max_backoff:
                    return res
                await self._sleep(wait_s)

        return last_result or ProviderCallResult(ok=False, data={}, error=f"{self.name}_FAILED")
