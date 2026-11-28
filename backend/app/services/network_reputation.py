from __future__ import annotations

from collections import OrderedDict
from datetime import datetime, timezone
import ipaddress
import logging
import re
import sqlite3
from threading import Lock
import time
import unicodedata
from typing import Any

from app.intelligence.threat_feeds import threat_store
from app.models.network_reputation import (
    BatchDomainReputationResponse,
    DomainReputationItem,
)

logger = logging.getLogger(__name__)

MAX_DOMAIN_LENGTH = 253
MAX_LABEL_LENGTH = 63
ASCII_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

MALICIOUS_CACHE_TTL_SECONDS = 6 * 3600
SAFE_CACHE_TTL_SECONDS = 3600
UNKNOWN_CACHE_TTL_SECONDS = 300
UNAVAILABLE_CACHE_TTL_SECONDS = 30


def normalize_domain(raw_host: str | None) -> str | None:
    """
    Normalize a raw hostname or domain into canonical lowercase ASCII Punycode.
    Matches Android DomainNormalizer rules and rejects malformed/overlong labels.
    """
    if not raw_host or not isinstance(raw_host, str):
        return None
    candidate = raw_host.strip()
    if not candidate:
        return None

    if "://" in candidate:
        candidate = candidate.split("://", 1)[1]
    if "@" in candidate:
        candidate = candidate.rsplit("@", 1)[-1]
    for sep in ("/", "?", "#"):
        if sep in candidate:
            candidate = candidate.split(sep, 1)[0]

    if candidate.startswith("["):
        end_idx = candidate.find("]")
        if end_idx <= 1:
            return None
        candidate = candidate[1:end_idx]
    elif candidate.count(":") == 1:
        candidate = candidate.split(":", 1)[0]

    candidate = candidate.strip().rstrip(".").lower()
    if not candidate:
        return None

    try:
        ip_obj = ipaddress.ip_address(candidate)
        return str(ip_obj)
    except ValueError:
        pass

    nfkc = unicodedata.normalize("NFKC", candidate).lower()
    try:
        ascii_host = nfkc.encode("idna").decode("ascii").rstrip(".").lower()
    except UnicodeError:
        return None

    if not ascii_host or len(ascii_host) > MAX_DOMAIN_LENGTH:
        return None

    labels = ascii_host.split(".")
    if any(not label or len(label) > MAX_LABEL_LENGTH or not ASCII_LABEL_RE.match(label) for label in labels):
        return None

    return ascii_host


def domain_hierarchy(normalized_domain: str) -> list[str]:
    """Return exact domain and parent domains on dot boundaries (excluding bare TLD)."""
    try:
        ipaddress.ip_address(normalized_domain)
        return [normalized_domain]
    except ValueError:
        pass

    labels = normalized_domain.split(".")
    if len(labels) <= 1:
        return [normalized_domain]
    return [".".join(labels[i:]) for i in range(len(labels) - 1)]


class NetworkReputationService:
    """
    High-performance batched domain reputation service backed by threat_store
    and a bounded in-memory LRU TTL cache. Never runs the 7-engine scan pipeline.
    """

    def __init__(self, max_cache_entries: int = 10_000) -> None:
        self._max_cache_entries = max(128, max_cache_entries)
        self._cache: OrderedDict[str, tuple[float, DomainReputationItem]] = OrderedDict()
        self._lock = Lock()

    def clear_cache(self) -> None:
        with self._lock:
            self._cache.clear()

    def _get_cached(self, domain: str, now: float) -> DomainReputationItem | None:
        with self._lock:
            entry = self._cache.get(domain)
            if entry is None:
                return None
            expires_at, item = entry
            if now >= expires_at:
                self._cache.pop(domain, None)
                return None
            self._cache.move_to_end(domain)
            return item

    def _put_cached(self, domain: str, item: DomainReputationItem, now: float) -> None:
        if item.verdict == "unavailable" or item.cache_ttl_seconds <= 0:
            return
        with self._lock:
            self._cache[domain] = (now + item.cache_ttl_seconds, item)
            self._cache.move_to_end(domain)
            while len(self._cache) > self._max_cache_entries:
                self._cache.popitem(last=False)

    def lookup_batch(self, raw_domains: list[str]) -> BatchDomainReputationResponse:
        now = time.monotonic()
        results: list[DomainReputationItem] = []
        degraded = False
        feed_freshness: dict[str, Any] = {"status": "unavailable"}

        try:
            threat_store.ensure_initialized()
            stats = threat_store.get_statistics()
            feed_freshness = {
                "status": stats.get("status", "ready"),
                "last_synced": stats.get("last_synced", "baseline"),
                "threat_urls_count": stats.get("threat_urls_count", 0),
                "whitelisted_domains_count": stats.get("whitelisted_domains_count", 0),
            }
        except (sqlite3.Error, OSError) as exc:
            logger.error("Network reputation feed store unavailable: %s", type(exc).__name__)
            degraded = True

        seen_in_batch: dict[str, DomainReputationItem] = {}

        for raw in raw_domains:
            normalized = normalize_domain(raw)
            if not normalized:
                results.append(
                    DomainReputationItem(
                        domain=(raw or "").strip()[:253],
                        verdict="unknown",
                        risk_score=0.0,
                        cache_ttl_seconds=UNKNOWN_CACHE_TTL_SECONDS,
                        source="invalid_domain",
                    )
                )
                continue

            if normalized in seen_in_batch:
                results.append(seen_in_batch[normalized])
                continue

            cached = self._get_cached(normalized, now)
            if cached is not None and not degraded:
                seen_in_batch[normalized] = cached
                results.append(cached)
                continue

            if degraded:
                item = DomainReputationItem(
                    domain=normalized,
                    verdict="unavailable",
                    risk_score=0.0,
                    cache_ttl_seconds=UNAVAILABLE_CACHE_TTL_SECONDS,
                    source="threat_store_unavailable",
                )
                seen_in_batch[normalized] = item
                results.append(item)
                continue

            item = self._evaluate_from_threat_store(normalized)
            if item.verdict == "unavailable":
                degraded = True
            else:
                self._put_cached(normalized, item, now)
            seen_in_batch[normalized] = item
            results.append(item)

        return BatchDomainReputationResponse(
            results=results,
            generated_at=datetime.now(timezone.utc).isoformat(),
            feed_freshness=feed_freshness,
            degraded=degraded,
        )

    def _evaluate_from_threat_store(self, normalized: str) -> DomainReputationItem:
        try:
            candidates = domain_hierarchy(normalized)
            with threat_store._connection() as conn:
                for candidate in candidates:
                    row = conn.execute(
                        "SELECT domain, threat_type, source FROM malicious_urls WHERE domain = ? LIMIT 1",
                        (candidate,),
                    ).fetchone()
                    if row:
                        return DomainReputationItem(
                            domain=normalized,
                            verdict="malicious",
                            risk_score=95.0,
                            cache_ttl_seconds=MALICIOUS_CACHE_TTL_SECONDS,
                            source=f"threat_feed:{row['source'] or 'unknown'}",
                            matched_domain=row["domain"],
                        )

                for candidate in candidates:
                    row = conn.execute(
                        "SELECT domain FROM whitelist_domains WHERE domain = ? LIMIT 1",
                        (candidate,),
                    ).fetchone()
                    if row:
                        return DomainReputationItem(
                            domain=normalized,
                            verdict="safe",
                            risk_score=0.0,
                            cache_ttl_seconds=SAFE_CACHE_TTL_SECONDS,
                            source="threat_feed_whitelist",
                            matched_domain=row["domain"],
                        )
        except (sqlite3.Error, OSError) as exc:
            logger.error("Network reputation SQLite lookup failed: %s", type(exc).__name__)
            return DomainReputationItem(
                domain=normalized,
                verdict="unavailable",
                risk_score=0.0,
                cache_ttl_seconds=UNAVAILABLE_CACHE_TTL_SECONDS,
                source="threat_store_unavailable",
            )

        return DomainReputationItem(
            domain=normalized,
            verdict="unknown",
            risk_score=0.0,
            cache_ttl_seconds=UNKNOWN_CACHE_TTL_SECONDS,
            source="threat_feed_miss",
        )


network_reputation_service = NetworkReputationService()

