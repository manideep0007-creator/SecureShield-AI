"""
External Threat Intelligence API Clients (AbuseIPDB, AlienVault OTX).

All clients reuse ResilientProviderClient for:
- Bounded TTL caching (errors are never cached)
- In-flight request deduplication
- Concurrency limits (asyncio.Semaphore)
- Retry-After handling + exponential backoff with jitter
- Circuit breaking on repeated 429 / 5xx failures
- Strict privacy boundaries (no private/reserved IPs or internal hostnames)
"""

from __future__ import annotations

import ipaddress
import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote, unquote, urlparse, urlunparse

import httpx

from app.config.config import settings
from app.intelligence.provider_resilience import (
    ProviderCallResult,
    ResilientProviderClient,
    parse_retry_after,
)
from app.preprocessing.safe_url_fetcher import (
    PROHIBITED_HOSTNAMES,
    PROHIBITED_HOST_SUFFIXES,
    is_safe_ip,
)

logger = logging.getLogger(__name__)

_PLACEHOLDER_MARKERS = ("your_", "dummy", "changeme", "placeholder", "example")

_OTX_MAX_PULSE_AGE_DAYS = 180

_HIGH_RELEVANCE_OTX_TAGS = frozenset({
    "phishing",
    "malware",
    "c2",
    "ransomware",
    "trojan",
    "botnet",
    "credential-harvesting",
    "stealer",
    "rat",
    "exploit",
    "malicious-url",
})


def _is_configured_key(raw_key: str | None) -> str | None:
    if not raw_key:
        return None
    clean = raw_key.strip()
    if not clean:
        return None
    lower = clean.lower()
    if any(marker in lower for marker in _PLACEHOLDER_MARKERS):
        return None
    return clean


def _normalize_public_ip(host: str | None) -> str | None:
    if not host:
        return None
    clean = host.strip().strip("[]")
    if not clean or "%" in clean:
        return None
    try:
        ip_obj = ipaddress.ip_address(clean)
    except ValueError:
        return None
    if not is_safe_ip(str(ip_obj)):
        return None
    return str(ip_obj)


def _normalize_domain(domain: str | None) -> str | None:
    if not domain:
        return None
    clean = domain.strip().lower().rstrip(".")
    if not clean or clean in PROHIBITED_HOSTNAMES or clean.endswith(PROHIBITED_HOST_SUFFIXES):
        return None
    if _normalize_public_ip(clean) is not None:
        return None
    return clean


def _decode_path_safely(path: str) -> str:
    decoded = path or "/"
    for _ in range(2):
        next_decoded = unquote(decoded)
        if next_decoded == decoded:
            break
        decoded = next_decoded
    return decoded


# ---------------------------------------------------------------------------
# Provider Resilience Clients
# ---------------------------------------------------------------------------

abuseipdb_resilience = ResilientProviderClient(
    "AbuseIPDB",
    cache_maxsize=1024,
    cache_ttl_seconds=1800.0,
    max_concurrency=4,
    max_retries=2,
    base_backoff_seconds=0.5,
    max_backoff_seconds=4.0,
    circuit_failure_threshold=3,
    circuit_cooldown_seconds=30.0,
)

otx_resilience = ResilientProviderClient(
    "AlienVaultOTX",
    cache_maxsize=1024,
    cache_ttl_seconds=1800.0,
    max_concurrency=4,
    max_retries=2,
    base_backoff_seconds=0.5,
    max_backoff_seconds=4.0,
    circuit_failure_threshold=3,
    circuit_cooldown_seconds=30.0,
)


# ---------------------------------------------------------------------------
# 1. AbuseIPDB
# ---------------------------------------------------------------------------

async def check_abuseipdb(host_or_ip: str) -> dict[str, Any]:
    """
    Query AbuseIPDB /api/v2/check for public IP reputation.
    Skips non-IP hosts and private/loopback/reserved/invalid IPs.
    Unavailable or unconfigured responses always return verdict='unknown'.
    """
    normalized_ip = _normalize_public_ip(host_or_ip)
    if not normalized_ip:
        return {"provider": "abuseipdb", "verdict": "unknown", "score": 0.0, "skipped": True}

    api_key = _is_configured_key(settings.ABUSEIPDB_API_KEY)
    if not api_key:
        return {
            "provider": "abuseipdb",
            "verdict": "unknown",
            "score": 0.0,
            "error": "ABUSEIPDB_API_KEY_NOT_CONFIGURED",
        }

    timeout = max(1.0, float(settings.EXTERNAL_INTEL_TIMEOUT_SECONDS))
    endpoint = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Key": api_key, "Accept": "application/json"}
    params = {"ipAddress": normalized_ip, "maxAgeInDays": "90"}

    async def _call() -> ProviderCallResult:
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(endpoint, headers=headers, params=params, timeout=timeout)
                if resp.status_code == 200:
                    body = resp.json()
                    data = body.get("data") if isinstance(body, dict) else None
                    if not isinstance(data, dict):
                        return ProviderCallResult(ok=False, status_code=200, error="ABUSEIPDB_INVALID_RESPONSE")

                    confidence = float(data.get("abuseConfidenceScore", 0) or 0)
                    total_reports = int(data.get("totalReports", 0) or 0)
                    is_whitelisted = bool(data.get("isWhitelisted", False))

                    if is_whitelisted:
                        verdict = "unknown"
                        score = 0.0
                    elif confidence >= 75 and (total_reports >= 3 or confidence >= 90):
                        verdict = "malicious"
                        score = 0.75
                    elif confidence >= 25 and total_reports >= 1:
                        verdict = "suspicious"
                        score = 0.35
                    else:
                        verdict = "unknown"
                        score = 0.0

                    return ProviderCallResult(
                        ok=True,
                        status_code=200,
                        data={
                            "provider": "abuseipdb",
                            "ip": normalized_ip,
                            "verdict": verdict,
                            "score": score,
                            "abuse_confidence_score": confidence,
                            "total_reports": total_reports,
                            "is_whitelisted": is_whitelisted,
                            "country_code": data.get("countryCode"),
                            "isp": data.get("isp"),
                        },
                    )

                retry_after = None
                if resp.status_code == 429:
                    retry_after = int(max(1.0, parse_retry_after(resp.headers.get("Retry-After"), default=2.0)))
                return ProviderCallResult(
                    ok=False,
                    status_code=resp.status_code,
                    error=f"ABUSEIPDB_API_ERROR_{resp.status_code}",
                    retry_after_seconds=retry_after,
                )
        except Exception as exc:
            logger.warning("AbuseIPDB request failed: error_type=%s", type(exc).__name__)
            return ProviderCallResult(ok=False, status_code=None, error=f"ABUSEIPDB_REQUEST_ERROR:{type(exc).__name__}")

    res = await abuseipdb_resilience.execute(normalized_ip, _call)
    if res.ok:
        return res.data
    return {
        "provider": "abuseipdb",
        "verdict": "unknown",
        "score": 0.0,
        "error": res.error or "ABUSEIPDB_UNAVAILABLE",
    }


# ---------------------------------------------------------------------------
# 2. AlienVault OTX
# ---------------------------------------------------------------------------

def _is_recent_otx_pulse(pulse: dict[str, Any], now: datetime) -> bool:
    raw_ts = pulse.get("modified") or pulse.get("created")
    if not raw_ts or not isinstance(raw_ts, str):
        # Missing timestamp is treated as ambiguous/unverified age -> not fresh
        return False
    try:
        dt = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return (now - dt) <= timedelta(days=_OTX_MAX_PULSE_AGE_DAYS)
    except ValueError:
        return False


def _normalize_otx_url(raw_url: str) -> str | None:
    if not raw_url or not raw_url.strip():
        return None
    parsed = urlparse(raw_url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        return None
    host = parsed.hostname.strip().lower().rstrip(".")
    if _normalize_public_ip(host) is None and _normalize_domain(host) is None:
        return None
    port = parsed.port
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None
    netloc = f"[{host}]" if ":" in host else host
    if port:
        netloc = f"{netloc}:{port}"
    path = parsed.path or "/"
    normalized_path = quote(_decode_path_safely(path), safe="/:@-._~!$&'()*+,;=")
    return urlunparse((scheme, netloc, normalized_path, "", parsed.query, ""))


def _evaluate_otx_pulses(body: dict[str, Any], now: datetime | None = None) -> tuple[str, float, int, int]:
    """
    Evaluate OTX pulse relevance, freshness, and reliability metadata.
    Treats incomplete/stale/generic pulse hits as suspicious or unknown rather than confirmed malicious.
    Returns (verdict, score, total_pulses, relevant_pulses).
    """
    validations = body.get("validation") or []
    if isinstance(validations, list):
        for v in validations:
            if isinstance(v, dict):
                name = str(v.get("name", "")).lower()
                source = str(v.get("source", "")).lower()
                if "whitelist" in name or "known-good" in name or "false positive" in source:
                    return "unknown", 0.0, 0, 0

    pulse_info = body.get("pulse_info")
    if not isinstance(pulse_info, dict):
        return "unknown", 0.0, 0, 0

    pulse_count = int(pulse_info.get("count", 0) or 0)
    pulses = pulse_info.get("pulses")
    if pulse_count <= 0 and not pulses:
        return "unknown", 0.0, 0, 0

    # Incomplete/ambiguous response (e.g. count > 0 but no pulse metadata provided)
    if not isinstance(pulses, list) or len(pulses) == 0:
        return ("suspicious", 0.25, pulse_count, 0) if pulse_count > 0 else ("unknown", 0.0, 0, 0)

    current_time = now or datetime.now(timezone.utc)
    recent_relevant_count = 0
    any_relevant_count = 0
    for p in pulses:
        if not isinstance(p, dict):
            continue
        tags = {str(t).strip().lower() for t in (p.get("tags") or []) if t}
        name_tokens = set(re.split(r"[\s_\-]+", str(p.get("name", "")).lower()))
        malware_families = p.get("malware_families") or []
        is_relevant = bool(malware_families or _HIGH_RELEVANCE_OTX_TAGS.intersection(tags | name_tokens))
        if not is_relevant:
            continue
        any_relevant_count += 1
        if _is_recent_otx_pulse(p, current_time):
            recent_relevant_count += 1

    effective_total = max(pulse_count, len(pulses))
    if recent_relevant_count >= 2:
        return "malicious", 0.75, effective_total, recent_relevant_count
    if any_relevant_count >= 1 or effective_total >= 1:
        return "suspicious", 0.30, effective_total, recent_relevant_count
    return "unknown", 0.0, 0, 0


async def check_alienvault_otx(indicator: str, indicator_type: str = "domain") -> dict[str, Any]:
    """
    Query AlienVault OTX API v1 for IP, domain, or URL threat intelligence.
    Normalizes indicators and evaluates pulse relevance before scoring.
    """
    clean_type = (indicator_type or "domain").strip().lower()
    if clean_type == "ip":
        norm_ip = _normalize_public_ip(indicator)
        if not norm_ip:
            return {"provider": "alienvault_otx", "verdict": "unknown", "score": 0.0, "skipped": True}
        otx_section = "IPv6" if ":" in norm_ip else "IPv4"
        cache_key = f"ip:{norm_ip}"
        endpoint = f"https://otx.alienvault.com/api/v1/indicators/{otx_section}/{norm_ip}/general"
    elif clean_type == "domain":
        norm_dom = _normalize_domain(indicator)
        if not norm_dom:
            return {"provider": "alienvault_otx", "verdict": "unknown", "score": 0.0, "skipped": True}
        cache_key = f"domain:{norm_dom}"
        endpoint = f"https://otx.alienvault.com/api/v1/indicators/domain/{quote(norm_dom, safe='')}/general"
    elif clean_type == "url":
        norm_url = _normalize_otx_url(indicator)
        if not norm_url:
            return {"provider": "alienvault_otx", "verdict": "unknown", "score": 0.0, "skipped": True}
        cache_key = f"url:{norm_url}"
        endpoint = f"https://otx.alienvault.com/api/v1/indicators/url/{quote(norm_url, safe='')}/general"
    else:
        return {"provider": "alienvault_otx", "verdict": "unknown", "score": 0.0, "skipped": True}

    api_key = _is_configured_key(settings.ALIENVAULT_OTX_API_KEY)
    if not api_key:
        return {
            "provider": "alienvault_otx",
            "verdict": "unknown",
            "score": 0.0,
            "error": "ALIENVAULT_OTX_API_KEY_NOT_CONFIGURED",
        }

    timeout = max(1.0, float(settings.EXTERNAL_INTEL_TIMEOUT_SECONDS))
    headers = {"X-OTX-API-KEY": api_key, "Accept": "application/json"}

    async def _call() -> ProviderCallResult:
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(endpoint, headers=headers, timeout=timeout)
                if resp.status_code == 200:
                    body = resp.json()
                    if not isinstance(body, dict):
                        return ProviderCallResult(ok=False, status_code=200, error="OTX_INVALID_RESPONSE")
                    verdict, score, pulse_count, relevant_count = _evaluate_otx_pulses(body)
                    return ProviderCallResult(
                        ok=True,
                        status_code=200,
                        data={
                            "provider": "alienvault_otx",
                            "indicator_type": clean_type,
                            "verdict": verdict,
                            "score": score,
                            "pulse_count": pulse_count,
                            "relevant_pulse_count": relevant_count,
                        },
                    )

                retry_after = None
                if resp.status_code == 429:
                    retry_after = int(max(1.0, parse_retry_after(resp.headers.get("Retry-After"), default=2.0)))
                return ProviderCallResult(
                    ok=False,
                    status_code=resp.status_code,
                    error=f"OTX_API_ERROR_{resp.status_code}",
                    retry_after_seconds=retry_after,
                )
        except Exception as exc:
            logger.warning("AlienVault OTX request failed: error_type=%s", type(exc).__name__)
            return ProviderCallResult(ok=False, status_code=None, error=f"OTX_REQUEST_ERROR:{type(exc).__name__}")

    res = await otx_resilience.execute(cache_key, _call)
    if res.ok:
        return res.data
    return {
        "provider": "alienvault_otx",
        "verdict": "unknown",
        "score": 0.0,
        "error": res.error or "OTX_UNAVAILABLE",
    }
