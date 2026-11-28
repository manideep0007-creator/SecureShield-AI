from __future__ import annotations

from typing import Any, Literal
from pydantic import BaseModel, Field


MAX_BATCH_DOMAINS = 100


class BatchDomainReputationRequest(BaseModel):
    domains: list[str] = Field(
        ...,
        min_length=1,
        max_length=MAX_BATCH_DOMAINS,
        description="Normalized or raw domain names to evaluate in batch (1 to 100).",
    )
    client_version: str | None = Field(default=None, max_length=32)


class DomainReputationItem(BaseModel):
    domain: str
    verdict: Literal["malicious", "safe", "unknown", "unavailable"]
    risk_score: float = Field(ge=0.0, le=100.0)
    cache_ttl_seconds: int = Field(ge=0)
    source: str
    matched_domain: str | None = None


class BatchDomainReputationResponse(BaseModel):
    results: list[DomainReputationItem]
    generated_at: str
    feed_freshness: dict[str, Any]
    degraded: bool = False

