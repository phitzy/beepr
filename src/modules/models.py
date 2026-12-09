from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any

# EnrichmentResult.status values
STATUS_OK = "ok"  # provider answered with data
STATUS_NOT_FOUND = "not_found"  # provider answered: no record (not evidence)
STATUS_ERROR = "error"  # provider failed (timeout, rate limit, bad key, ...)
STATUS_SKIPPED = "skipped"  # not queried (disabled, missing key, not applicable)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Indicator:
    value: str
    type: str

    def to_dict(self) -> dict[str, str]:
        return {"value": self.value, "type": self.type}


@dataclass
class EnrichmentResult:
    source: str
    success: bool
    fetched_at: str = field(default_factory=_now)
    data: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    status: str = ""
    duration_ms: int | None = None

    def __post_init__(self) -> None:
        if not self.status:
            self.status = STATUS_OK if self.success else STATUS_ERROR

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Investigation:
    indicator: Indicator
    enrichments: list[EnrichmentResult] = field(default_factory=list)
    risk_score: int = 0
    risk_level: str = "Low"
    confidence: str = "Low"
    confidence_score: float = 0.0
    rationale: list[str] = field(default_factory=list)
    evidence: list[dict[str, Any]] = field(default_factory=list)
    breakdown: dict[str, int] = field(default_factory=dict)
    notes: str = ""
    created_at: str = field(default_factory=_now)

    def get(self, source: str) -> EnrichmentResult | None:
        return next((e for e in self.enrichments if e.source == source), None)

    def to_dict(self) -> dict[str, Any]:
        return {
            "indicator": self.indicator.to_dict(),
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "confidence": self.confidence,
            "confidence_score": self.confidence_score,
            "rationale": self.rationale,
            "evidence": self.evidence,
            "breakdown": self.breakdown,
            "notes": self.notes,
            "enrichments": [e.to_dict() for e in self.enrichments],
            "created_at": self.created_at,
        }
