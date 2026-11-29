from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any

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
    fetched_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    data: dict[str, Any] = field(default_factory=dict)
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

@dataclass
class Investigation:
    indicator: Indicator
    enrichments: list[EnrichmentResult] = field(default_factory=list)
    risk_score: int = 0
    risk_level: str = "Low"
    rationale: list[str] = field(default_factory=list)
    created_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "indicator": self.indicator.to_dict(),
            "enrichments": [e.to_dict() for e in self.enrichments],
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "rationale": self.rationale,
            "created_at": self.created_at,
        }