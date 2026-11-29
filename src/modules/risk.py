"""Risk scoring engine.

Deliberately simple first version.
Extend later with source coverage, confidence, freshness,
and provider-specific normalization before using for real decisions.
"""

from __future__ import annotations

from typing import Any


def calculate_risk(data: dict[str, Any]) -> dict[str, int | str | list[str]]:
    """
    Compute a 0-100 risk score and category from aggregated findings.

    Expected keys (all optional):
      - malicious (int): VirusTotal-style malicious count
      - suspicious (int)
      - abuse_confidence (int, 0-100): AbuseIPDB style
      - is_known_malicious (bool)
    """
    score = 0
    rationale: list[str] = []

    malicious = int(data.get("malicious") or 0)
    suspicious = int(data.get("suspicious") or 0)
    abuse_confidence = int(data.get("abuse_confidence") or 0)
    is_known = bool(data.get("is_known_malicious"))

    # VirusTotal-style detections
    if malicious >= 10:
        score += 35
        rationale.append(f"High malicious detections ({malicious})")
    elif malicious >= 3:
        score += 22
        rationale.append(f"Multiple malicious detections ({malicious})")
    elif malicious >= 1:
        score += 12
        rationale.append(f"At least one malicious detection ({malicious})")

    if suspicious >= 5:
        score += 12
        rationale.append(f"Elevated suspicious detections ({suspicious})")
    elif suspicious >= 1:
        score += 5
        rationale.append(f"Some suspicious detections ({suspicious})")

    # AbuseIPDB-style confidence
    if abuse_confidence >= 90:
        score += 25
        rationale.append(f"Very high abuse confidence ({abuse_confidence}%)")
    elif abuse_confidence >= 50:
        score += 15
        rationale.append(f"Moderate-high abuse confidence ({abuse_confidence}%)")
    elif abuse_confidence >= 25:
        score += 8
        rationale.append(f"Some abuse reports (confidence {abuse_confidence}%)")

    if is_known:
        score += 15
        rationale.append("Flagged as known malicious by at least one source")

    score = min(score, 100)

    if score >= 75:
        level = "Critical"
    elif score >= 50:
        level = "High"
    elif score >= 25:
        level = "Medium"
    else:
        level = "Low"
        if not rationale:
            rationale.append("No strong malicious signals found")

    return {
        "risk_score": score,
        "risk_level": level,
        "rationale": rationale,
    }
