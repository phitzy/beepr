"""Pure presentation helpers for the Streamlit dashboard.

Everything here returns HTML strings or DataFrames, so it can be unit-tested
without a running Streamlit app.

Colour rules (see dataviz guidance):
* Risk levels are *status* colours (good / warning / serious / critical), always
  paired with an icon and a text label - never colour alone.
* Text inherits the theme's text colour; colour sits on marks, not on numbers.
"""

from __future__ import annotations

from html import escape
from typing import Any, Iterable

import pandas as pd

from beepr.modules.models import Investigation
from beepr.modules.risk import INFRA_CAP

# Status palette (fixed, works on light and dark surfaces)
STATUS = {
    "Low": {"fill": "#0aac23", "ink": "#ffffff", "icon": "✓"},
    "Medium": {"fill": "#fbb315", "ink": "#0b0b0b", "icon": "!"},
    "High": {"fill": "#f18a59", "ink": "#0b0b0b", "icon": "▲"},
    "Critical": {"fill": "#dc3c3d", "ink": "#ffffff", "icon": "✕"},
}
LEVELS = ["Critical", "High", "Medium", "Low"]

SOURCE_STATUS = {
    "ok": ("●", "answered"),
    "not_found": ("○", "no record"),
    "skipped": ("–", "skipped"),
    "error": ("✕", "failed"),
}

# Neutral greys that read on both light and dark Streamlit themes
TRACK = "rgba(128,128,128,0.22)"
HAIRLINE = "rgba(128,128,128,0.45)"
FILL_NEUTRAL = "rgba(128,128,128,0.85)"

CSS = """
<style>
.bp-badge{display:inline-flex;align-items:center;gap:.4em;padding:.15em .65em;
  border-radius:999px;font-weight:600;font-size:.9rem;line-height:1.6}
.bp-hero{display:flex;align-items:baseline;gap:.75rem;flex-wrap:wrap}
.bp-hero-num{font-size:56px;font-weight:700;line-height:1;font-variant-numeric:tabular-nums}
.bp-hero-of{opacity:.6;font-size:1rem}
.bp-meter{position:relative;height:10px;border-radius:5px;margin:.6rem 0 .2rem}
.bp-meter-fill{position:absolute;left:0;top:0;bottom:0;border-radius:5px}
.bp-meter-tick{position:absolute;top:-3px;bottom:-3px;width:2px}
.bp-scale{display:flex;font-size:.72rem;opacity:.65;position:relative;height:1.1em;margin-bottom:1.4rem}
.bp-scale span{position:absolute;transform:translateX(-50%)}
.bp-row{display:grid;grid-template-columns:minmax(7rem,9.5rem) minmax(4rem,1fr) 5.5rem;gap:.75rem;align-items:center;
  margin:.35rem 0;font-size:.9rem}
.bp-row-bar{height:8px;border-radius:4px;position:relative}
.bp-row-fill{position:absolute;left:0;top:0;bottom:0;border-radius:4px}
.bp-row-val{text-align:right;font-variant-numeric:tabular-nums}
.bp-muted{opacity:.65;font-size:.8rem}
</style>
"""


def level_badge(level: str) -> str:
    s = STATUS.get(level, STATUS["Low"])
    return (
        f'<span class="bp-badge" style="background:{s["fill"]};color:{s["ink"]}">'
        f'<span aria-hidden="true">{s["icon"]}</span>{escape(level)} risk</span>'
    )


def hero(inv: Investigation) -> str:
    """Hero figure: the score, its level badge, and a 0-100 meter with level bands."""
    s = STATUS.get(inv.risk_level, STATUS["Low"])
    pct = max(0, min(100, inv.risk_score))
    ticks = "".join(
        f'<div class="bp-meter-tick" style="left:calc({t}% - 1px);background:{HAIRLINE}"></div>'
        for t in (25, 50, 75)
    )
    labels = "".join(
        f'<span style="left:{pos}%">{name}</span>'
        for pos, name in ((12.5, "Low"), (37.5, "Medium"), (62.5, "High"), (87.5, "Critical"))
    )
    return (
        f'<div class="bp-hero"><span class="bp-hero-num">{inv.risk_score}</span>'
        f'<span class="bp-hero-of">/ 100</span>{level_badge(inv.risk_level)}</div>'
        f'<div class="bp-meter" role="meter" aria-valuemin="0" aria-valuemax="100" '
        f'aria-valuenow="{pct}" aria-label="Risk score" style="background:{TRACK}">'
        f'<div class="bp-meter-fill" style="width:{pct}%;background:{s["fill"]}"></div>{ticks}</div>'
        f'<div class="bp-scale">{labels}</div>'
    )


def breakdown_rows(inv: Investigation) -> str:
    """Meter list: each score component against its own limit."""
    b = inv.breakdown or {}
    rows = [
        ("Malicious evidence", b.get("malicious", 0), 100, "pts"),
        ("Infrastructure", b.get("infrastructure", 0), INFRA_CAP, f"/ {INFRA_CAP} cap"),
        ("Corroboration bonus", b.get("corroboration_bonus", 0), 10, "pts"),
        ("Mitigating", b.get("mitigating", 0), 10, "pts"),
    ]
    out = []
    for name, val, limit, unit in rows:
        width = 0 if not limit else min(100, abs(val) / limit * 100)
        sign = "+" if val > 0 else ""
        out.append(
            f'<div class="bp-row"><span>{escape(name)}</span>'
            f'<div class="bp-row-bar" style="background:{TRACK}">'
            f'<div class="bp-row-fill" style="width:{width:.0f}%;background:{FILL_NEUTRAL}"></div></div>'
            f'<span class="bp-row-val">{sign}{val} <span class="bp-muted">{escape(unit)}</span></span></div>'
        )
    if b.get("infrastructure_uncapped", 0) > INFRA_CAP:
        out.append(
            f'<div class="bp-muted">Infrastructure findings totalled '
            f'{b["infrastructure_uncapped"]} before the {INFRA_CAP}-point cap.</div>'
        )
    return "".join(out)


def source_label(status: str) -> str:
    icon, text = SOURCE_STATUS.get(status, ("?", status))
    return f"{icon} {text}"


def fmt_ts(value: str | None) -> str:
    """Render provider timestamps (mixed ISO formats, naive = UTC) uniformly."""
    if not value:
        return ""
    from datetime import datetime, timezone

    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return str(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def evidence_frame(inv: Investigation) -> pd.DataFrame:
    rows = [
        {
            "Category": ev["category"],
            "Points": ev["points"],
            "Finding": ev["reason"],
            "Sources": ", ".join(ev["sources"]),
            "Observed": fmt_ts(ev.get("observed_at")),
        }
        for ev in sorted(inv.evidence, key=lambda e: -abs(e["points"]))
    ]
    return pd.DataFrame(rows, columns=["Category", "Points", "Finding", "Sources", "Observed"])


def sources_frame(inv: Investigation) -> pd.DataFrame:
    from beepr.modules.report_gen import summarize

    rows = [
        {
            "Source": e.source,
            "Status": source_label(e.status),
            "Detail": e.error or summarize(e.source, e.data),
            "Time (ms)": e.duration_ms,
            "Fetched": fmt_ts(e.fetched_at),
        }
        for e in inv.enrichments
    ]
    return pd.DataFrame(rows, columns=["Source", "Status", "Detail", "Time (ms)", "Fetched"])


def results_frame(invs: Iterable[Investigation]) -> pd.DataFrame:
    """Overview table for bulk results / history."""
    rows = []
    for inv in invs:
        s = STATUS.get(inv.risk_level, STATUS["Low"])
        answered = sum(e.status in ("ok", "not_found") for e in inv.enrichments)
        rows.append({
            "Indicator": inv.indicator.value,
            "Type": inv.indicator.type,
            "Risk": f'{s["icon"]} {inv.risk_level}',
            "Score": inv.risk_score,
            "Confidence": inv.confidence,
            "Sources": f"{answered}/{len(inv.enrichments)}",
            "Top finding": _top_finding(inv),
            "When": inv.created_at[:19].replace("T", " "),
        })
    cols = ["Indicator", "Type", "Risk", "Score", "Confidence", "Sources", "Top finding", "When"]
    return pd.DataFrame(rows, columns=cols)


def _top_finding(inv: Investigation) -> str:
    if not inv.evidence:
        return ""
    return max(inv.evidence, key=lambda e: e["points"])["reason"]


def level_counts(invs: Iterable[Investigation]) -> dict[str, int]:
    counts = {lvl: 0 for lvl in LEVELS}
    for inv in invs:
        counts[inv.risk_level] = counts.get(inv.risk_level, 0) + 1
    return counts


def geo_point(inv: Investigation) -> dict[str, Any] | None:
    """Lat/lon from Shodan, if present."""
    e = inv.get("shodan")
    if not e or e.status != "ok":
        return None
    lat, lon = e.data.get("latitude"), e.data.get("longitude")
    if lat is None or lon is None:
        return None
    return {"lat": float(lat), "lon": float(lon)}


def context_facts(inv: Investigation) -> list[tuple[str, str]]:
    """Key/value facts for the 'Infrastructure' panel, merged across sources."""
    def d(src: str) -> dict[str, Any]:
        e = inv.get(src)
        return e.data if e and e.status == "ok" else {}

    vt, ab, sh, wh, dn = (d(s) for s in ("virustotal", "abuseipdb", "shodan", "whois", "dns"))
    facts = [
        ("Organisation", sh.get("org") or vt.get("as_owner") or ab.get("isp") or wh.get("org")),
        ("ASN", sh.get("asn") or (f"AS{vt['asn']}" if vt.get("asn") else None)),
        ("Country", sh.get("country") or ab.get("country_code") or vt.get("country") or wh.get("country")),
        ("City", sh.get("city")),
        ("Usage type", ab.get("usage_type")),
        ("Open ports", ", ".join(map(str, sh.get("ports", []))) or None),
        ("Known CVEs", str(len(sh["vulns"])) if sh.get("vulns") else None),
        ("Reverse DNS", ", ".join(dn.get("ptr", [])) or None),
        ("Resolves to", ", ".join(dn.get("resolved_ips", [])) or None),
        ("Registrar", wh.get("registrar")),
        ("Registered", (wh.get("creation_date") or "")[:10] or None),
        ("Domain age", f'{wh["age_days"]} days' if isinstance(wh.get("age_days"), int) else None),
        ("File type", vt.get("type_description")),
        ("Threat label", vt.get("popular_threat_classification")),
    ]
    return [(k, str(v)) for k, v in facts if v]
