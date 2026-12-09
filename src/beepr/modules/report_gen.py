"""Report export: JSON, CSV and PDF.

* JSON – full investigation(s), lossless.
* CSV  – one row per investigation; suited to bulk analysis / spreadsheets.
* PDF  – analyst-readable report explaining the verdict (requires reportlab).
"""

from __future__ import annotations

import csv
import io
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from beepr.modules.models import Investigation

FORMATS = ("json", "csv", "pdf")

CSV_FIELDS = [
    "indicator", "type", "risk_level", "risk_score", "confidence", "confidence_score",
    "vt_malicious", "vt_suspicious", "vt_total_engines", "abuse_confidence",
    "abuse_reports", "shodan_ports", "shodan_vulns", "country", "asn_org",
    "domain_age_days", "sources_ok", "sources_failed", "rationale", "notes", "created_at",
]


def _as_list(invs: Investigation | Iterable[Investigation]) -> list[Investigation]:
    return [invs] if isinstance(invs, Investigation) else list(invs)


def _data(inv: Investigation, source: str) -> dict[str, Any]:
    e = inv.get(source)
    return e.data if e and e.status == "ok" else {}


# ---------------------------------------------------------------------------
# JSON / CSV
# ---------------------------------------------------------------------------

def to_json(invs: Investigation | Iterable[Investigation]) -> str:
    items = [i.to_dict() for i in _as_list(invs)]
    return json.dumps(items[0] if len(items) == 1 else items, indent=2, default=str)


def to_csv_row(inv: Investigation) -> dict[str, Any]:
    vt, ab, sh, wh = (_data(inv, s) for s in ("virustotal", "abuseipdb", "shodan", "whois"))
    return {
        "indicator": inv.indicator.value,
        "type": inv.indicator.type,
        "risk_level": inv.risk_level,
        "risk_score": inv.risk_score,
        "confidence": inv.confidence,
        "confidence_score": inv.confidence_score,
        "vt_malicious": vt.get("malicious", ""),
        "vt_suspicious": vt.get("suspicious", ""),
        "vt_total_engines": vt.get("total_engines", ""),
        "abuse_confidence": ab.get("abuse_confidence", ""),
        "abuse_reports": ab.get("total_reports", ""),
        "shodan_ports": " ".join(str(p) for p in sh.get("ports", [])),
        "shodan_vulns": " ".join(sh.get("vulns", [])),
        "country": sh.get("country") or ab.get("country_code") or vt.get("country") or wh.get("country", ""),
        "asn_org": sh.get("org") or vt.get("as_owner") or ab.get("isp", ""),
        "domain_age_days": wh.get("age_days", ""),
        "sources_ok": " ".join(e.source for e in inv.enrichments if e.status == "ok"),
        "sources_failed": " ".join(e.source for e in inv.enrichments if e.status == "error"),
        "rationale": " | ".join(inv.rationale),
        "notes": inv.notes,
        "created_at": inv.created_at,
    }


def to_csv(invs: Investigation | Iterable[Investigation]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=CSV_FIELDS, lineterminator="\n")
    writer.writeheader()
    for inv in _as_list(invs):
        writer.writerow(to_csv_row(inv))
    return buf.getvalue()


# ---------------------------------------------------------------------------
# PDF
# ---------------------------------------------------------------------------

_LEVEL_COLORS = {"Low": "#2e7d32", "Medium": "#f9a825", "High": "#ef6c00", "Critical": "#c62828"}


def to_pdf(invs: Investigation | Iterable[Investigation]) -> bytes:
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import (
            PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle,
        )
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError("PDF export requires reportlab: pip install reportlab") from exc

    from xml.sax.saxutils import escape

    styles = getSampleStyleSheet()
    body = styles["BodyText"]
    small = styles["BodyText"].clone("small", fontSize=8, leading=10)

    def p(text: Any, style=body) -> Paragraph:
        return Paragraph(escape(str(text)), style)

    def table(rows: list[list[Any]], widths: list[float]) -> Table:
        t = Table([[p(c, small) for c in r] for r in rows], colWidths=widths, repeatRows=1)
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eeeeee")),
            ("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        return t

    story: list[Any] = []
    items = _as_list(invs)
    for idx, inv in enumerate(items):
        if idx:
            story.append(PageBreak())
        color = _LEVEL_COLORS.get(inv.risk_level, "#000000")
        story += [
            Paragraph("Beepr indicator report", styles["Title"]),
            p(f"Generated {datetime.now(timezone.utc):%Y-%m-%d %H:%M UTC}", small),
            Spacer(1, 4 * mm),
            p(f"Indicator: {inv.indicator.value}  ({inv.indicator.type})", styles["Heading2"]),
            Paragraph(
                f'<font color="{color}"><b>{escape(inv.risk_level)} risk</b></font> '
                f"&#8212; score {inv.risk_score}/100, confidence {escape(inv.confidence)} "
                f"({inv.confidence_score:.2f})",
                styles["Heading3"],
            ),
            Spacer(1, 2 * mm),
            p("Why this score", styles["Heading3"]),
        ]
        for line in inv.rationale:
            story.append(p(f"• {line}"))

        if inv.evidence:
            story += [Spacer(1, 3 * mm), p("Evidence", styles["Heading3"])]
            rows = [["Category", "Points", "Finding", "Sources", "Observed"]]
            for ev in inv.evidence:
                rows.append([ev["category"], ev["points"], ev["reason"],
                             ", ".join(ev["sources"]), ev.get("observed_at") or "-"])
            story.append(table(rows, [24 * mm, 13 * mm, 80 * mm, 24 * mm, 34 * mm]))

        story += [Spacer(1, 3 * mm), p("Sources", styles["Heading3"])]
        rows = [["Source", "Status", "Fetched", "Detail"]]
        for e in inv.enrichments:
            rows.append([e.source, e.status, e.fetched_at, e.error or summarize(e.source, e.data)])
        story.append(table(rows, [24 * mm, 20 * mm, 40 * mm, 91 * mm]))

        if inv.notes:
            story += [Spacer(1, 3 * mm), p("Analyst notes", styles["Heading3"]), p(inv.notes)]

    buf = io.BytesIO()
    SimpleDocTemplate(buf, pagesize=A4, title="Beepr report",
                      leftMargin=15 * mm, rightMargin=15 * mm).build(story)
    return buf.getvalue()


def summarize(source: str, d: dict[str, Any]) -> str:
    if not d:
        return "-"
    if source == "virustotal":
        return (f"{d.get('malicious', 0)} malicious / {d.get('suspicious', 0)} suspicious "
                f"of {d.get('total_engines', '?')} engines; owner {d.get('as_owner', '-')}")
    if source == "abuseipdb":
        return (f"confidence {d.get('abuse_confidence')}%, {d.get('total_reports')} reports; "
                f"{d.get('usage_type', '-')}, {d.get('isp', '-')}")
    if source == "shodan":
        return (f"ports {d.get('ports')}; {len(d.get('vulns', []))} CVEs; "
                f"{d.get('org', '-')}, {d.get('country', '-')}")
    if source == "whois":
        return (f"registrar {d.get('registrar', '-')}; created {d.get('creation_date', '-')}; "
                f"age {d.get('age_days', '?')} days")
    if source == "dns":
        if "ptr" in d:
            return f"PTR: {', '.join(d['ptr']) or 'none'}"
        return f"resolves to: {', '.join(d.get('resolved_ips', [])) or 'nothing'}"
    return json.dumps(d, default=str)[:200]


# ---------------------------------------------------------------------------
# Files
# ---------------------------------------------------------------------------

def render(invs: Investigation | Iterable[Investigation], fmt: str) -> bytes:
    fmt = fmt.lower()
    if fmt == "json":
        return to_json(invs).encode()
    if fmt == "csv":
        return to_csv(invs).encode()
    if fmt == "pdf":
        return to_pdf(invs)
    raise ValueError(f"Unsupported report format: {fmt} (choose from {', '.join(FORMATS)})")


def default_filename(invs: Investigation | Iterable[Investigation], fmt: str) -> str:
    items = _as_list(invs)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    stem = (re.sub(r"[^A-Za-z0-9._-]+", "_", items[0].indicator.value)[:60]
            if len(items) == 1 else f"bulk_{len(items)}")
    return f"beepr_{stem}_{stamp}.{fmt}"


def write_report(
    invs: Investigation | Iterable[Investigation],
    fmt: str,
    path: str | Path | None = None,
    directory: str | Path | None = None,
) -> Path:
    from beepr.config import settings

    items = _as_list(invs)
    if path is None:
        directory = Path(directory or settings.REPORTS_DIR)
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / default_filename(items, fmt)
    path = Path(path)
    path.write_bytes(render(items, fmt))
    return path
