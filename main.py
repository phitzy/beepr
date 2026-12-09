#!/usr/bin/env python3
"""Beepr – CLI entry point for indicator enrichment and risk scoring."""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

# Allow running as `python main.py` without installing the package
sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

import click

from modules import report_gen
from modules.enrichment import PROVIDERS, investigate
from modules.input_validator import classify_indicator
from modules.models import Investigation

SOURCE_CHOICES = click.Choice(sorted(PROVIDERS), case_sensitive=False)
LEVEL_COLORS = {"Low": "green", "Medium": "yellow", "High": "red", "Critical": "magenta"}
STATUS_COLORS = {"ok": "green", "not_found": "cyan", "skipped": "yellow", "error": "red"}


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(version="0.2.0", prog_name="beepr")
def cli() -> None:
    """Beepr – enrich IPs, domains, URLs and hashes with threat intelligence.

    Note: VirusTotal may add queried indicators to its dataset. Use
    --skip virustotal for confidential internal indicators.
    """


def _report_options(f):
    f = click.option("--report", "report_fmt", type=click.Choice(report_gen.FORMATS),
                     help="Also write a report in this format.")(f)
    f = click.option("--out", "out_path", type=click.Path(dir_okay=False),
                     help="Report file path (default: reports/<auto-name>).")(f)
    f = click.option("--skip", "skip", multiple=True, type=SOURCE_CHOICES,
                     help="Skip a source (repeatable).")(f)
    return f


def _print_investigation(inv: Investigation) -> None:
    color = LEVEL_COLORS.get(inv.risk_level, "white")
    click.echo(f"Indicator  : {inv.indicator.value}")
    click.echo(f"Type       : {inv.indicator.type}")
    click.echo("Risk       : " + click.style(
        f"{inv.risk_level} ({inv.risk_score}/100)", fg=color, bold=True))
    click.echo(f"Confidence : {inv.confidence} ({inv.confidence_score:.2f})")
    if inv.rationale:
        click.echo("Why        :")
        for line in inv.rationale:
            click.echo(f"  - {line}")
    click.echo("Sources    :")
    for e in inv.enrichments:
        status = click.style(e.status, fg=STATUS_COLORS.get(e.status))
        detail = e.error if e.error else report_gen.summarize(e.source, e.data)
        click.echo(f"  {e.source:<11} {status:<20} {detail}")
    if inv.notes:
        click.echo(f"Notes      : {inv.notes}")


def _write_report(invs, fmt: str | None, out_path: str | None) -> None:
    if not fmt:
        return
    path = report_gen.write_report(invs, fmt, path=out_path)
    click.echo(f"Report written: {path}", err=True)


@cli.command("lookup")
@click.argument("indicator")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON instead of human text.")
@click.option("--notes", default="", help="Analyst notes to attach to the investigation.")
@click.option("--no-vt", is_flag=True, hidden=True, help="Deprecated: use --skip virustotal.")
@_report_options
def lookup(indicator: str, as_json: bool, notes: str, no_vt: bool,
           skip: tuple[str, ...], report_fmt: str | None, out_path: str | None) -> None:
    """Classify an indicator, enrich it, and compute a risk score."""
    skip_set = set(skip) | ({"virustotal"} if no_vt else set())
    try:
        inv = investigate(indicator, skip=skip_set, notes=notes)
    except ValueError as exc:
        click.echo(f"Error: {exc}", err=True)
        sys.exit(1)

    if as_json:
        click.echo(json.dumps(inv.to_dict(), indent=2, default=str))
    else:
        _print_investigation(inv)
    _write_report(inv, report_fmt, out_path)


def _read_indicators(path: Path) -> list[str]:
    """Read indicators from a .txt (one per line) or .csv (column 'indicator' or first column)."""
    text = path.read_text(encoding="utf-8-sig")
    if path.suffix.lower() == ".csv":
        rows = list(csv.reader(text.splitlines()))
        if not rows:
            return []
        header = [h.strip().lower() for h in rows[0]]
        col = header.index("indicator") if "indicator" in header else 0
        start = 1 if "indicator" in header or classify_indicator(rows[0][0]) == "unknown" else 0
        values = [r[col] for r in rows[start:] if len(r) > col]
    else:
        values = text.splitlines()
    seen: dict[str, None] = {}
    for v in values:
        v = v.strip()
        if v and not v.startswith("#"):
            seen.setdefault(v, None)
    return list(seen)


@cli.command("bulk")
@click.argument("file", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@_report_options
def bulk(file: Path, skip: tuple[str, ...], report_fmt: str | None, out_path: str | None) -> None:
    """Investigate every indicator in a .txt or .csv FILE."""
    values = _read_indicators(file)
    if not values:
        click.echo("No indicators found.", err=True)
        sys.exit(1)

    results: list[Investigation] = []
    for i, value in enumerate(values, 1):
        try:
            inv = investigate(value, skip=set(skip))
        except ValueError as exc:
            click.echo(f"[{i}/{len(values)}] skipped: {exc}", err=True)
            continue
        results.append(inv)
        color = LEVEL_COLORS.get(inv.risk_level, "white")
        click.echo(f"[{i}/{len(values)}] {value:<45} " + click.style(
            f"{inv.risk_level:<8} {inv.risk_score:>3}", fg=color) + f"  conf={inv.confidence}")

    if results:
        _write_report(results, report_fmt or "csv", out_path)


@cli.command("classify")
@click.argument("indicator")
def classify_cmd(indicator: str) -> None:
    """Only classify the indicator type (no API calls)."""
    click.echo(classify_indicator(indicator))


if __name__ == "__main__":
    cli()
