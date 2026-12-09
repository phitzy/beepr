"""Beepr command-line interface (installed as the ``beepr`` command)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import click

from beepr import __version__
from beepr.config import settings
from beepr.modules import report_gen
from beepr.modules.enrichment import PROVIDERS, investigate
from beepr.modules.input_validator import classify_indicator, parse_indicator_list
from beepr.modules.models import Investigation

SOURCE_CHOICES = click.Choice(sorted(PROVIDERS), case_sensitive=False)
LEVEL_COLORS = {"Low": "green", "Medium": "yellow", "High": "red", "Critical": "magenta"}
STATUS_COLORS = {"ok": "green", "not_found": "cyan", "skipped": "yellow", "error": "red"}


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(version=__version__, prog_name="beepr")
def cli() -> None:
    """Beepr - enrich IPs, domains, URLs and hashes with threat intelligence.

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
    return parse_indicator_list(
        path.read_text(encoding="utf-8-sig"), is_csv=path.suffix.lower() == ".csv"
    )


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


@cli.command("dashboard")
@click.option("--port", default=8501, show_default=True, help="Port to serve the dashboard on.")
@click.option("--host", default="127.0.0.1", show_default=True,
              help="Address to bind. Keep 127.0.0.1 unless you mean to share it on a network.")
@click.option("--no-browser", is_flag=True, help="Don't open a browser window.")
def dashboard_cmd(port: int, host: str, no_browser: bool) -> None:
    """Start the web dashboard (Ctrl+C to stop)."""
    script = Path(__file__).with_name("dashboard.py")
    cmd = [
        sys.executable, "-m", "streamlit", "run", str(script),
        "--server.port", str(port),
        "--server.address", host,
        "--server.headless", "true" if no_browser else "false",
        "--browser.gatherUsageStats", "false",
        # Neutral accent: red/orange/yellow/green are reserved for risk levels
        "--theme.primaryColor", "#2b84e6",
    ]
    click.echo(f"Starting Beepr dashboard on http://{'localhost' if host == '127.0.0.1' else host}:{port}"
               " (Ctrl+C to stop)", err=True)
    try:
        sys.exit(subprocess.call(cmd))
    except KeyboardInterrupt:
        sys.exit(0)


@cli.command("config")
def config_cmd() -> None:
    """Show where API keys and settings are loaded from.

    Key values are never printed, only whether each key is set.
    """
    click.echo("API keys:")
    for var in settings.API_KEY_VARS:
        state = (click.style("set", fg="green") if settings.get_api_key(var)
                 else click.style("missing", fg="yellow"))
        click.echo(f"  {var:<18} {state}")
    click.echo(".env files (highest priority first):")
    for path in settings.env_file_candidates():
        if path in settings.LOADED_ENV_FILES:
            mark = click.style(f"{'loaded':<9}", fg="green")
        else:
            mark = f"{'not found':<9}"
        click.echo(f"  {mark}  {path}")
    click.echo(f"Per-user config file : {settings.user_env_file()}")
    click.echo(f"Reports directory    : {settings.REPORTS_DIR}")
    click.echo(f"HTTP timeout/retries : {settings.HTTP_TIMEOUT:g}s / {settings.HTTP_RETRIES}")


@cli.command("classify")
@click.argument("indicator")
def classify_cmd(indicator: str) -> None:
    """Only classify the indicator type (no API calls)."""
    click.echo(classify_indicator(indicator))


def main() -> None:
    cli()


if __name__ == "__main__":
    main()
