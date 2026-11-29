#!/usr/bin/env python3
"""Beepr – CLI entry point for indicator enrichment and risk scoring."""

from __future__ import annotations

import json
import sys
from pathlib import Path

# Allow running as `python main.py` without installing the package
sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

import click

from modules.input_validator import classify_indicator
from modules.models import Indicator, Investigation, EnrichmentResult
from modules.risk import calculate_risk
from modules import virustotal


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(version="0.1.0", prog_name="beepr")
def cli() -> None:
    """Beepr – enrich IPs, domains, URLs and hashes with threat intelligence."""


@cli.command("lookup")
@click.argument("indicator")
@click.option(
    "--json",
    "as_json",
    is_flag=True,
    help="Emit machine-readable JSON instead of human text.",
)
@click.option(
    "--no-vt",
    is_flag=True,
    help="Skip VirusTotal (useful when you have no API key yet).",
)
def lookup(indicator: str, as_json: bool, no_vt: bool) -> None:
    """Classify an indicator, enrich it, and compute a risk score."""
    itype = classify_indicator(indicator)
    if itype == "unknown":
        click.echo(f"Error: could not classify indicator: {indicator!r}", err=True)
        sys.exit(1)

    ind = Indicator(value=indicator, type=itype)
    investigation = Investigation(indicator=ind)
    findings: dict = {}

    # --- VirusTotal ---
    if not no_vt:
        try:
            raw = virustotal.lookup_indicator(indicator, itype)
            vt_data = virustotal.extract_virustotal_data(raw)
            investigation.enrichments.append(
                EnrichmentResult(source="virustotal", success=True, data=vt_data)
            )
            findings["malicious"] = vt_data.get("malicious", 0)
            findings["suspicious"] = vt_data.get("suspicious", 0)
        except Exception as exc:  # noqa: BLE001 – surface any VT failure cleanly
            investigation.enrichments.append(
                EnrichmentResult(
                    source="virustotal",
                    success=False,
                    error=str(exc),
                )
            )
    else:
        investigation.enrichments.append(
            EnrichmentResult(
                source="virustotal",
                success=False,
                error="Skipped (--no-vt)",
            )
        )

    # --- Risk ---
    risk = calculate_risk(findings)
    investigation.risk_score = int(risk["risk_score"])
    investigation.risk_level = str(risk["risk_level"])
    investigation.rationale = list(risk.get("rationale") or [])

    if as_json:
        click.echo(json.dumps(investigation.to_dict(), indent=2))
        return

    # Human-readable summary
    click.echo(f"Indicator : {indicator}")
    click.echo(f"Type      : {itype}")
    click.echo(f"Risk      : {investigation.risk_level} ({investigation.risk_score}/100)")
    if investigation.rationale:
        click.echo("Why       :")
        for line in investigation.rationale:
            click.echo(f"  - {line}")

    for e in investigation.enrichments:
        status = "ok" if e.success else f"failed ({e.error})"
        click.echo(f"Source    : {e.source} → {status}")
        if e.success and e.data:
            mal = e.data.get("malicious")
            sus = e.data.get("suspicious")
            if mal is not None:
                click.echo(f"           malicious={mal}  suspicious={sus}")


@cli.command("classify")
@click.argument("indicator")
def classify_cmd(indicator: str) -> None:
    """Only classify the indicator type (no API calls)."""
    itype = classify_indicator(indicator)
    click.echo(itype)


if __name__ == "__main__":
    cli()
