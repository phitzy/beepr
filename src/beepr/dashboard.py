"""Beepr – Streamlit dashboard.

Run with:  beepr dashboard   (or: streamlit run app.py from a source checkout)
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

# Streamlit runs this file as a script; make the package importable even when
# Beepr is used from a source checkout without being installed.
try:
    import beepr  # noqa: F401
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pandas as pd
import streamlit as st

from beepr.config import settings
from beepr.modules import report_gen
from beepr.modules.enrichment import PROVIDERS, investigate
from beepr.modules.input_validator import classify_indicator, parse_indicator_list
from beepr.modules.models import Investigation
from beepr.ui import components as ui

API_KEYS = {
    "virustotal": "VT_API_KEY",
    "abuseipdb": "ABUSEIPDB_API_KEY",
    "shodan": "SHODAN_API_KEY",
}
SOURCE_LABELS = {
    "virustotal": "VirusTotal",
    "abuseipdb": "AbuseIPDB",
    "shodan": "Shodan",
    "whois": "WHOIS",
    "dns": "DNS",
}
HISTORY_LIMIT = 200

st.set_page_config(page_title="Beepr – IOC enrichment", page_icon="🔎", layout="wide")
st.markdown(ui.CSS, unsafe_allow_html=True)

ss = st.session_state
ss.setdefault("history", [])  # list[Investigation], newest first
ss.setdefault("current", None)  # Investigation shown in the Investigate tab
ss.setdefault("bulk", [])  # list[Investigation] from the last bulk run


def remember(inv: Investigation) -> None:
    ss.history.insert(0, inv)
    del ss.history[HISTORY_LIMIT:]


def inv_key(inv: Investigation) -> str:
    return f"{inv.indicator.value}|{inv.created_at}"


# ---------------------------------------------------------------------------
# Sidebar: sources + key status
# ---------------------------------------------------------------------------

with st.sidebar:
    st.title("🔎 Beepr")
    st.caption("Enrich IPs, domains, URLs and file hashes with threat intelligence.")

    st.subheader("Sources")
    enabled: set[str] = set()
    for name in PROVIDERS:
        label = SOURCE_LABELS.get(name, name)
        key_var = API_KEYS.get(name)
        has_key = key_var is None or settings.get_api_key(key_var) is not None
        help_text = (f"Requires {key_var}" if key_var else "No API key needed")
        if st.checkbox(label, value=has_key, key=f"src-{name}", help=help_text):
            enabled.add(name)
        if key_var and not has_key:
            st.caption(f"– {key_var} not set; source will be skipped")
    skip = set(PROVIDERS) - enabled

    st.divider()
    st.caption(
        "⚠️ VirusTotal may add queried indicators to its dataset. Untick it "
        "before looking up confidential internal indicators."
    )


# ---------------------------------------------------------------------------
# Investigation view (shared by all tabs)
# ---------------------------------------------------------------------------

def render_investigation(inv: Investigation, prefix: str) -> None:
    k = f"{prefix}-{inv_key(inv)}"

    st.markdown(f"#### `{inv.indicator.value}`  ·  {inv.indicator.type}")

    left, right = st.columns([3, 2], gap="large")
    with left:
        st.markdown(ui.hero(inv), unsafe_allow_html=True)
        st.markdown("**Why this score**")
        st.markdown("\n".join(f"- {escape_md(line)}" for line in inv.rationale))
    with right:
        answered = sum(e.status in ("ok", "not_found") for e in inv.enrichments)
        vt = inv.get("virustotal")
        ab = inv.get("abuseipdb")
        c1, c2 = st.columns(2)
        c1.metric("Confidence", f"{inv.confidence} · {inv.confidence_score:.2f}",
                  help="How much the verdict can be trusted (0–1), based on how many "
                       "reputation sources answered and whether they agree.")
        c2.metric("Sources answered", f"{answered}/{len(inv.enrichments)}")
        c3, c4 = st.columns(2)
        c3.metric("VirusTotal detections",
                  f'{vt.data.get("malicious", 0)}/{vt.data.get("total_engines", 0)}'
                  if vt and vt.status == "ok" else "—")
        if inv.indicator.type == "ip":
            c4.metric("AbuseIPDB confidence",
                      f'{ab.data.get("abuse_confidence", 0)}%' if ab and ab.status == "ok" else "—")
        elif inv.indicator.type in ("domain", "url"):
            wh = inv.get("whois")
            age = wh.data.get("age_days") if wh and wh.status == "ok" else None
            if not isinstance(age, int):
                shown = "—"
            elif age < 365:
                shown = f"{age} days"
            else:
                shown = f"{age / 365.25:.1f} yrs"
            c4.metric("Domain age", shown,
                      help=f"{age:,} days since registration" if isinstance(age, int) else None)
        st.markdown("**Score breakdown**")
        st.markdown(ui.breakdown_rows(inv), unsafe_allow_html=True)

    st.markdown("##### Evidence")
    ev = ui.evidence_frame(inv)
    if ev.empty:
        st.caption("No findings contributed to the score.")
    else:
        st.dataframe(ev, hide_index=True, width="stretch", column_config={
            "Points": st.column_config.NumberColumn(format="%+d", width="small"),
            "Finding": st.column_config.TextColumn(width="large"),
        })

    facts = ui.context_facts(inv)
    geo = ui.geo_point(inv)
    if facts or geo:
        st.markdown("##### Infrastructure & context")
        fcol, mcol = st.columns([3, 2], gap="large")
        with fcol:
            if facts:
                st.dataframe(pd.DataFrame(facts, columns=["Field", "Value"]),
                             hide_index=True, width="stretch")
        with mcol:
            if geo:
                st.map(pd.DataFrame([geo]), zoom=3, height=260)

    st.markdown("##### Sources")
    st.dataframe(ui.sources_frame(inv), hide_index=True, width="stretch",
                 column_config={"Detail": st.column_config.TextColumn(width="large")})
    with st.expander("Raw source data"):
        for e in inv.enrichments:
            st.markdown(f"**{SOURCE_LABELS.get(e.source, e.source)}** — {ui.source_label(e.status)}")
            st.json(e.to_dict(), expanded=False)

    st.markdown("##### Analyst notes")

    def _save_notes() -> None:
        inv.notes = ss[f"{k}-notes"]

    st.text_area("Notes", value=inv.notes, key=f"{k}-notes", on_change=_save_notes,
                 label_visibility="collapsed",
                 placeholder="Findings, context, conclusions… (included in exported reports)")

    download_row(inv, k)


def download_row(invs, key: str) -> None:
    cols = st.columns(len(report_gen.FORMATS) + 2)
    mimes = {"json": "application/json", "csv": "text/csv", "pdf": "application/pdf"}
    for col, fmt in zip(cols, report_gen.FORMATS):
        try:
            data = report_gen.render(invs, fmt)
        except Exception as exc:  # noqa: BLE001 – a report failure must not break the page
            col.caption(f"{fmt.upper()} unavailable: {exc}")
            continue
        col.download_button(
            f"⬇ {fmt.upper()}", data=data, mime=mimes[fmt],
            file_name=report_gen.default_filename(invs, fmt),
            key=f"{key}-dl-{fmt}", width="stretch",
        )


def escape_md(text: str) -> str:
    """Stop indicator text (e.g. URLs, underscores) being rendered as markdown."""
    for ch in "\\`*_[]<>#|":
        text = text.replace(ch, "\\" + ch)
    return text


def level_tiles(invs: list[Investigation]) -> None:
    counts = ui.level_counts(invs)
    cols = st.columns(len(counts))
    for col, (level, n) in zip(cols, counts.items()):
        col.markdown(
            f'<div style="font-size:2rem;font-weight:700;font-variant-numeric:tabular-nums">{n}</div>'
            f"{ui.level_badge(level)}",
            unsafe_allow_html=True,
        )


def results_table(invs: list[Investigation], key: str) -> Investigation | None:
    """Overview table; returns the row the user selected (if any)."""
    df = ui.results_frame(invs)
    event = st.dataframe(
        df, hide_index=True, width="stretch", key=key,
        height=min(36 * (len(df) + 1) + 4, 460),
        on_select="rerun", selection_mode="single-row",
        column_config={
            "Score": st.column_config.ProgressColumn(min_value=0, max_value=100, format="%d"),
            "Top finding": st.column_config.TextColumn(width="large"),
        },
    )
    rows = event.selection.rows if event and event.selection else []
    return invs[rows[0]] if rows else None


# ---------------------------------------------------------------------------
# Tabs
# ---------------------------------------------------------------------------

tab_one, tab_bulk, tab_hist = st.tabs(["Investigate", "Bulk analysis", "History"])

with tab_one:
    with st.form("lookup", border=False):
        c1, c2 = st.columns([5, 1], vertical_alignment="bottom")
        value = c1.text_input("Indicator", placeholder="IP, domain, URL, or MD5/SHA1/SHA256 hash")
        submitted = c2.form_submit_button("Investigate", type="primary", width="stretch")
        notes = st.text_input("Notes (optional)", placeholder="e.g. Seen in firewall alert #1234")

    # Deep link: ?q=<indicator> runs a lookup once per page load (e.g. from a SIEM alert)
    deep = st.query_params.get("q")
    if deep and not submitted and ss.get("deep_link_done") != deep:
        ss.deep_link_done = deep
        value, notes, submitted = deep, "", True

    if submitted:
        value = value.strip()
        itype = classify_indicator(value) if value else "unknown"
        if itype == "unknown":
            st.error("Not a recognised indicator. Enter an IPv4/IPv6 address, domain, "
                     "http(s) URL, or an MD5/SHA1/SHA256 hash.")
        else:
            with st.spinner(f"Investigating {itype} {value}…"):
                inv = investigate(value, skip=skip, notes=notes)
            remember(inv)
            ss.current = inv

    if ss.current is not None:
        st.divider()
        render_investigation(ss.current, "one")
    elif not submitted:
        st.info("Enter an indicator above to start an investigation.")

with tab_bulk:
    st.markdown("Upload a **.csv** (an `indicator` column, or the first column) or **.txt** "
                "(one per line), or paste a list.")
    up_col, paste_col = st.columns(2)
    upload = up_col.file_uploader("Indicator file", type=["csv", "txt"])
    pasted = paste_col.text_area("…or paste indicators", height=120)
    delay = st.number_input(
        "Pause between indicators (seconds)", min_value=0.0, max_value=60.0, value=0.0, step=1.0,
        help="Free API tiers are rate-limited (VirusTotal: 4 lookups/min). "
             "Use ~15s to stay under VirusTotal's free quota.",
    )

    values: list[str] = []
    if upload is not None:
        values += parse_indicator_list(upload.getvalue().decode("utf-8", "replace"),
                                       is_csv=upload.name.lower().endswith(".csv"))
    if pasted.strip():
        values += parse_indicator_list(pasted)
    values = list(dict.fromkeys(values))
    invalid = [v for v in values if classify_indicator(v) == "unknown"]
    valid = [v for v in values if v not in invalid]

    if values:
        st.caption(f"{len(valid)} valid indicator(s)"
                   + (f", {len(invalid)} unrecognised will be skipped" if invalid else ""))
        if invalid:
            with st.expander("Unrecognised entries"):
                st.write(invalid)

    if st.button("Run bulk analysis", type="primary", disabled=not valid):
        results: list[Investigation] = []
        bar = st.progress(0.0, text="Starting…")
        for i, v in enumerate(valid, 1):
            bar.progress((i - 1) / len(valid), text=f"[{i}/{len(valid)}] {v}")
            inv = investigate(v, skip=skip)
            results.append(inv)
            remember(inv)
            if delay and i < len(valid):
                time.sleep(delay)
        bar.progress(1.0, text=f"Done – {len(results)} indicator(s) investigated")
        ss.bulk = results

    if ss.bulk:
        st.divider()
        level_tiles(ss.bulk)
        st.write("")
        st.caption("Select a row to see its full investigation.")
        chosen = results_table(sorted(ss.bulk, key=lambda x: -x.risk_score), "bulk-table")
        download_row(ss.bulk, "bulk")
        if chosen is not None:
            st.divider()
            render_investigation(chosen, "bulk")

with tab_hist:
    if not ss.history:
        st.info("No investigations yet this session.")
    else:
        st.caption("Investigations from this browser session, newest first. "
                   "Select a row to reopen it.")
        chosen = results_table(ss.history, "hist-table")
        download_row(ss.history, "hist")
        if st.button("Clear history"):
            ss.history = []
            ss.current = None
            ss.bulk = []
            st.rerun()
        if chosen is not None:
            st.divider()
            render_investigation(chosen, "hist")
