# Beepr

Beepr is a threat-intelligence enrichment tool for security analysts. Give it an IP address, domain, URL or file hash and it will:

1. work out what kind of indicator it is,
2. query VirusTotal, AbuseIPDB and Shodan, and look up WHOIS and DNS records,
3. combine the results into a **0–100 risk score**, a **risk level** (Low / Medium / High / Critical) and a **confidence** rating,
4. explain exactly which findings produced the score, and
5. export the investigation as JSON, CSV or PDF.

You can use it from the command line or through a web dashboard.

## Contents

- [Quick start](#quick-start)
- [Installation](#installation)
- [API keys](#api-keys)
- [Command-line usage](#command-line-usage)
- [Dashboard](#dashboard)
- [Understanding the results](#understanding-the-results)
- [Reports](#reports)
- [Configuration](#configuration)
- [Data handling and privacy](#data-handling-and-privacy)
- [Troubleshooting](#troubleshooting)
- [Development](#development)
- [Project background and roadmap](#project-background-and-roadmap)

---

## Quick start

```bash
git clone <repo-url> beepr && cd beepr
python -m venv .venv
.venv\Scripts\activate          # Windows (PowerShell / cmd)
# source .venv/bin/activate     # macOS / Linux
pip install -r requirements.txt
```

This installs the `beepr` command into the virtual environment. Create a file called `.env` in the project folder with your API keys (see [API keys](#api-keys) for other locations):

```ini
VT_API_KEY=your-virustotal-key
ABUSEIPDB_API_KEY=your-abuseipdb-key
SHODAN_API_KEY=your-shodan-key
```

Then investigate something:

```bash
beepr lookup 8.8.8.8      # command line
beepr dashboard           # web dashboard, opens http://localhost:8501
beepr --help              # all commands
```

---

## Installation

**Requirements**

- Python 3.10 or newer (developed and tested on 3.14).
- Internet access to the provider APIs and to WHOIS/DNS servers (outbound TCP 43 for WHOIS, UDP/TCP 53 for DNS).

**Steps**

1. Create and activate a virtual environment so Beepr's packages don't mix with your system Python:

   ```bash
   python -m venv .venv
   .venv\Scripts\activate          # Windows
   source .venv/bin/activate       # macOS / Linux
   ```

2. Install Beepr. From the project folder:

   ```bash
   pip install -r requirements.txt
   ```

   This is the same as `pip install -e ".[dev]"`. It installs the dependencies and an *editable* copy of Beepr, so changes to the source take effect immediately, plus the test tools. It also puts a `beepr` command on your path while the environment is active.

3. Check that it runs (no API keys needed for this):

   ```bash
   beepr --version
   beepr classify example.com
   # domain
   ```

Activate the virtual environment in each new terminal before using `beepr`.

**Installing for everyday use (optional).** To get a `beepr` command that works in any terminal without activating anything, install it with [pipx](https://pipx.pypa.io/) from inside the project folder:

```bash
pipx install .
pipx install --force .     # after pulling changes, to update the installed copy
```

pipx installs a frozen copy, so put your API keys in the [per-user config file](#api-keys) rather than the project folder.

**Running without installing.** From a source checkout, `python main.py <command>` and `streamlit run app.py` still work and behave like `beepr <command>` and `beepr dashboard`.

---

## API keys

Beepr reads API keys and [settings](#configuration) from environment variables, and from `.env` files in these places. If a value is set in more than one place, the higher one in this list wins:

1. **Environment variables** set in your shell or system.
2. **The file named by `BEEPR_ENV_FILE`**, e.g. `BEEPR_ENV_FILE=C:\secure\beepr.env`.
3. **`.env` in the current folder**, or the nearest parent folder that has one. Useful for per-case or per-team keys.
4. **Your per-user config file.** This is the best place for keys when `beepr` is installed with pipx or used from many folders:
   - Windows: `%APPDATA%\beepr\.env` (e.g. `C:\Users\<you>\AppData\Roaming\beepr\.env`)
   - macOS / Linux: `~/.config/beepr/.env` (or `$XDG_CONFIG_HOME/beepr/.env`)
5. **`.env` in the project folder**, when running from a source checkout or editable install.

Run **`beepr config`** to see which files were found, which keys are set, and where reports will be saved. It never prints key values.

A `.env` file looks like this:

```ini
VT_API_KEY=your-virustotal-key
ABUSEIPDB_API_KEY=your-abuseipdb-key
SHODAN_API_KEY=your-shodan-key
```

| Variable | Provider | Used for | Get a key |
|---|---|---|---|
| `VT_API_KEY` | VirusTotal | Antivirus/URL-scanner verdicts for every indicator type | Sign up at virustotal.com, then open your profile → *API key* |
| `ABUSEIPDB_API_KEY` | AbuseIPDB | Abuse reports and confidence score for IPs | Sign up at abuseipdb.com → *Account* → *API* |
| `SHODAN_API_KEY` | Shodan | Open ports, services, known CVEs, hosting and location for IPs | Sign up at shodan.io → *Account* |

**Every key is optional.** If a key is missing, that source is marked *skipped* and the rest of the investigation still runs. Missing sources never raise the risk score, but they do lower the confidence rating (see [Confidence](#confidence)).

WHOIS and DNS need no keys.

**Free-tier limits.** Free API plans are rate-limited. VirusTotal's public API allows 4 lookups per minute and 500 per day; AbuseIPDB's free plan allows 1,000 checks per day. Check each provider's current terms. When you hit a limit the source shows as *failed* with "rate limit exceeded (HTTP 429)", and Beepr carries on without it.

> **Keep `.env` out of version control.** It is listed in `.gitignore`. If keys were ever committed, rotate them with the provider. Removing the file from a later commit does not remove it from the history.

---

## Command-line usage

Run `beepr <command>` from any folder. Add `-h` to any command for its built-in help (`beepr -h`, `beepr lookup -h`).

### Supported indicators

| Type | Example | Notes |
|---|---|---|
| IPv4 / IPv6 address | `203.0.113.66`, `2001:db8::1` | |
| Domain | `example.com` | Case-insensitive |
| URL | `https://example.com/login.php` | Must start with `http://` or `https://` |
| MD5 / SHA-1 / SHA-256 hash | `44d88612fea8a8f36de82e1278abb02f` | 32 / 40 / 64 hex characters |

**Defanged indicators are not recognised.** Re-fang them before use: `hxxp://evil[.]com` → `http://evil.com`.

Which sources run depends on the type:

| Type | VirusTotal | AbuseIPDB | Shodan | WHOIS | DNS |
|---|:-:|:-:|:-:|:-:|:-:|
| IP | ✓ | ✓ | ✓ | | ✓ (reverse lookup) |
| Domain / URL | ✓ | | | ✓ | ✓ (A, AAAA, MX, NS, TXT) |
| File hash | ✓ | | | | |

All applicable sources are queried in parallel; a typical lookup takes a few seconds.

### `lookup` – investigate one indicator

```bash
beepr lookup <indicator> [options]
```

| Option | What it does |
|---|---|
| `--json` | Print the full investigation as JSON instead of the text summary |
| `--notes "text"` | Attach analyst notes; they are included in reports and JSON |
| `--skip <source>` | Don't query a source. Repeat for several: `--skip virustotal --skip shodan`. Sources: `virustotal`, `abuseipdb`, `shodan`, `whois`, `dns` |
| `--report json\|csv\|pdf` | Also save a report file |
| `--out <path>` | Where to save the report. Only used together with `--report`; default is `reports/beepr_<indicator>_<timestamp>.<format>` in the current folder |

**Examples**

```bash
beepr lookup 203.0.113.66
beepr lookup https://login-example.test/verify --notes "Phishing email, ticket 4411"
beepr lookup 203.0.113.66 --report pdf
beepr lookup 203.0.113.66 --report pdf --out C:\cases\4411\ip-report.pdf
beepr lookup evil.example --json > evil.json
beepr lookup intranet.corp.local --skip virustotal
```

**Example output** (abridged sample data)

```text
Indicator  : 203.0.113.66
Type       : ip
Risk       : Critical (100/100)
Confidence : High (1.00)
Why        :
  - +45 High VirusTotal detections: 14/92 engines flag it malicious; threat label 'trojan.cobaltstrike'
  - +40 Very high AbuseIPDB abuse confidence (100%) from 412 reports by 96 distinct reporters
  - +3 2 VirusTotal engine(s) flag it suspicious
  - +10 Independent sources agree on malicious activity (abuseipdb, virustotal)
  - +9 Commonly-abused services exposed to the internet: 445/SMB, 3389/RDP, 4444/Metasploit default
  - +8 Tor exit node (anonymising infrastructure, not malicious by itself) [reported by abuseipdb, shodan; counted once]
  - +8 6 known CVE(s) on exposed services (CVE-2019-0708, CVE-2017-0144, ...)
  - Infrastructure findings capped at 20 points (raw 25): unusual infrastructure alone is not evidence of malice
Sources    :
  virustotal  ok          14 malicious / 2 suspicious of 92 engines; owner BadHost LLC
  abuseipdb   ok          confidence 100%, 412 reports; Data Center/Web Hosting/Transit, BadHost LLC
  shodan      ok          ports [22, 445, 3389, 4444, 8080]; 6 CVEs; BadHost LLC, Netherlands
  dns         ok          PTR: vps-203-0-113-66.badhost.example
Notes      : FW alert 4411
```

How to read it:

- **Risk** is the level and the score out of 100.
- **Confidence** is how far you can trust that verdict (see [Confidence](#confidence)).
- **Why** lists every finding with the points it added, largest malicious evidence first. Lines without a `+` are explanations (caps, missing sources) and add nothing.
- **Sources** shows what each provider returned, or why it didn't (see [Source statuses](#source-statuses)).

### `bulk` – investigate a list

```bash
beepr bulk <file> [--skip <source>] [--report json|csv|pdf] [--out <path>]
```

The file can be:

- **`.txt`**: one indicator per line. Blank lines and lines starting with `#` are ignored.
- **`.csv`**: Beepr uses the column headed `indicator` (any letter case). Without such a header it uses the first column, and skips the first row if it doesn't look like an indicator. Other columns are ignored.

Duplicates are removed (first occurrence kept), and entries Beepr can't classify are listed as skipped. Each result prints as it finishes:

```text
[1/3] 203.0.113.66                                  Critical 100  conf=High
[2/3] evil.example                                  Medium    48  conf=High
[3/3] 198.51.100.7                                  Critical 100  conf=High
Report written: reports\beepr_bulk_3_20261209T194153Z.csv
```

A bulk run **always writes a report**: CSV by default, or the format you give with `--report`.

Example input files:

```text
# iocs.txt
203.0.113.66
evil.example
https://evil.example/payload.exe
44d88612fea8a8f36de82e1278abb02f
```

```csv
indicator,source,comment
203.0.113.66,firewall,blocked outbound 4444
evil.example,proxy,newly seen
```

> **Rate limits in bulk runs.** The CLI does not pause between indicators, so with free API keys a list longer than a few entries will hit VirusTotal's 4-per-minute limit, and later rows will show VirusTotal as *failed* (lower confidence, not higher risk). For larger lists, use the dashboard's **Bulk analysis** tab with a 15-second pause, or split the file.

### `classify` – check an indicator's type (offline)

```bash
beepr classify 44d88612fea8a8f36de82e1278abb02f
# md5
```

Prints `ip`, `domain`, `url`, `md5`, `sha1`, `sha256` or `unknown`. No API calls are made, so this is a safe way to test input before a lookup.

### `config` – check your setup

```bash
beepr config
```

```text
API keys:
  VT_API_KEY         set
  ABUSEIPDB_API_KEY  set
  SHODAN_API_KEY     missing
.env files (highest priority first):
  not found  C:\Users\you\AppData\Roaming\beepr\.env
  loaded     D:\tools\beepr\.env
Per-user config file : C:\Users\you\AppData\Roaming\beepr\.env
Reports directory    : C:\cases\4411\reports
HTTP timeout/retries : 20s / 2
```

Shows which API keys are set (never their values), which `.env` files were found, and where reports will be written. Run this first when a source shows as *skipped* or keys aren't being picked up.

### `dashboard` – start the web interface

```bash
beepr dashboard [--port 8501] [--host 127.0.0.1] [--no-browser]
```

See [Dashboard](#dashboard).

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Investigation completed, **whatever the risk level**. Use the `--json` output (`risk_level`, `risk_score`) to act on the verdict in scripts |
| `1` | The indicator could not be classified, or a bulk file contained no indicators |
| `2` | Invalid command-line usage (unknown option, missing argument) |

Scripting example (PowerShell):

```powershell
$r = beepr lookup 203.0.113.66 --json | ConvertFrom-Json
if ($r.risk_level -in 'High','Critical') { Write-Host "Escalate: $($r.rationale[0])" }
```

---

## Dashboard

```bash
beepr dashboard
```

Your browser opens at **http://localhost:8501**. Stop the server with `Ctrl+C` in the terminal.

| Option | What it does |
|---|---|
| `--port <n>` | Serve on another port (default 8501), e.g. if 8501 is taken |
| `--host <address>` | Network address to listen on (default `127.0.0.1`, this machine only) |
| `--no-browser` | Don't open a browser window automatically |

By default the dashboard only accepts connections from your own machine. It runs lookups with **your** API keys, so think before using `--host 0.0.0.0` to share it on a network: anyone who can reach it can use your quota, and the dashboard has no login.

API keys and settings are found the same way as for the CLI (see [API keys](#api-keys)), relative to the folder you start it from.

### Sidebar: sources

Untick a source to leave it out of all lookups in this session. Sources without a configured API key start unticked, with a note saying which variable is missing. Untick **VirusTotal** before looking up anything confidential (see [Data handling](#data-handling-and-privacy)).

### Investigate tab

1. Enter an indicator, optionally add notes, and click **Investigate**.
2. The results page shows, from top to bottom:
   - **Score and level**: the score out of 100, a coloured level badge, and a meter marked with the level boundaries.
   - **Why this score**: the same explanation as the CLI's *Why* list.
   - **Confidence, Sources answered, VirusTotal detections** and either **AbuseIPDB confidence** (IPs) or **Domain age** (domains/URLs).
   - **Score breakdown**: points from malicious evidence, infrastructure (out of its 20-point cap), the corroboration bonus, and anything that lowered the score.
   - **Evidence**: one row per finding, with category, points, sources and when the provider observed it.
   - **Infrastructure & context**: organisation, ASN, country, open ports, reverse DNS, registrar, domain age and similar, plus a map when Shodan has a location.
   - **Sources**: each provider's status, a summary or error message, and how long it took. Expand **Raw source data** to see exactly what each provider returned.
   - **Analyst notes**: type findings and conclusions here. They are saved with the investigation and included in exported reports.
   - **Download buttons**: JSON, CSV or PDF of this investigation.

**Direct links.** Opening `http://localhost:8501/?q=<indicator>` runs a lookup straight away, for example `http://localhost:8501/?q=203.0.113.66`. You can use this to link from alert tickets or SIEM dashboards. URLs passed this way must be URL-encoded.

### Bulk analysis tab

1. Upload a `.csv` or `.txt` file (same formats as the [`bulk` command](#bulk--investigate-a-list)) and/or paste indicators into the text box. Both are combined.
2. Check the count line: it shows how many entries are valid and lists any that aren't recognised.
3. Set **Pause between indicators**. With free API keys use about **15 seconds** to stay within VirusTotal's limit; with paid keys leave it at 0.
4. Click **Run bulk analysis**. A progress bar shows which indicator is running. Keep the tab open until it finishes.
5. Results show a count per risk level and a table sorted by score. **Select a row** to open its full investigation below the table. The download buttons export the whole batch.

### History tab

Lists every investigation from the current browser session, newest first (up to 200). Select a row to reopen it, download everything, or click **Clear history**.

History is kept in memory only: it is lost when you close or refresh the browser tab, or restart the server. Download reports for anything you need to keep.

---

## Understanding the results

### Risk levels

| Level | Score | Typical meaning |
|---|---|---|
| **Low** | 0–24 | No meaningful malicious evidence. May still have unusual infrastructure |
| **Medium** | 25–49 | Some malicious evidence from one source, e.g. a handful of AV detections. Worth a closer look |
| **High** | 50–74 | Solid malicious evidence, usually from more than one finding |
| **Critical** | 75–100 | Strong malicious evidence, typically confirmed by independent sources |

### How the score is built

Every finding is an **evidence item** in one of three categories:

| Category | Examples | Points |
|---|---|---|
| **Malicious**: someone has seen it do harm | VirusTotal engines flag it; AbuseIPDB abuse confidence; Shodan tags such as `malware` or `c2` | Up to 45 per finding; no cap |
| **Infrastructure**: unusual, but not harmful in itself | Risky services exposed (RDP, SMB, Telnet, databases…); known CVEs; Tor exit node; domain registered in the last 90 days | Capped at **20 in total** |
| **Mitigating**: points the other way | IP is on AbuseIPDB's whitelist | Subtracts points |

Rules applied on top:

- **No double counting.** If two sources report the same thing (e.g. both AbuseIPDB and Shodan say "Tor exit node"), it counts once and both sources are credited.
- **Infrastructure alone stays Low.** The 20-point cap means an IP with open RDP and a dozen CVEs but no bad reputation cannot go above Low.
- **Corroboration bonus.** When two or more independent sources report malicious evidence, +10 points.
- **Missing data never adds risk.** A failed, skipped or rate-limited source adds nothing. It lowers confidence instead.

Main point values:

| Finding | Points |
|---|---|
| VirusTotal malicious detections: 1–2 / 3–4 / 5–9 / 10+ engines | 12 / 25 / 35 / 45 |
| VirusTotal suspicious detections: 1–2 / 3+ engines | 3 / 6 |
| AbuseIPDB confidence: 25–49% / 50–74% / 75–89% / 90%+ | 10 / 20 / 30 / 40 |
| Shodan malicious tag (`malware`, `c2`, `compromised`, `botnet`) | 20 |
| Risky exposed services (3 points each) | up to 9 |
| Known CVEs: 1–4 / 5+ | 5 / 8 |
| Tor exit node | 8 |
| Domain age: under 30 days / 30–89 days | 10 / 4 |
| AbuseIPDB whitelist | −10 |

### Confidence

Confidence (0.00–1.00, shown as **Low**, **Medium** or **High**) tells you how much the verdict can be trusted. It is *not* a second risk score: a **Low risk / High confidence** result means "checked thoroughly and found clean", while **Low risk / Low confidence** means "we couldn't check properly".

It goes up when:

- more of the reputation sources for that indicator type answered (VirusTotal and AbuseIPDB for IPs; VirusTotal for everything else),
- independent sources agree, or a single source gives strong evidence,
- every reputation source answered and none flagged it.

It goes down for weak evidence from only one source. **If confidence is Low, treat the verdict as provisional**: check the Sources list for what failed, fix it (key, rate limit, network) and run the lookup again.

### Source statuses

| Status | Dashboard label | Meaning | Effect |
|---|---|---|---|
| `ok` | ● answered | Provider returned data | Findings are scored |
| `not_found` | ○ no record | Provider has never seen this indicator | Counts as an answer; adds no points. Common for new or internal indicators |
| `skipped` | – skipped | Turned off by you, or no API key set | Lowers confidence if it's a reputation source |
| `error` | ✕ failed | Timeout, rate limit, rejected key, provider outage | Lowers confidence if it's a reputation source; the error text says why |

### Timestamps

Every evidence item records **when the provider observed it**: VirusTotal's last analysis date, AbuseIPDB's last report, Shodan's last scan, WHOIS creation date. This lets you judge whether evidence is current. A detection from two years ago on a cloud IP that has changed hands since may no longer mean anything. Each source also records when Beepr fetched it. All times are UTC.

---

## Reports

| Format | Best for | Contents |
|---|---|---|
| **JSON** | Archiving, scripts, feeding other tools | Everything: verdict, rationale, evidence, score breakdown, notes, and each source's normalised data, status and timings |
| **CSV** | Spreadsheets, bulk results | One row per indicator: level, score, confidence, key VirusTotal/AbuseIPDB/Shodan figures, country, organisation, domain age, which sources succeeded or failed, rationale and notes |
| **PDF** | Tickets, handover, management | Readable report: verdict, *why this score*, evidence table, source table and analyst notes. One page section per indicator |

- **CLI**: `--report <format>` (and optionally `--out <path>`). Bulk runs always write a report (CSV by default).
- **Dashboard**: download buttons under each investigation, under bulk results and in History.
- Default location: a `reports/` folder inside the folder you run `beepr` from (change it with `BEEPR_REPORTS_DIR`), named `beepr_<indicator>_<UTC timestamp>.<format>` (or `beepr_bulk_<count>_...` for several). The folder is created if needed. `beepr config` shows the current location.

Reports can contain sensitive indicators and notes. Store and share them according to your organisation's rules.

---

## Configuration

Optional settings. Set them as environment variables or in any `.env` file Beepr loads (see [API keys](#api-keys) for the locations and priority order):

| Variable | Default | Purpose |
|---|---|---|
| `BEEPR_HTTP_TIMEOUT` | `20` | Seconds to wait for each provider API request |
| `BEEPR_HTTP_RETRIES` | `2` | Retries for timeouts, connection errors and provider 5xx errors (rate limits are not retried) |
| `ABUSEIPDB_MAX_AGE_DAYS` | `90` | How many days of AbuseIPDB reports to consider |
| `BEEPR_REPORTS_DIR` | `./reports` | Default folder for saved reports (relative paths are relative to where you run `beepr`) |
| `BEEPR_ENV_FILE` | *(unset)* | Path to an extra `.env` file to load first. Must be set as a real environment variable, not inside a `.env` file |

Dashboard port, address and browser options are flags on `beepr dashboard`. When you run `streamlit run app.py` from a source checkout, Streamlit reads `.streamlit/config.toml` in the project folder instead.

---

## Data handling and privacy

- **VirusTotal may add indicators you look up to its dataset**, where other VirusTotal users can see them. Don't send confidential internal indicators (internal hostnames, private URLs, hashes of in-house files) without checking your organisation's data-handling rules. Use `--skip virustotal` or untick it in the dashboard.
- Beepr only **looks up** existing data. It never uploads files or submits URLs for scanning.
- Shodan is used only through its **passive** host lookup, which returns data Shodan already holds. Beepr never asks Shodan, or anything else, to scan a target.
- AbuseIPDB and Shodan also receive the IPs you look up, and WHOIS and DNS queries go to public servers. **Private and internal IP addresses** (10.x, 172.16–31.x, 192.168.x) are accepted but external sources will know nothing useful about them. Skip external sources for those.
- Nothing is stored except the report files you choose to save, and the dashboard history held in memory for the session.

---

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `beepr: command not found` / `'beepr' is not recognized` | The virtual environment isn't active (`.venv\Scripts\activate`), or Beepr isn't installed (`pip install -r requirements.txt`). With pipx, run `pipx ensurepath` and open a new terminal |
| `AuthError: ... API key rejected (HTTP 401)` | The key is wrong, expired or revoked. Check for extra spaces or quotes in `.env` and copy it again from the provider's site. Run `beepr config` to check which `.env` file is being used. A key set in an environment variable overrides any `.env` file |
| `... rate limit exceeded (HTTP 429)` | Free-tier quota used up. Wait a minute (VirusTotal) or until the daily reset, add a pause in dashboard bulk runs, or use a paid key |
| `... not set in environment / .env` (status *skipped*) | No key found for that source. Run `beepr config` to see where Beepr is looking, add the key to one of those files, and restart the dashboard if it's running |
| `request timed out` / `connection failed` | Network, proxy or firewall is blocking the provider. Try again; raise `BEEPR_HTTP_TIMEOUT` for slow links |
| WHOIS *failed* or *no record* | Some registries rate-limit or hide WHOIS data, and some TLDs aren't supported. Outbound TCP port 43 may be blocked. This only affects domain age and context, not reputation |
| DNS shows nothing | The domain doesn't resolve (it may be taken down), or your resolver blocks it (some corporate DNS filters malicious domains). Not resolving is not counted as evidence |
| `Error: Could not classify indicator` | Not a supported format. Check for defanging (`[.]`, `hxxp`), stray spaces or quotes, or a URL without `http://`/`https://`. Test with `beepr classify <value>` |
| `ModuleNotFoundError` | The virtual environment isn't active, or Beepr isn't installed. Activate `.venv` and run `pip install -r requirements.txt` |
| Reports end up in an unexpected folder | They go to `reports/` under the folder you ran `beepr` from. Use `--out`, or set `BEEPR_REPORTS_DIR` for a fixed location |
| Garbled characters (`�`) in CLI output on Windows | The console isn't using UTF-8. Use Windows Terminal, or run `set PYTHONIOENCODING=utf-8` (cmd) / `$env:PYTHONIOENCODING="utf-8"` (PowerShell) |
| `Port 8501 is already in use` | Another dashboard or Streamlit app is running. Stop it, or use `beepr dashboard --port 8600` |
| Dashboard history disappeared | History lives in the browser session; refreshing the page or restarting the server clears it. Download reports to keep results |
| Low confidence on everything | Usually the VirusTotal/AbuseIPDB keys are missing or rejected. Look at the **Sources** section of any result |

---

## Development

Run the tests (no network access or API keys needed; all provider calls are mocked):

```bash
python -m pytest
```

### Layout

| Path | Role |
|---|---|
| `pyproject.toml` | Package metadata, dependencies and the `beepr` command entry point |
| `src/beepr/cli.py` | Command-line interface (`beepr`) |
| `src/beepr/dashboard.py` | Streamlit dashboard (`beepr dashboard`) |
| `main.py`, `app.py` | Shims for running from a checkout without installing |
| `src/beepr/modules/enrichment.py` | Pipeline: classify → run applicable providers in parallel → score |
| `src/beepr/modules/virustotal.py`, `abuseipdb.py`, `shodan_client.py` | Provider clients (lookup + normalise) |
| `src/beepr/modules/whois_dns.py`, `dns_enrichment.py` | WHOIS, forward DNS, reverse DNS |
| `src/beepr/modules/http_client.py` | Shared HTTP: retries, timeouts, rate-limit/auth/not-found handling |
| `src/beepr/modules/risk.py` | Scoring and correlation engine |
| `src/beepr/modules/report_gen.py` | JSON / CSV / PDF export |
| `src/beepr/modules/input_validator.py` | Indicator classification and list parsing |
| `src/beepr/modules/models.py` | Indicator, EnrichmentResult and Investigation data classes |
| `src/beepr/ui/components.py` | Dashboard display helpers (pure functions, unit-tested) |
| `src/beepr/config/settings.py` | Configuration and API-key loading |
| `tests/` | Test suite |

Add dependencies in `pyproject.toml` (not `requirements.txt`, which just installs the project). The version number lives in `src/beepr/__init__.py`.

To add a provider: write a client module with a lookup function and an `extract_*` normaliser, register it in `PROVIDERS` in `enrichment.py`, and add an evidence extractor to `EXTRACTORS` in `risk.py`.

---

## Project background and roadmap

The original project brief, kept for reference.

### **Project objectives**

The application should:
- Accept IP addresses, domains, URLs, and file hashes.
- Query external threat intelligence APIs.
- Collect reputation and threat information.
- Enrich indicators with WHOIS, DNS, geolocation, and hosting information.
- Calculate an overall risk score.
- Categorize indicators as Low, Medium, High, or Critical risk.
- Generate downloadable JSON, CSV, or PDF reports.
- Maintain a history of previous investigations.

**Example use case**:
An analyst receives a suspicious IP address from a firewall alert. They enter it into your application. 

Application:
- Validates the IP address.
- Queries VirusTotal for reputation information.
- Queries Shodan for exposed services and infrastructure metadata.
- Retrieves WHOIS and DNS information.
- Correlates the results.
- Calculates a risk score.
- Generates a report explaining why the IP is suspicious.

### Development Roadmap


#### Priorities

##### Essential
- Virustotal
- Shodan 
- WHOIS
- DNS and AbuseIPDB
- <b>Risk scoring and correlation engine</b>

important detail: VirusTotal API v3 supports IP, domain, URL, and file lookups. Its API documentation also warns that queried indicators may be added to its dataset, so don't submit confidential internal indicators without considering your organization's data-handling requirements

##### High
- Streamlit dashboard and report exports

###### Bonus/Not needed for a while
- SQLite history
- Caching
- Automated tests

##### Risk scoring:

Avoid counting the same underlying intelligence finding twice.
Missing API data should not automatically increase risk.
Distinguish between malicious evidence and merely unusual infrastructure.
Include confidence and source timestamps.
Explain exactly why a score was assigned.
For example, an IP with a high VirusTotal detection ratio and a high AbuseIPDB confidence score should receive a higher risk assessment than an IP with only an unusual open port.

##### Additional features to make this an impressive project
Once the basic application works, consider adding these features:

- IOC bulk analysis: Upload a CSV containing hundreds of indicators and enrich them in batches.

- MITRE ATT&CK mapping: Associate intelligence findings with relevant ATT&CK techniques where evidence supports it.

- Threat correlation: Identify relationships between suspicious IPs, domains, and file hashes.

- Historical tracking: Compare current reputation against previous investigations.

- API failure handling: Handle rate limits, unavailable providers, timeouts, and missing data.

- Investigation notes: Allow analysts to document findings and conclusions.

- Confidence scoring: Distinguish between strong evidence and weak indicators.

<b>For Shodan, start with its passive host lookup API rather than active scanning. Its documentation explains host lookups and available infrastructure metadata</b>
