# **Project objectives**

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

# Development Roadmap


## Priorities

### Essential
- Virustotal
- Shodan 
- WHOIS
- DNS and AbuseIPDB
- <b>Risk scoring and correlation engine</b>

important detail: VirusTotal API v3 supports IP, domain, URL, and file lookups. Its API documentation also warns that queried indicators may be added to its dataset, so don't submit confidential internal indicators without considering your organization's data-handling requirements

### High
- Streamlit dashboard and report exports

#### Bonus/Not needed for a while
- SQLite history
- Caching
- Automated tests

### Risk scoring:

Avoid counting the same underlying intelligence finding twice.
Missing API data should not automatically increase risk.
Distinguish between malicious evidence and merely unusual infrastructure.
Include confidence and source timestamps.
Explain exactly why a score was assigned.
For example, an IP with a high VirusTotal detection ratio and a high AbuseIPDB confidence score should receive a higher risk assessment than an IP with only an unusual open port.

### Additional features to make this an impressive project
Once the basic application works, consider adding these features:

- IOC bulk analysis: Upload a CSV containing hundreds of indicators and enrich them in batches.

- MITRE ATT&CK mapping: Associate intelligence findings with relevant ATT&CK techniques where evidence supports it.

- Threat correlation: Identify relationships between suspicious IPs, domains, and file hashes.

- Historical tracking: Compare current reputation against previous investigations.

- API failure handling: Handle rate limits, unavailable providers, timeouts, and missing data.

- Investigation notes: Allow analysts to document findings and conclusions.

- Confidence scoring: Distinguish between strong evidence and weak indicators.

<b>For Shodan, start with its passive host lookup API rather than active scanning. Its documentation explains host lookups and available infrastructure metadata</b>

# Usage

```bash
pip install -r requirements.txt
# .env: VT_API_KEY, SHODAN_API_KEY, ABUSEIPDB_API_KEY (any missing key = that source is skipped)

python main.py lookup 8.8.8.8                       # human-readable verdict + reasons
python main.py lookup evil.example --json           # full investigation as JSON
python main.py lookup 1.2.3.4 --report pdf --notes "FW alert #123"
python main.py lookup internal.corp --skip virustotal  # don't send confidential IOCs to VT
python main.py bulk iocs.csv --report csv           # .txt (one per line) or .csv ("indicator" column)
python -m pytest                                    # tests (no network)

streamlit run app.py                                # dashboard at http://localhost:8501
```

### Dashboard

- **Investigate** – one indicator: risk score and level, confidence, the reasons behind every point, an evidence table with timestamps, infrastructure/geo context, per-source status, analyst notes, and JSON/CSV/PDF downloads.
- **Bulk analysis** – upload a .csv/.txt or paste a list; results are ranked by score with per-level counts. Use the pause setting to stay under free-tier rate limits (VirusTotal: 4/min).
- **History** – every investigation in the current browser session (SQLite persistence is on the roadmap).
- Sources can be switched off in the sidebar (e.g. untick VirusTotal for confidential indicators).
- Deep link: `http://localhost:8501/?q=<indicator>` runs a lookup straight away (handy from a SIEM alert).

Reports are written to `reports/` unless `--out` is given.

## Layout

| Module | Role |
|---|---|
| `modules/enrichment.py` | Pipeline: classify → run applicable providers in parallel → score |
| `modules/virustotal.py`, `abuseipdb.py`, `shodan_client.py` | Reputation / infrastructure providers (lookup + normalize) |
| `modules/whois_dns.py`, `dns_enrichment.py` | WHOIS, forward DNS, reverse DNS |
| `modules/http_client.py` | Shared HTTP: retries, timeouts, rate-limit / auth / not-found mapping |
| `modules/risk.py` | Scoring + correlation engine |
| `modules/report_gen.py` | JSON / CSV / PDF export |
| `app.py`, `ui/components.py` | Streamlit dashboard and its (testable) display helpers |

## How scoring works

Each provider result is turned into *evidence items* (`malicious`, `infrastructure` or `mitigating`), each with a key, points, sources and a timestamp.

- Same finding from several sources (e.g. Tor from AbuseIPDB and Shodan) is merged and counted once.
- Infrastructure findings (exposed ports, CVEs, young domain, Tor) are capped at 20 points, so they alone stay **Low**.
- Two or more independent sources with malicious evidence add a +10 corroboration bonus.
- Failed / skipped / rate-limited providers never add points; they lower **confidence** instead.
- Levels: Low < 25 ≤ Medium < 50 ≤ High < 75 ≤ Critical.
