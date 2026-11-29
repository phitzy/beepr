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