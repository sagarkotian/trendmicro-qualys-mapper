# Trend Micro IPS and Qualys VMDR Mapper

tmq-map collects Trend Micro Deep Security IPS rules, maps their CVEs to the
Qualys KnowledgeBase and Host Detection APIs, and creates review-ready Excel
reports.

## What changed in 1.0

- Explicit correlate, inventory, and doctor commands.
- Full-estate work requires --all; invalid IPs fail instead of widening scope.
- --refresh-detections refreshes data without discarding the current response.
- Host Detection cache entries are isolated by Qualys platform and account.
- KnowledgeBase refreshes use staging tables and an atomic swap.
- Active Qualys findings are the default; including Fixed is explicit.
- Mixed Trend Micro modes are reported as partial coverage with per-mode counts.
- Global Trend Micro rules and Qualys metadata are bulk-loaded and indexed.
- Excel output is streamed, written atomically, formula-safe, and includes a
  Summary worksheet.

## Requirements

- Python 3.10 or later
- Network access to Trend Micro Deep Security Manager and Qualys
- Read-only API credentials for the required endpoints

Install:

~~~powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
~~~

For development:

~~~powershell
python -m pip install -e ".[dev]"
~~~

## Credentials

Use environment variables or the secure interactive prompts:

~~~powershell
$env:DSM_URL = "https://DSM_SERVER:4119/api"
$env:DSM_API_KEY = "YOUR_DSM_API_KEY"
$env:DSM_API_VERSION = "v1"
$env:QUALYS_URL = "https://qualysapi.qualys.eu"
$env:QUALYS_USERNAME = "YOUR_QUALYS_USERNAME"
$env:QUALYS_PASSWORD = "YOUR_QUALYS_PASSWORD"
$env:QUALYS_COMMON_KB_FILE = "C:\DSMReports\Cache\qualys_knowledgebase.sqlite"
~~~

Avoid passing passwords or API keys on the command line because they can appear
in shell history and process listings.

## Preflight check

Validate credentials, TLS, API access, and the local KB before a long run:

~~~powershell
tmq-map doctor
~~~

## TLS and self-signed certificates

The safest way to connect to a server that uses a private or self-signed
certificate is to supply its PEM certificate or internal CA chain:

~~~powershell
tmq-map doctor --dsm-ca-bundle C:\Certificates\dsm-ca.pem
tmq-map correlate --ip 10.131.17.156 --dsm-ca-bundle C:\Certificates\dsm-ca.pem
~~~

The bundle paths can also be configured once with `DSM_CA_BUNDLE` and
`QUALYS_CA_BUNDLE` environment variables.

For temporary testing, disable certificate verification for one service:

~~~powershell
tmq-map doctor --dsm-insecure
tmq-map correlate --ip 10.131.17.156 --dsm-insecure
~~~

If both DSM and Qualys use untrusted certificates, `--insecure` disables
verification for both APIs. Insecure mode still uses HTTPS, but it cannot
verify the server identity and should only be used on a trusted network.

## Correlation report

One IP:

~~~powershell
tmq-map correlate --ip 10.131.17.156 --refresh-detections --ip-cve-instances --output C:\DSMReports\10.131.17.156_Correlation.xlsx
~~~

Multiple IPs can be supplied by repeating --ip, using comma-separated values,
or using --ip-file.

Full estate:

~~~powershell
tmq-map correlate --all --output C:\DSMReports\Full_Estate_Correlation.xlsx
~~~

By default, Qualys requests only New, Active, and Re-Opened findings. To include
historical fixed findings:

~~~powershell
tmq-map correlate --ip 10.131.17.156 --finding-status all
~~~

The default granularity is one row per IP and QID. Preserve the relationship
between port, protocol, and status with:

~~~powershell
tmq-map correlate --ip 10.131.17.156 --granularity instance
~~~

Correlation workbook sheets:

- Summary
- Trend Micro Computer Rules
- Qualys Correlation
- optional IP CVE Instances
- Errors

## Rule inventory

Selected IP:

~~~powershell
tmq-map inventory --ip 10.131.17.156 --output C:\DSMReports\10.131.17.156_Rule_Inventory.xlsx
~~~

Full DSM estate:

~~~powershell
tmq-map inventory --all --output C:\DSMReports\Full_Estate_Rule_Inventory.xlsx
~~~

When the local Qualys KB is fresh, inventory mode does not prompt for Qualys
credentials or call Host Detection.

Inventory workbook sheets:

- Summary
- Trend Micro Rule Inventory
- Qualys KB Inventory
- Errors

## Cache behavior

--detection-cache-hours 4 reuses Host Detection data for four hours.
--refresh-detections ignores prior entries but still uses and stores responses
downloaded during the current run.

The cache source fingerprint includes the Qualys hostname and username. A KB
bound to a different Qualys source is rejected; use a separate --common-kb
file for each subscription.

The full KB is refreshed when:

- --refresh-kb is supplied;
- the KB is empty; or
- it is older than --kb-max-age-hours.

Refreshes do not modify active KB tables until the complete XML document has
been parsed successfully.

## Existing commands

trendmicro_qualys_reworked_v12.py remains as a compatibility wrapper and prints
a deprecation warning. New automation should use tmq-map.

Existing reports are not overwritten unless --overwrite is supplied.

## Development checks

~~~powershell
python -m pytest
python -m ruff check .
python -m mypy tmq_mapper
~~~

Do not commit credentials, vulnerability reports, logs, caches, or customer
data. Review generated reports before operational use because API fields and
permissions can vary by DSM version and Qualys subscription.

