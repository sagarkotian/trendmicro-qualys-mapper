# Trend Micro IPS and Qualys VMDR Correlation

Python utility for collecting Trend Micro Deep Security IPS rule data, correlating rule CVEs with Qualys KnowledgeBase and Host Detection data, and exporting structured Excel reports.

## Features

- Retrieves Trend Micro computer and contextual IPS rule details.
- Maps Trend Micro `detectOnly` values correctly:
  - `true` = Detect Only
  - `false` = Prevent
- Downloads and reuses a shared Qualys KnowledgeBase in SQLite.
- Uses Qualys API v4 for KnowledgeBase and Host Detection.
- Correlates findings using IP address and overlapping CVEs.
- Reports `Present in Both`, `Qualys Only`, `Trend Micro Only`, and `Trend Micro Only - No CVE Available`.
- Optionally creates one unique row per IP address and CVE.
- Supports complete Trend Micro rule inventory mapped against the Qualys KnowledgeBase.
- Supports full-estate or selected-IP rule inventory.
- Retrieves more than 5,000 Trend Micro rules using ID-based search pagination.
- Displays terminal progress for long operations.
- Records processing errors in an Excel worksheet.

## Requirements

- Python 3.10 or later
- Network access to Trend Micro Deep Security Manager and the Qualys API platform
- API credentials with appropriate read permissions

Install dependencies:

```powershell
python -m pip install -r requirements.txt
```

## Environment variables

```powershell
$env:DSM_URL = "https://DSM_SERVER:4119/api"
$env:DSM_API_KEY = "YOUR_DSM_API_KEY"
$env:DSM_API_VERSION = "v1"

$env:QUALYS_URL = "https://qualysapi.qualys.eu"
$env:QUALYS_USERNAME = "YOUR_QUALYS_USERNAME"
$env:QUALYS_PASSWORD = "YOUR_QUALYS_PASSWORD"

$env:QUALYS_COMMON_KB_FILE = "C:\DSMReports\Cache\qualys_knowledgebase.sqlite"
```

Do not commit credentials, vulnerability reports, logs, caches, or customer data to Git.

## Standard IP correlation

```powershell
python .\trendmicro_qualys_reworked_v12.py `
    --ip "10.131.17.156" `
    --common-kb "C:\DSMReports\Cache\qualys_knowledgebase.sqlite" `
    --detection-cache-hours 0 `
    --qualys-ip-batch-size 1 `
    --timeout 300 `
    --dsm-insecure `
    --output "C:\DSMReports\10.131.17.156_Correlation.xlsx"
```

Normal-mode workbook sheets:

- `Trend Micro Computer Rules`
- `Qualys Correlation`
- `Errors`

## IP CVE Instances worksheet

Use `--ip-cve-instances` to create one consolidated row for every unique IP address and CVE combination:

```powershell
python .\trendmicro_qualys_reworked_v12.py `
    --ip "10.131.17.156" `
    --ip-cve-instances `
    --common-kb "C:\DSMReports\Cache\qualys_knowledgebase.sqlite" `
    --detection-cache-hours 0 `
    --qualys-ip-batch-size 1 `
    --timeout 300 `
    --dsm-insecure `
    --output "C:\DSMReports\10.131.17.156_IP_CVE_Instances.xlsx"
```

The added `IP CVE Instances` sheet includes the IP, hostname, CVE, source, Qualys QIDs and metadata, Trend Micro rules and raw modes, and Prevent, Detect Only, and Off indicators.

## Trend Micro rule inventory only

### Full DSM estate

Inventories the complete Trend Micro IPS rule catalog, evaluates application state across the DSM estate, and maps rule CVEs to the complete local Qualys KnowledgeBase. Qualys Host Detection is not called in this mode.

```powershell
python .\trendmicro_qualys_reworked_v12.py `
    --trend-rule-inventory-only `
    --common-kb "C:\DSMReports\Cache\qualys_knowledgebase.sqlite" `
    --timeout 300 `
    --dsm-insecure `
    --output "C:\DSMReports\Full_Estate_Rule_Inventory.xlsx"
```

### Selected IPs

```powershell
python .\trendmicro_qualys_reworked_v12.py `
    --trend-rule-inventory-only `
    --rule-inventory-ip "10.131.17.156" `
    --common-kb "C:\DSMReports\Cache\qualys_knowledgebase.sqlite" `
    --timeout 300 `
    --dsm-insecure `
    --output "C:\DSMReports\10.131.17.156_Rule_Inventory.xlsx"
```

Repeat `--rule-inventory-ip` or provide comma-separated addresses for multiple IPs.

Rule-inventory workbook sheets:

- `Trend Micro Rule Inventory`
- `Qualys KB Inventory`
- `Errors`

## Qualys KnowledgeBase behavior

The path supplied through `--common-kb` must point to the SQLite KnowledgeBase created by this script, not a raw Qualys XML file.

The script refreshes the full KB when:

- `--refresh-kb` is supplied
- the SQLite `qid` table is empty
- the recorded refresh time is older than `--kb-max-age-hours`

The default maximum age is 24 hours. To keep using an existing database for a longer period:

```powershell
--kb-max-age-hours 87600
```

To force a full refresh:

```powershell
--refresh-kb
```

## Correlation logic

A match requires:

1. The same IP address
2. At least one CVE shared by the Qualys QID and Trend Micro rule

Statuses:

- **Present in Both**: same IP and overlapping CVE
- **Qualys Only**: Qualys detected the QID but no Trend Micro CVE matched
- **Trend Micro Only**: Trend Micro has a CVE-associated rule but Qualys did not report a matching QID for the IP
- **Trend Micro Only - No CVE Available**: the Trend Micro rule has no CVE for reliable correlation

## Rule-mode logic

The script reads the raw contextual Trend Micro value without calculating effective mode:

```text
detectOnly=true  -> Detect Only
detectOnly=false -> Prevent
```

## Global rule pagination

The Trend Micro list endpoint is capped at 5,000 records. The script retrieves the complete catalog using:

```text
POST /api/intrusionpreventionrules/search
```

It repeatedly requests records with an ID greater than the last retrieved Rule ID until DSM returns an empty page.

## TLS options

These options disable certificate validation and should only be used for controlled testing:

```text
--dsm-insecure
--qualys-insecure
```

Use trusted CA certificates for production wherever possible.

## Useful options

```text
--ip                         IP filter for normal correlation
--ip-file                    Text file containing IP addresses
--ip-cve-instances           Add one unique IP+CVE worksheet
--trend-rule-inventory-only  Run global catalog and KB inventory mode
--rule-inventory-ip          Scope inventory application checks to selected IPs
--common-kb                  Shared Qualys SQLite KnowledgeBase path
--refresh-kb                 Force full Qualys KB refresh
--kb-max-age-hours           Maximum Qualys KB cache age
--detection-cache-hours      Maximum Host Detection cache age
--qualys-ip-batch-size       IPs per Host Detection request
--timeout                    API request timeout
--dsm-insecure               Disable DSM TLS verification
--qualys-insecure            Disable Qualys TLS verification
--output                     Excel output path
```

Display all options:

```powershell
python .\trendmicro_qualys_reworked_v12.py --help
```

## Disclaimer

Review generated reports before operational use. API fields and permissions can vary by Trend Micro DSM version and Qualys subscription configuration.
