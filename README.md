# AutoRecon Pro

AutoRecon Pro is a complete, production-quality website security assessment framework. Written in Python 3.13+, it automates target discovery, DNS resolution, and security scanning by orchestrating standard auditing tools (Nmap, WhatWeb, SSLScan, Nikto, and Nuclei). It collects and parses their structured outputs, merges them with passive assessments, performs risk rating deductions, and exports professional reports (HTML dashboard, CSV list, and JSON dumps).

---

## Architecture Flow

The tool processes assessments in linear phases:
1. **Target Validation & Normalization**: Sanitizes input string to deduce Hostname/IP, queries local/remote DNS servers, and checks for SSL/TLS availability.
2. **Scanner Orchestration**: Runs active security scanners concurrently via `ThreadPoolExecutor` and shows terminal live tables representing scan statuses.
3. **Parse & Consolidation**: Consumes stdout files (XML, JSON, CSV, JSONL) using custom parsers (lxml/BeautifulSoup, Python JSON structures) to output uniform schemas.
4. **Passive Analysis**: Examines missing security headers (HSTS, Clickjacking, MIME types, CSP), HTTP-to-HTTPS redirect misconfigurations.
5. **Deduplication**: Resolves duplicate detections across scanner modules using structured hash keys.
6. **Risk Analysis**: Deducts security scores starting from 100 based on findings (Critical=25, High=15, Medium=7, Low=3, Info=1).
7. **Report Compilation**: Employs Jinja2 templates and Plotly layout components to generate visual HTML, JSON database dumps, and flat CSV reports.

---

## Installation

### 1. Prerequisites (Kali Linux / Ubuntu)
Install the external CLI security tools that AutoRecon Pro automates:
```bash
sudo apt update
sudo apt install -y nmap whatweb sslscan nikto nuclei
```

### 2. Python Dependencies
Install the required Python modules:
```bash
pip install -r requirements.txt
```

---

## Usage

Start the assessment framework from terminal:
```bash
python main.py
```

### Prompt Input
```text
Target URL, Domain or IP (e.g. example.com or 192.168.1.1):
```

---

## File Structure

```text
AutoRecon/
│
├── main.py                     # Entry point, coordinates scan phases
├── config.py                   # Central settings, weights, and reporting themes
├── requirements.txt            # Python dependencies
├── README.md                   # Setup guide
│
├── core/
│   ├── scanner_manager.py      # Concurrent executor using ThreadPoolExecutor
│   ├── analyzer.py             # Passive HTTP header validation & deduplication
│   ├── report_engine.py        # Dynamic HTML Plotly charts rendering
│   ├── risk_engine.py          # Weight calculations & security scores
│   ├── exporter.py             # JSON and CSV flat exports
│   └── models.py               # Finding schemas and TargetInfo dataclasses
│
├── modules/
│   ├── nmap_scan.py            # Executes Nmap, parses port XML
│   ├── whatweb_scan.py         # Executes WhatWeb, parses technology JSON
│   ├── sslscan_scan.py         # Executes SSLScan, parses TLS protocol XML
│   ├── nikto_scan.py           # Executes Nikto, parses vulnerability CSV
│   ├── nuclei_scan.py          # Executes Nuclei, parses JSONL templates
│   └── parser.py               # Abstract BaseParser interface
│
├── utils/
│   ├── banner.py               # Rich system diagnostics & console banners
│   ├── command_runner.py       # Safe execution helper (no shell=True)
│   ├── logger.py               # Timestamps & file logger to logs/
│   ├── helpers.py              # Time formatters and general utilities
│   └── validators.py           # Hostname validation and DNS checks
│
└── templates/
    └── report.html             # Bootstrap 5 layout template
```

---

## Verification & Output Reports

All assessment artifacts are exported with timestamps to prevent overwrites:
*   **Visual Dashboard**: `reports/report_<domain>_<timestamp>.html`
*   **Flat CSV Data**: `reports/report_<domain>_<timestamp>.csv`
*   **JSON Report Dump**: `reports/report_<domain>_<timestamp>.json`
*   **Raw Output Data**: Saved under `output/` directory (e.g. `nmap_*.xml`, `nuclei_*.jsonl`, etc.)
*   **Framework Logs**: Detailed debug entries under `logs/autorecon.log`

---

## Limitations

*   Requires tool binary paths to be registered in the system environment PATH.
*   Nmap OS detection (-O) requires root access. If run by standard users, it falls back to standard port service parsing automatically.

---

## License

Distributed under the MIT License. Authorized testing only.
