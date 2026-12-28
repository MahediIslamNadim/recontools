# ReconTools

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Python](https://img.shields.io/badge/Python-3.8%2B-3776AB)

A modular reconnaissance toolkit for authorized security testing, bug bounty workflows, and cybersecurity learning. Accessible through a unified CLI (`active_recon.py`) or as standalone Python/Bash utilities.

> **Responsible Use Notice:** Only run active or intrusive scans against targets you own or have explicit written authorization to test.

## Features

- **Passive Reconnaissance**: WHOIS lookup, DNS resolution (A/AAAA), `crt.sh` subdomain enumeration, Wayback Machine URL harvesting, HTTP header retrieval, and ASN lookup via `ipinfo.io`.
- **Active Reconnaissance Orchestration**: Bash workflow (`tools/active_recon_scan.sh`) supporting `--dry-run`, `--show-commands`, and customizable output directories.
- **HTML/JS Scanner (`tools/ctf_scanner.py`)**: Static scanning (`requests` + `BeautifulSoup`) with optional dynamic JS rendering (`selenium`) and multi-format export (`JSON`, `CSV`, saved HTML).
- **Web Dashboard (`tools/web_ui.py`)**: Lightweight Flask-based UI for launching and reviewing scans.
- **Unified CLI & Standalone Scripts**: Run subcommands via `active_recon.py` or invoke individual scripts (`Test.py`, `recon1.0.py`, `minscanner.py`, `passive_recon.py`).

## Prerequisites

- **Python 3.8+**
- **Optional external tools** (for active recon bash orchestration): `nmap`, `nikto`, `gobuster`/`dirb`, `whatweb`, `curl`, `sslscan`/`sslyze`
- **Optional browser driver** (for dynamic JS rendering in `tools/ctf_scanner.py`): Chrome + `chromedriver`

## Installation

```bash
git clone https://github.com/MahediIslamNadim/recontools.git
cd recontools

python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Usage

### 1. Unified CLI (`active_recon.py`)

```bash
python active_recon.py <subcommand> [options]
```

| Subcommand | Description | Example |
| :--- | :--- | :--- |
| `passive` | Run passive recon (WHOIS, DNS, etc.) | `python active_recon.py passive -d example.com` |
| `ctf-scan` | Run the HTML/JS scanner | `python active_recon.py ctf-scan -i urls.txt --concurrency 4` |
| `web-ui` | Launch the Flask web dashboard | `python active_recon.py web-ui` |
| `study` | Launch the study timer utility | `python active_recon.py study` |

### 2. Standalone Scripts

```bash
# Passive recon report (saves timestamped report to reports/)
python Test.py -d example.com

# Alternate passive/recon scripts
python recon1.0.py -d example.com
python minscanner.py --help

# HTML/JS scanner (static by default; auto-detects Selenium if available)
python tools/ctf_scanner.py -i urls.txt --concurrency 4

# Web dashboard
python tools/web_ui.py
```

### 3. Active Recon Bash Orchestrator

```bash
# Preview commands without executing
bash tools/active_recon_scan.sh --dry-run --show-commands -t example.com

# Run with custom output directory (authorized targets only)
bash tools/active_recon_scan.sh --aggressive -t example.com -o /tmp/outdir
```

## Project Structure

```text
recontools/
├── active_recon.py          # Unified CLI entry point
├── Test.py                  # Passive recon script (WHOIS, DNS, crt.sh, Wayback, ASN)
├── recon1.0.py              # Standalone reconnaissance script
├── passive_recon.py         # Passive recon helper
├── passive_recon1.py        # Extended passive recon script
├── minscanner.py            # Lightweight port scanner
├── active_recon_scan.sh     # Root active recon shell script
├── tools/
│   ├── active_recon_scan.sh # Active recon orchestrator
│   ├── ctf_scanner.py       # Static/dynamic HTML & JS scanner
│   ├── web_ui.py            # Flask web dashboard
│   ├── khoba_active/        # Active scan modules
│   └── tests/               # Tool tests
├── studytimer/              # Study timer utility
├── requirements.txt         # Python dependencies
├── .gitignore               # Repository ignore rules
└── LICENSE                  # MIT License
```

## Output & Reports

- Passive recon reports are saved as timestamped files under `reports/`.
- `tools/ctf_scanner.py` writes `results.json`, `results.csv`, and raw `html/` captures under `khoba_output/`.

## Notes & Limitations

- External passive data sources (`crt.sh`, Wayback Machine, `ipinfo.io`) may rate-limit or return partial results.
- If Selenium or a browser driver is not installed, `tools/ctf_scanner.py` automatically falls back to static `requests` + `BeautifulSoup` parsing.

## License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.
