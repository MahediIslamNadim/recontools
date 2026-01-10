
# ReconTools: Unified Reconnaissance Toolkit

This repository provides a modular, amass-style toolkit for bug bounty and pentest reconnaissance. All tools are accessible via a unified CLI or as standalone scripts.

## Features

- Passive and active reconnaissance
- HTML/JS scanning (static and dynamic)
- Web UI for easy scanning
- Modular CLI (like amass)
- Multi-format output (JSON, CSV, HTML)
- Easy extensibility and plugin support

## Quick Start

1. **Setup Python Environment**
	 ```bash
	 python -m venv .venv
	 source .venv/bin/activate  # On Windows: .venv\Scripts\activate
	 pip install -r requirements.txt
	 ```

2. **Unified CLI Usage**
	 Use the main entry point for all tools:
	 ```bash
	 python active_recon.py <subcommand> [options]
	 ```
	 Subcommands:
	 - `ctf-scan`   : Run the CTF HTML/JS scanner
	 - `passive`    : Run passive recon (WHOIS, DNS, etc.)
	 - `web-ui`     : Launch the web dashboard
	 - `study`      : Run the study timer tool

	 Example:
	 ```bash
	 python active_recon.py ctf-scan -i urls.txt --concurrency 4
	 python active_recon.py passive -d example.com
	 python active_recon.py web-ui
	 ```

3. **Standalone Usage**
	 Each tool can also be run directly:
	 ```bash
	 python recon1.0.py -d example.com
	 python tools/ctf_scanner.py -i urls.txt --concurrency 4
	 python tools/web_ui.py
	 python minscanner.py --help
	 ```

4. **Active Recon Orchestration (Bash)**
	 ```bash
	 bash tools/active_recon_scan.sh --dry-run --show-commands -t example.com
	 bash tools/active_recon_scan.sh --aggressive -t example.com -o /tmp/outdir
	 ```

## Example Commands

- Passive Recon:
	```bash
	python active_recon.py passive -d example.com
	```
- CTF HTML/JS Scan:
	```bash
	python active_recon.py ctf-scan -i urls.txt --concurrency 4
	```
- Web UI:
	```bash
	python active_recon.py web-ui
	```
- Port Scanner:
	```bash
	python minscanner.py -h
	```

## Output

Results are saved in the `khoba_output/` and `reports/` directories. Formats include JSON, CSV, and HTML.

## Requirements

- Python 3.8+
- See `requirements.txt` for Python dependencies
- For active recon: nmap, nikto, gobuster/dirb, whatweb, curl, sslscan/sslyze (install separately)

## Extending & Plugins

You can add new modules or subcommands by editing `active_recon.py` and following the argparse subparser pattern.

## License

MIT. See LICENSE file.

Publishing to GitHub

Option A — Quick (using GitHub CLI `gh`):

```bash
gh auth login
gh repo create mahediislamnadim/active-recon --public --source=. --remote=origin --push
```

Option B — Create the repo in the GitHub web UI and push from this folder:

```bash
git remote set-url origin https://github.com/mahediislamnadim/active-recon.git
git push -u origin main
```

If you want me to push the commits for you, create the remote on GitHub and paste the HTTPS repo URL here; I will update the remote and push.

License

MIT — see LICENSE if present.
# recontools

Pro Passive Recon Tool — a lightweight passive reconnaissance script for Bug Bounty and pentest workflows.

This repository includes a small set of tools. The primary script demonstrated here is `Test.py`, which performs passive recon for a target domain and writes a timestamped report to the `reports/` directory.

## Features

- WHOIS lookup
- DNS resolution (A / IPv6)
- crt.sh subdomain enumeration
- Wayback Machine URL harvesting (limited)
- HTTP header retrieval
- ASN lookup via ipinfo.io
- Saves human-readable timestamped reports to `reports/`

## Requirements

Use a virtual environment and install dependencies:

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

Run the passive recon script against a domain:

```bash
python Test.py -d example.com
```

Options
- `-d`, `--domain`: Target domain (required)

Example

```bash
python Test.py -d mahediislamnadim.github.io
```

Reports will be saved under the `reports/` folder as a timestamped `.txt` file.

## Notes & Limitations

- The script performs only passive information gathering. Do not use it for intrusive scanning unless you have permission.
- External services (crt.sh, Wayback, ipinfo) may rate-limit or return partial results.
- `python-whois` can return different date formats; fields are written as strings in the report.

## Contributing

Contributions welcome — open issues or PRs on GitHub: https://github.com/mahediislamnadim/recontools

## License

Add a LICENSE file if you want to specify terms.

## tools/ctf_scanner.py (optional dynamic scanning)

The `tools/ctf_scanner.py` script is an auxiliary scanner that extracts interesting HTML tags and attributes from a list of URLs. It supports two modes:

- Static (default): Uses `requests` + BeautifulSoup to fetch and parse HTML. This mode works without a browser or Selenium and is suitable for most quick checks.
- Dynamic (optional): If `selenium` and a browser driver (e.g., Chrome + chromedriver) are available, the scanner will use Selenium to render JavaScript and extract content that only appears after page load.

Basic usage (static):

```bash
printf "http://example.com\n" > urls.txt
python3 tools/ctf_scanner.py -i urls.txt --concurrency 4
```

If Selenium is available and you want dynamic rendering, install the optional dependencies from `requirements.txt` and run the scanner normally; it will auto-detect Selenium and use it.

Outputs:
- khoba_output/results.json - per-URL JSON summary
- khoba_output/results.csv  - CSV summary
- khoba_output/html/        - saved HTML files per URL

Note: Dynamic Selenium runs require a working browser driver. If Selenium is missing, the scanner falls back to the static requests-based extractor.
