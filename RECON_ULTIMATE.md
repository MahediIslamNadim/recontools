# ReconTools Ultimate (v2.1)

World-class, zero-external-dependency reconnaissance & continuous attack-surface management (ASM) platform built on Python 3.8+ standard library.

> **Responsible Use:** Run `scan` only against assets you own or have explicit written authorization to test.

## Core Capabilities

1. **ScopeGuard (`recon_ultimate/scope.py`)**: Strict allowlist/denylist, CIDR rules, target deduplication, and default SSRF/private-IP protection (`127.0.0.1`, `10.0.0.0/8`, `169.254.169.254`).
2. **Passive Intel & Subdomain Prioritizer (`recon_ultimate/passive.py`)**: `crt.sh` CT log discovery + Wayback Machine CDX URL harvesting + `P0 / P1 / P2` attack-surface prioritization.
3. **CORS, Tech-Stack & Parameter Surface Intel (`recon_ultimate/web_intel.py`)**: Misconfigured CORS detection, 15+ framework/CDN/WAF fingerprints, and URL parameter classification (`REDIRECT_SSRF`, `IDOR_OBJECT_REF`, `FILE_PATH`, `DEBUG_AUTH`).
4. **6-Pillar Posture Engine (`recon_ultimate/modules.py`)**: DNS/SPF/DMARC/CAA + subdomain takeover checks, TLS expiry/SAN inspection, HTTP security headers/cookies, `robots.txt`/XXE-safe `sitemap.xml`/RFC 9116 `security.txt`, JS bundle API + **redacted** secret leak scanner, and concurrent TCP port/banner recon.
5. **Continuous ASM Diff Engine (`recon_ultimate/diff_engine.py`)**: Compares baseline vs. current JSON scans to track new/resolved findings, IP drift, and risk score delta.
6. **5 Enterprise Export Formats (`recon_ultimate/reporter.py`)**: **JSON**, **Markdown**, **SARIF 2.1.0** (GitHub Code Scanning native), formula-safe **CSV**, and an **Interactive Dark-Mode HTML Dashboard** with live search and severity filters.
7. **Zero-Dependency Local Web Console (`recon_ultimate/web_server.py`)**: Bound strictly to `127.0.0.1` for instant browser-based offline bundle auditing.

## Quickstart

```bash
# 1. Dry-run preview with strict scope enforcement
python3 ultimate_recon.py scan -t api.example.com --scope example.com --dry-run

# 2. Full live authorized scan (with passive CT/Wayback) -> JSON, MD, HTML, SARIF, CSV
python3 ultimate_recon.py scan -t api.example.com --scope example.com --passive -o reports --format all

# 3. Passive-only subdomain discovery & P0/P1/P2 ranking
python3 ultimate_recon.py passive -d example.com

# 4. Continuous ASM baseline diff
python3 ultimate_recon.py diff --baseline reports/old.json --current reports/new.json -o reports/diff.md

# 5. Launch zero-dependency local Web Console (127.0.0.1:8787)
python3 ultimate_recon.py ui --port 8787

# 6. Run test suite
python3 -m unittest discover -s tests -v
```
