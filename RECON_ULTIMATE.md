# ReconTools Ultimate (v2.0)

Zero-dependency, modular reconnaissance & security posture auditing engine built directly into `recontools` using Python 3.8+ standard library only.

> **Responsible Use:** Run `scan` only against assets you own or have explicit written authorization to test.

## Architecture (6 Pillars + ScopeGuard + Executive Reporting)

1. **ScopeGuard (`recon_ultimate/scope.py`)**: Strict allowlist/denylist, CIDR matching, target deduplication, and default SSRF/private-IP blocking (`127.0.0.1`, `10.0.0.0/8`, `169.254.169.254`, etc.).
2. **DNS & Mail Posture (`recon_ultimate/modules.py`)**: SPF/DMARC/CAA posture checks + dangling CNAME subdomain takeover detection (GitHub Pages, Heroku, S3, Azure, Fastly, Shopify, Ghost, Netlify).
3. **TLS Inspector**: Certificate expiry countdown, deprecated TLS version checks, and Subject Alternative Name (SAN) host discovery.
4. **HTTP Security & Cookie Auditor**: HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, `Set-Cookie` (`HttpOnly`/`Secure`/`SameSite`), and version banner leakage.
5. **Web Disclosure Surface**: Offline/live `robots.txt`, XXE-safe `sitemap.xml`, and RFC 9116 `security.txt` auditing.
6. **JS Bundle & Concurrent Port Recon**: API route & source-map extraction, **automatically redacted** leaked secret detection, and bounded concurrent TCP port/banner probing.
7. **Risk Scoring & Multi-Format Export (`recon_ultimate/reporter.py`)**: Computes a `0–100` risk score (`A+` to `F`) and exports **JSON**, **Markdown**, and a self-contained **Dark-Mode HTML Executive Dashboard**.

## Quickstart

```bash
# 1. Dry-run preview with strict scope enforcement
python3 ultimate_recon.py scan -t api.example.com --scope example.com --dry-run

# 2. Live authorized recon + JSON/Markdown/HTML reports
python3 ultimate_recon.py scan -t api.example.com --scope example.com -o reports --format all

# 3. Offline bundle audit (zero network traffic)
python3 ultimate_recon.py audit-offline -b capture.json -o reports --format all

# 4. Validate a target list against scope rules
python3 ultimate_recon.py scope-check -i targets.txt --scope "*.example.com" --exclude payments.example.com

# 5. Run the test suite
python3 -m unittest discover -s tests -v
```
