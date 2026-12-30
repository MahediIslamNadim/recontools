#!/usr/bin/env python3
"""Pro Passive Recon Tool — hardened passive reconnaissance and reporting."""

import argparse
from datetime import datetime, timezone
import json
import os
import re
import socket
import sys
from urllib.parse import urlparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

try:
    import whois
except ImportError:
    whois = None

try:
    from rich.console import Console
except ImportError:
    class Console:  # type: ignore[no-redef]
        """Minimal fallback console when rich is not installed."""

        @staticmethod
        def print(*args, **kwargs):
            text = " ".join(str(a) for a in args)
            clean = re.sub(r"\[/?[a-zA-Z0-9_ #]+\]", "", text)
            print(clean, **{k: v for k, v in kwargs.items() if k in ("file", "end", "flush")})


console = Console()

# Configure a requests session with retries and a friendly User-Agent
session = requests.Session()
RETRY_STRATEGY = Retry(
    total=3,
    backoff_factor=1,
    status_forcelist=[429, 500, 502, 503, 504],
    allowed_methods=["HEAD", "GET", "OPTIONS"],
)
adapter = HTTPAdapter(max_retries=RETRY_STRATEGY)
session.mount("https://", adapter)
session.mount("http://", adapter)
session.headers.update({"User-Agent": "ProPassiveRecon/1.1 (+https://github.com/MahediIslamNadim/recontools)"})

DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def banner():
    console.print("\n[bold cyan]🔍 Pro Passive Recon Tool[/bold cyan] by [green]ReconTools[/green]")
    console.print("[yellow]Targeted Recon, Reporting & Automation for Bug Bounty Hunters[/yellow]\n")


def safe_str(v):
    try:
        if v is None:
            return "N/A"
        if isinstance(v, (list, set, tuple)):
            return ", ".join([str(x) for x in v])
        return str(v)
    except Exception:
        return "N/A"


def normalize_domain(raw_domain):
    """Extract and strictly validate a domain hostname from user input."""
    if not isinstance(raw_domain, str):
        raise ValueError("Domain must be a string.")
    d = raw_domain.strip()
    if not d:
        raise ValueError("Domain cannot be empty.")

    # Reject raw traversal or whitespace before parsing
    if any(ch.isspace() for ch in d) or ".." in d:
        raise ValueError(f"Invalid domain: {raw_domain!r}")

    parsed = urlparse(d if "://" in d else f"http://{d}")
    host = (parsed.hostname or "").strip().rstrip(".").lower()
    if not host or len(host) > 253 or "." not in host:
        raise ValueError(f"Invalid domain: {raw_domain!r}")

    labels = host.split(".")
    if not all(DOMAIN_LABEL_RE.match(label) for label in labels):
        raise ValueError(f"Invalid domain: {raw_domain!r}")

    return host


def safe_filename_component(value):
    """Sanitize a string so it is safe to embed in a single filename component."""
    cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "_", str(value)).strip("._")
    cleaned = cleaned.replace("..", "_")
    return cleaned or "target"


def get_whois_info(domain):
    console.print("[blue][+] Getting WHOIS Info...[/blue]")
    if whois is None:
        console.print("[yellow][-] python-whois not installed; skipping WHOIS lookup[/yellow]")
        return {}
    try:
        w = whois.whois(domain)
        return {
            "domain": safe_str(getattr(w, "domain_name", None)),
            "registrar": safe_str(getattr(w, "registrar", None)),
            "created": safe_str(getattr(w, "creation_date", None)),
            "emails": safe_str(getattr(w, "emails", None)),
            "name_servers": safe_str(getattr(w, "name_servers", None)),
        }
    except Exception as e:
        console.print(f"[red][-] WHOIS error:[/red] {e}")
        return {}


def get_dns_info(domain):
    console.print("[blue][+] Getting DNS Info...[/blue]")
    dns_data = {}
    try:
        ip = socket.gethostbyname(domain)
        dns_data["A Record"] = ip
    except Exception:
        dns_data["A Record"] = "N/A"

    try:
        result = socket.getaddrinfo(domain, None)
        ipv6 = sorted({i[4][0] for i in result if ":" in i[4][0]})
        dns_data["IPv6"] = ipv6 or "N/A"
    except Exception:
        dns_data["IPv6"] = "N/A"

    return dns_data


def get_crtsh_subdomains(domain):
    console.print("[blue][+] Getting Subdomains from crt.sh...[/blue]")
    subdomains = set()
    target = domain.lower().rstrip(".")
    suffix = f".{target}"
    try:
        r = session.get(
            "https://crt.sh/",
            params={"q": f"%.{target}", "output": "json"},
            timeout=10,
        )
        if r.status_code == 200:
            try:
                data = r.json()
                if isinstance(data, list):
                    for item in data:
                        if not isinstance(item, dict):
                            continue
                        for sub in str(item.get("name_value", "")).split("\n"):
                            sub = sub.strip().lower().rstrip(".")
                            if sub.startswith("*."):
                                sub = sub[2:]
                            if sub and (sub == target or sub.endswith(suffix)):
                                subdomains.add(sub)
            except ValueError:
                console.print("[yellow]crt.sh returned non-JSON response[/yellow]")
    except Exception as e:
        console.print(f"[red][-] crt.sh Error:[/red] {e}")
    return sorted(subdomains)


def get_wayback_urls(domain, limit=30):
    console.print("[blue][+] Getting Wayback Machine URLs...[/blue]")
    max_items = max(0, int(limit))
    if max_items == 0:
        return []
    urls = set()
    try:
        r = session.get(
            "https://web.archive.org/cdx/search/cdx",
            params={
                "url": f"{domain}/*",
                "output": "json",
                "fl": "original",
                "collapse": "urlkey",
            },
            timeout=10,
        )
        if r.status_code == 200:
            data = r.json()
            if isinstance(data, list) and len(data) > 1:
                for entry in data[1:]:
                    if isinstance(entry, list) and entry and isinstance(entry[0], str):
                        urls.add(entry[0])
    except Exception as e:
        console.print(f"[red][-] Wayback Error:[/red] {e}")
    return sorted(urls)[:max_items]


def get_http_headers(domain):
    console.print("[blue][+] Getting HTTP Headers...[/blue]")
    headers = {}
    for scheme in ("https://", "http://"):
        try:
            r = session.get(f"{scheme}{domain}", timeout=10, allow_redirects=True)
            if r.status_code:
                headers = dict(r.headers)
                headers["status_code"] = r.status_code
                headers["url"] = r.url
                break
        except Exception:
            continue
    if not headers:
        console.print("[yellow]Could not fetch HTTP headers for http(s) schemes[/yellow]")
    return headers


def get_asn_info(domain):
    console.print("[blue][+] Getting ASN Info (ipinfo.io)...[/blue]")
    try:
        ip = socket.gethostbyname(domain)
        r = session.get(f"https://ipinfo.io/{ip}/json", timeout=10)
        if r.status_code == 200:
            data = r.json()
            if isinstance(data, dict):
                return {
                    "IP": ip,
                    "ASN": data.get("org", "N/A"),
                    "City": data.get("city", "N/A"),
                    "Region": data.get("region", "N/A"),
                    "Country": data.get("country", "N/A"),
                }
    except Exception as e:
        console.print(f"[red][-] ASN Info Error:[/red] {e}")
    return {}


def save_report_text(domain, data, outdir):
    os.makedirs(outdir, exist_ok=True)
    safe_dom = safe_filename_component(domain)
    filename = os.path.join(outdir, f"{safe_dom}_recon_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.txt")
    with open(filename, "w", encoding="utf-8") as f:
        f.write(f"Passive Recon Report for {domain}\n")
        f.write("=" * 50 + "\n\n")

        f.write("[+] WHOIS Info:\n")
        for k, v in (data.get("whois") or {}).items():
            f.write(f"{k}: {v}\n")

        f.write("\n[+] DNS Info:\n")
        for k, v in (data.get("dns") or {}).items():
            f.write(f"{k}: {v}\n")

        f.write("\n[+] ASN Info:\n")
        for k, v in (data.get("asn") or {}).items():
            f.write(f"{k}: {v}\n")

        f.write("\n[+] HTTP Headers:\n")
        for k, v in (data.get("headers") or {}).items():
            f.write(f"{k}: {v}\n")

        f.write("\n[+] Subdomains:\n")
        for s in (data.get("subdomains") or []):
            f.write(f"{s}\n")

        f.write("\n[+] Wayback URLs:\n")
        for url in (data.get("wayback") or []):
            f.write(f"{url}\n")

    console.print(f"\n[green][✓] Text report saved to:[/green] {filename}")
    return filename


def save_report_json(domain, data, outdir):
    os.makedirs(outdir, exist_ok=True)
    safe_dom = safe_filename_component(domain)
    filename = os.path.join(outdir, f"{safe_dom}_recon_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.json")

    def clean(obj):
        if obj is None:
            return None
        if isinstance(obj, (str, int, float, bool)):
            return obj
        if isinstance(obj, dict):
            return {k: clean(v) for k, v in obj.items()}
        if isinstance(obj, (list, set, tuple)):
            return [clean(i) for i in obj]
        return safe_str(obj)

    payload = {
        "domain": domain,
        "generated": datetime.now(timezone.utc).isoformat(),
        **(data or {}),
    }
    with open(filename, "w", encoding="utf-8") as f:
        json.dump(clean(payload), f, indent=2)

    console.print(f"\n[green][✓] JSON report saved to:[/green] {filename}")
    return filename


def main(argv=None):
    parser = argparse.ArgumentParser(description="Pro Passive Recon Script")
    parser.add_argument("-d", "--domain", help="Target domain (e.g. example.com)", required=True)
    parser.add_argument("-o", "--outdir", help="Output directory", default="reports")
    parser.add_argument("--json", help="Also save JSON report", action="store_true")
    parser.add_argument("--limit-wayback", help="Limit wayback URLs", type=int, default=30)
    args = parser.parse_args(argv)

    if args.limit_wayback < 0:
        parser.error("--limit-wayback must be >= 0")

    try:
        domain = normalize_domain(args.domain)
    except ValueError as exc:
        console.print(f"[red][-] {exc}[/red]")
        return 2

    banner()

    recon_data = {
        "whois": get_whois_info(domain),
        "dns": get_dns_info(domain),
        "asn": get_asn_info(domain),
        "headers": get_http_headers(domain),
        "subdomains": get_crtsh_subdomains(domain),
        "wayback": get_wayback_urls(domain, limit=args.limit_wayback),
    }

    text_file = save_report_text(domain, recon_data, args.outdir)
    json_file = None
    if args.json:
        json_file = save_report_json(domain, recon_data, args.outdir)

    console.print("\n[cyan]Done.\nSummary:[/cyan]")
    console.print(f"Text report: [green]{text_file}[/green]")
    if json_file:
        console.print(f"JSON report: [green]{json_file}[/green]")
    return 0


if __name__ == "__main__":
    sys.exit(main())
