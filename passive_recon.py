#!/usr/bin/env python3
"""Passive reconnaissance utility (WHOIS, DNS, crt.sh, Wayback Machine, HTTP headers)."""
from __future__ import annotations

import argparse
import socket
import sys
import requests
import whois

DEFAULT_HEADERS = {"User-Agent": "ReconTools/1.0 (PassiveRecon)"}


def get_whois_info(domain: str) -> None:
    print("\n[+] Getting WHOIS Info...")
    try:
        w = whois.whois(domain)
        for key in ("domain_name", "registrar", "creation_date", "emails", "name_servers"):
            print(f"{key.capitalize()}: {w.get(key)}")
    except Exception as exc:
        print("[-] WHOIS Error:", exc)


def get_dns_info(domain: str) -> None:
    print("\n[+] Getting DNS Info...")
    try:
        ip = socket.gethostbyname(domain)
        print(f"A Record (IP): {ip}")
    except socket.gaierror as exc:
        print("[-] DNS Error:", exc)


def get_crtsh_subdomains(domain: str, timeout: float = 15.0) -> list[str]:
    print("\n[+] Getting Subdomains from crt.sh...")
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        resp = requests.get(url, headers=DEFAULT_HEADERS, timeout=timeout)
        if resp.status_code != 200:
            print(f"[-] crt.sh error or rate-limited (HTTP {resp.status_code})")
            return []
        data = resp.json()
        subdomains = set()
        for item in data:
            name = item.get("name_value", "")
            for sub in name.split("\n"):
                cleaned = sub.strip()
                if cleaned and domain in cleaned:
                    subdomains.add(cleaned)
        sorted_subs = sorted(subdomains)
        for sub in sorted_subs:
            print(f" - {sub}")
        return sorted_subs
    except Exception as exc:
        print("[-] crt.sh error:", exc)
        return []


def get_wayback_urls(domain: str, timeout: float = 15.0, limit: int = 20) -> list[str]:
    print("\n[+] Getting URLs from Wayback Machine...")
    url = (
        f"https://web.archive.org/cdx/search/cdx?"
        f"url={domain}/*&output=json&fl=original&collapse=urlkey"
    )
    try:
        resp = requests.get(url, headers=DEFAULT_HEADERS, timeout=timeout)
        if resp.status_code != 200:
            print(f"[-] Wayback request failed (HTTP {resp.status_code})")
            return []
        data = resp.json()
        urls = sorted({entry[0] for entry in data[1:] if entry})[:limit]
        for entry in urls:
            print(f" - {entry}")
        return urls
    except Exception as exc:
        print("[-] Wayback Error:", exc)
        return []


def get_http_headers(domain: str, timeout: float = 10.0) -> None:
    print("\n[+] Getting HTTP Headers...")
    for scheme in ("https", "http"):
        try:
            resp = requests.get(f"{scheme}://{domain}", headers=DEFAULT_HEADERS, timeout=timeout)
            print(f"Target URL: {resp.url} (HTTP {resp.status_code})")
            for k, v in resp.headers.items():
                print(f"{k}: {v}")
            return
        except requests.RequestException:
            continue
    print("[-] Header fetch failed on both HTTPS and HTTP.")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Passive Reconnaissance Tool")
    parser.add_argument(
        "target",
        nargs="?",
        default="example.com",
        help="Target domain (default: example.com)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=15.0,
        help="HTTP request timeout in seconds (default: 15.0)",
    )
    parser.add_argument(
        "--wayback-limit",
        type=int,
        default=20,
        help="Maximum Wayback URLs to display (default: 20)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    target = args.target.strip().lower()
    if target.startswith(("http://", "https://")):
        target = target.split("://", 1)[1].split("/", 1)[0]

    print(f"=== Passive Recon on: {target} ===")
    get_whois_info(target)
    get_dns_info(target)
    get_crtsh_subdomains(target, timeout=args.timeout)
    get_wayback_urls(target, timeout=args.timeout, limit=args.wayback_limit)
    get_http_headers(target, timeout=min(args.timeout, 10.0))
    print("\n[✓] Recon Complete.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
