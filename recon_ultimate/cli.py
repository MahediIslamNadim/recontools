"""Unified CLI entry point for ReconTools Ultimate."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Sequence

from recon_ultimate import __version__
from recon_ultimate.pipeline import run_live_recon, run_offline_bundle_audit
from recon_ultimate.reporter import write_reports
from recon_ultimate.scope import ScopeGuard


def _parse_ports(raw: str) -> tuple[int, ...]:
    ports: list[int] = []
    for part in raw.split(","):
        p = part.strip()
        if not p:
            continue
        val = int(p)
        if 1 <= val <= 65535:
            ports.append(val)
    return tuple(ports)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ultimate_recon.py",
        description="ReconTools Ultimate — Modular Authorized Reconnaissance & Security Posture Engine",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # 1. Live scan
    p_scan = sub.add_parser("scan", help="Run authorized live recon against an in-scope target")
    p_scan.add_argument("-t", "--target", required=True, help="Target domain, URL, or IP")
    p_scan.add_argument("--scope", action="append", default=[], help="Allowed domain/CIDR rule (repeatable)")
    p_scan.add_argument("--exclude", action="append", default=[], help="Excluded domain/CIDR rule (repeatable)")
    p_scan.add_argument("--allow-private", action="store_true", help="Allow private/loopback IPs (lab use only)")
    p_scan.add_argument("--ports", default="80,443,22,8080,8443", help="Comma-separated TCP ports to probe")
    p_scan.add_argument("--timeout", type=float, default=4.0, help="Network timeout in seconds")
    p_scan.add_argument("-o", "--out", default="reports", help="Output directory for reports")
    p_scan.add_argument("--format", default="all", choices=("all", "json", "md", "html"), help="Report format")
    p_scan.add_argument("--dry-run", action="store_true", help="Validate scope and print plan without sending packets")

    # 2. Offline bundle audit
    p_off = sub.add_parser("audit-offline", help="Audit captured DNS/TLS/HTTP/Surface/JS artifacts offline")
    p_off.add_argument("-b", "--bundle", required=True, help="Path to JSON artifact bundle")
    p_off.add_argument("-o", "--out", default="reports", help="Output directory for reports")
    p_off.add_argument("--format", default="all", choices=("all", "json", "md", "html"), help="Report format")

    # 3. Scope check
    p_scope = sub.add_parser("scope-check", help="Validate a list of targets against scope allowlist/denylist")
    p_scope.add_argument("-i", "--input", required=True, help="Path to newline-delimited targets file")
    p_scope.add_argument("--scope", action="append", default=[], help="Allowed domain/CIDR rule (repeatable)")
    p_scope.add_argument("--exclude", action="append", default=[], help="Excluded domain/CIDR rule (repeatable)")
    p_scope.add_argument("--allow-private", action="store_true", help="Allow private/loopback IPs")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scope-check":
        raw_lines = Path(args.input).read_text(encoding="utf-8").splitlines()
        guard = ScopeGuard(args.scope, args.exclude, allow_private_ips=args.allow_private)
        in_scope, decisions = guard.filter_targets(raw_lines)
        for d in decisions:
            status = "IN-SCOPE" if d.in_scope else "BLOCKED "
            print(f"[{status}] {d.target} -> {d.normalized_host or '-'} ({d.reason})")
        print(f"\nSummary: {len(in_scope)} unique in-scope target(s) out of {len(decisions)} evaluated.")
        return 0

    if args.command == "audit-offline":
        bundle = json.loads(Path(args.bundle).read_text(encoding="utf-8"))
        report = run_offline_bundle_audit(bundle)
        written = write_reports(report, args.out, formats=(args.format,))
        print(f"[OK] Offline audit complete for {report.target} | Grade: {report.grade} ({report.risk_score}/100)")
        for path in written:
            print(f"  -> {path}")
        return 0

    if args.command == "scan":
        guard = ScopeGuard(args.scope, args.exclude, allow_private_ips=args.allow_private)
        dec = guard.evaluate(args.target)
        if not dec.in_scope:
            print(f"[BLOCKED] {args.target}: {dec.reason}", file=sys.stderr)
            return 2
        ports = _parse_ports(args.ports)
        if args.dry_run:
            print(f"[DRY-RUN] Target: {dec.normalized_host} ({dec.reason})")
            print(f"[DRY-RUN] Pillars: DNS, TLS(443), HTTP Headers, Web Surface, TCP Ports {list(ports)}")
            print(f"[DRY-RUN] Output: {args.out} (format={args.format})")
            return 0
        report = run_live_recon(args.target, scope_guard=guard, ports=ports, timeout=args.timeout)
        written = write_reports(report, args.out, formats=(args.format,))
        print(f"[OK] Live recon complete for {report.target} | Grade: {report.grade} ({report.risk_score}/100)")
        for path in written:
            print(f"  -> {path}")
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
