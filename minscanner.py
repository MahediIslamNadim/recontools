#!/usr/bin/env python3
"""Multi-threaded TCP port scanner with safe banner grabbing."""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
import socket
import sys
import threading

print_lock = threading.Lock()


def banner_grab(ip: str, port: int, timeout: float = 1.0) -> str:
    """Attempt to read a short banner from an open TCP port."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((ip, port))
            return sock.recv(1024).decode("utf-8", errors="replace").strip()
    except OSError:
        return ""


def scan(ip: str, port: int, timeout: float) -> tuple[int, str] | None:
    """Scan a single TCP port; return (port, banner) if open, else None."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            if sock.connect_ex((ip, port)) == 0:
                banner = banner_grab(ip, port, timeout=min(timeout, 2.0))
                with print_lock:
                    suffix = f" | {banner}" if banner else ""
                    print(f"[+] Port {port} OPEN{suffix}")
                return (port, banner)
    except OSError:
        pass
    return None


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Multi-threaded Python Port Scanner")
    parser.add_argument("target", help="Target IP or Domain")
    parser.add_argument("-s", "--start", type=int, default=1, help="Start Port (default: 1)")
    parser.add_argument("-e", "--end", type=int, default=1024, help="End Port (default: 1024)")
    parser.add_argument("-t", "--threads", type=int, default=100, help="Number of worker threads (default: 100)")
    parser.add_argument("-to", "--timeout", type=float, default=1.0, help="Timeout in seconds (default: 1.0)")
    args = parser.parse_args(argv)

    if not (1 <= args.start <= 65535 and 1 <= args.end <= 65535 and args.start <= args.end):
        parser.error("Port range must satisfy 1 <= start <= end <= 65535.")
    if args.threads < 1:
        parser.error("Threads must be at least 1.")
    if args.timeout <= 0:
        parser.error("Timeout must be greater than 0.")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    try:
        target_ip = socket.gethostbyname(args.target)
    except socket.gaierror as exc:
        print(f"[-] Could not resolve target '{args.target}': {exc}", file=sys.stderr)
        return 1

    print(f"\n[~] Scanning Target: {args.target} ({target_ip})")
    print(f"[~] Port Range: {args.start}-{args.end}")
    print(f"[~] Threads: {args.threads} | Timeout: {args.timeout}s")
    print(f"[~] Scan Start Time: {datetime.now().isoformat(timespec='seconds')}\n")

    open_ports: list[tuple[int, str]] = []
    try:
        with ThreadPoolExecutor(max_workers=args.threads) as executor:
            futures = [
                executor.submit(scan, target_ip, port, args.timeout)
                for port in range(args.start, args.end + 1)
            ]
            for future in as_completed(futures):
                result = future.result()
                if result is not None:
                    open_ports.append(result)
    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user.")
        return 130

    print(f"\n[~] Open ports found: {len(open_ports)}")
    print(f"[~] Scan Completed at: {datetime.now().isoformat(timespec='seconds')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
