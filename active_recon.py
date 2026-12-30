#!/usr/bin/env python3
"""Top-level CLI for Active Recon tools.

Subcommands:
- ctf-scan: run tools/ctf_scanner.py
- passive: run recon1.0.py (passive recon)
- web-ui: run tools/web_ui.py (Flask)
- study: run studytimer/study.sh
"""
import argparse
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def _clean_forwarded_args(args):
    """Strip a single leading '--' separator left by argparse.REMAINDER."""
    forwarded = list(args or [])
    if forwarded and forwarded[0] == "--":
        forwarded = forwarded[1:]
    return forwarded


def _exec_script(script_path, args, use_python=True):
    """Validate script existence and execute it safely."""
    path = Path(script_path)
    if not path.is_file():
        print(f"Error: target script not found: {path}", file=sys.stderr)
        return 127

    forwarded = _clean_forwarded_args(args)
    if use_python:
        cmd = [sys.executable, str(path)] + forwarded
    elif os.access(path, os.X_OK):
        cmd = [str(path)] + forwarded
    else:
        cmd = ["bash", str(path)] + forwarded

    try:
        return subprocess.call(cmd)
    except KeyboardInterrupt:
        return 130
    except OSError as exc:
        print(f"Error launching {path}: {exc}", file=sys.stderr)
        return 126


def run_ctf_scan(args):
    return _exec_script(ROOT / "tools" / "ctf_scanner.py", args, use_python=True)


def run_passive(args):
    return _exec_script(ROOT / "recon1.0.py", args, use_python=True)


def run_web_ui(args):
    return _exec_script(ROOT / "tools" / "web_ui.py", args, use_python=True)


def run_study(args):
    return _exec_script(ROOT / "studytimer" / "study.sh", args, use_python=False)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="active-recon")
    sub = ap.add_subparsers(dest="cmd")

    sc = sub.add_parser("ctf-scan", help="Run tools/ctf_scanner.py")
    sc.add_argument("rest", nargs=argparse.REMAINDER)

    sp = sub.add_parser("passive", help="Run recon1.0.py passive recon")
    sp.add_argument("rest", nargs=argparse.REMAINDER)

    sw = sub.add_parser("web-ui", help="Run tools/web_ui.py Flask UI")
    sw.add_argument("rest", nargs=argparse.REMAINDER)

    ss = sub.add_parser("study", help="Run studytimer/study.sh")
    ss.add_argument("rest", nargs=argparse.REMAINDER)

    args = ap.parse_args(argv)
    if args.cmd == "ctf-scan":
        return run_ctf_scan(args.rest)
    if args.cmd == "passive":
        return run_passive(args.rest)
    if args.cmd == "web-ui":
        return run_web_ui(args.rest)
    if args.cmd == "study":
        return run_study(args.rest)

    ap.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
