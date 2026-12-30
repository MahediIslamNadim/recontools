#!/usr/bin/env bash
# Lightweight but powerful orchestration for active recon tasks.
# Runs nmap, nikto, whatweb, gobuster/dirb if available and stores outputs under a target-specific directory.

set -euo pipefail

USAGE="Usage: $0 -t target_or_file [-o output_dir] [-p ports] [--fast] [--only nmap,nikto,whatweb,gobuster]
Examples:
  $0 -t example.com
  $0 -t targets.txt -o /tmp/out --only nmap,whatweb
"

OUT_DIR="khoba_active"
PORTS="1-65535"
ONLY=""
FAST=0
DRY_RUN=0
WORDLIST="/usr/share/wordlists/dirb/common.txt"
NMAP_ARGS=""
GOBUSTER_ARGS=""
MAX_CONCURRENCY=10
AGGRESSIVE=0
SHOW_COMMANDS=0
CURL_TIMEOUT=15

require_arg(){
  if [[ "$2" -lt 2 ]]; then
    echo "Error: $1 requires a value." >&2
    echo "$USAGE" >&2
    exit 2
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -t|--target)
      require_arg "$1" $#
      TARGET="$2"; shift 2;;
    -o|--output)
      require_arg "$1" $#
      OUT_DIR="$2"; shift 2;;
    -p|--ports)
      require_arg "$1" $#
      PORTS="$2"; shift 2;;
    --fast)
      FAST=1; shift;;
    --dry-run)
      DRY_RUN=1; shift;;
    --aggressive)
      AGGRESSIVE=1; shift;;
    --show-commands)
      SHOW_COMMANDS=1; shift;;
    --wordlist)
      require_arg "$1" $#
      WORDLIST="$2"; shift 2;;
    --nmap-args)
      require_arg "$1" $#
      NMAP_ARGS="$2"; shift 2;;
    --gobuster-args)
      require_arg "$1" $#
      GOBUSTER_ARGS="$2"; shift 2;;
    -c|--concurrency)
      require_arg "$1" $#
      MAX_CONCURRENCY="$2"; shift 2;;
    --only)
      require_arg "$1" $#
      ONLY="$2"; shift 2;;
    -h|--help)
      echo "$USAGE"; exit 0;;
    *)
      echo "Unknown arg: $1" >&2; echo "$USAGE" >&2; exit 2;;
  esac
done

if [[ -z "${TARGET:-}" ]]; then
  echo "No target specified." >&2; echo "$USAGE" >&2; exit 2
fi

if ! [[ "$MAX_CONCURRENCY" =~ ^[1-9][0-9]*$ ]]; then
  echo "Error: --concurrency must be a positive integer." >&2
  exit 2
fi

if ! [[ "$PORTS" =~ ^[0-9,-]+$ ]]; then
  echo "Error: --ports must contain only digits, commas, and hyphens." >&2
  exit 2
fi

validate_target(){
  local tgt="$1"
  # Reject empty values, path traversal, or anything outside safe hostname/IP/port chars
  if [[ -z "$tgt" || "$tgt" == *".."* ]]; then
    echo "Error: invalid target '$tgt'" >&2
    return 1
  fi
  if ! [[ "$tgt" =~ ^[a-zA-Z0-9._:-]+$ ]]; then
    echo "Error: target '$tgt' contains disallowed characters." >&2
    return 1
  fi
  return 0
}

safe_dir_name(){
  local raw="$1"
  local safe
  safe=$(printf '%s' "$raw" | tr -c 'a-zA-Z0-9._-' '_')
  safe="${safe//../_}"
  printf '%s' "${safe:-target}"
}

format_cmd(){
  local out=""
  local arg
  for arg in "$@"; do
    out+="$(printf '%q ' "$arg")"
  done
  printf '%s' "${out% }"
}

mkdir -p "$OUT_DIR"

run_cmd(){
  local name="$1"; shift
  local display_cmd
  display_cmd="$(format_cmd "$name" "$@")"
  echo "[+] Running $name: $*"
  if [[ "${SHOW_COMMANDS:-0}" == "1" ]]; then
    echo "CMD: $display_cmd"
  fi
  if [[ "${DRY_RUN:-0}" == "1" ]]; then
    echo "DRY: $display_cmd"
    return 0
  fi
  # Execute directly without eval to prevent shell command injection
  "$name" "$@"
}

check_and_run(){
  local tool="$1"; shift
  if [[ -n "$ONLY" && ! ",${ONLY}," == *",${tool},*" ]]; then
    echo "[i] Skipping $tool (not in --only)"
    return 0
  fi
  if command -v "$tool" >/dev/null 2>&1; then
    run_cmd "$tool" "$@"
  else
    echo "[!] $tool not installed; skipping"
  fi
}

process_one(){
  local tgt="$1"
  validate_target "$tgt" || return 1

  local tdir="$OUT_DIR/$(safe_dir_name "$tgt")"
  mkdir -p "$tdir"

  # Build nmap arguments safely in an array
  local -a nm_extra_arr=()
  if [[ -n "$NMAP_ARGS" ]]; then
    read -r -a nm_extra_arr <<< "$NMAP_ARGS"
  fi
  if [[ "$FAST" -ne 1 ]]; then
    nm_extra_arr+=(-A -T4)
  fi
  if [[ "$AGGRESSIVE" -eq 1 ]]; then
    nm_extra_arr+=(-sV -sC --script vuln)
  fi
  check_and_run nmap -Pn -sS -p "$PORTS" "${nm_extra_arr[@]}" -oA "$tdir/nmap" "$tgt"

  # Nikto
  check_and_run nikto -host "$tgt" -o "$tdir/nikto.txt"

  # WhatWeb
  check_and_run whatweb -v -a 3 -o "$tdir/whatweb.txt" "$tgt"

  # Gobuster (dir) fallback to dirb
  if command -v gobuster >/dev/null 2>&1; then
    local -a gb_args_arr=()
    if [[ -n "$GOBUSTER_ARGS" ]]; then
      read -r -a gb_args_arr <<< "$GOBUSTER_ARGS"
    fi
    if [[ "$AGGRESSIVE" -eq 1 && ! " $GOBUSTER_ARGS " == *" -t "* ]]; then
      gb_args_arr+=(-t 50)
    fi
    check_and_run gobuster dir -u "http://$tgt" -w "$WORDLIST" "${gb_args_arr[@]}" -o "$tdir/gobuster.txt" || true
  elif command -v dirb >/dev/null 2>&1; then
    check_and_run dirb "http://$tgt" "$WORDLIST" -o "$tdir/dirb.txt" || true
  else
    echo "[!] No dir discovery tool (gobuster/dirb) installed; skipping"
  fi

  # Optional aggressive TLS checks
  if [[ "$AGGRESSIVE" -eq 1 ]]; then
    if command -v sslscan >/dev/null 2>&1; then
      check_and_run sslscan --no-failed -o "$tdir/sslscan.txt" "$tgt" || true
    elif command -v sslyze >/dev/null 2>&1; then
      if [[ "${DRY_RUN:-0}" == "1" ]]; then
        check_and_run sslyze --regular "$tgt" || true
      else
        check_and_run sslyze --regular "$tgt" > "$tdir/sslyze.txt" || true
      fi
    fi
  fi

  # Save HTTP headers with explicit timeout
  check_and_run curl --max-time "$CURL_TIMEOUT" -sI "http://$tgt" -o "$tdir/headers_http.txt" || true
  check_and_run curl --max-time "$CURL_TIMEOUT" -sI "https://$tgt" -o "$tdir/headers_https.txt" || true

  echo "[+] Finished: $tgt -> $tdir"
}

# If target is a file, iterate
if [[ -f "$TARGET" ]]; then
  running=0
  while IFS= read -r l || [[ -n "$l" ]]; do
    l=$(printf '%s' "$l" | sed 's/[[:space:]]*#.*//' | xargs)
    if [[ -n "$l" ]]; then
      process_one "$l" &
      running=$((running+1))
      if [[ "$running" -ge "$MAX_CONCURRENCY" ]]; then
        wait -n || true
        running=$((running-1))
      fi
    fi
  done < "$TARGET"
  # wait for remaining
  wait
else
  process_one "$TARGET"
fi

echo "All done. Outputs in $OUT_DIR"
