import logging
import os
import tempfile
import threading
from pathlib import Path
from typing import List, Tuple
from urllib.parse import urlparse

from flask import Flask, jsonify, redirect, render_template_string, request, url_for

logger = logging.getLogger(__name__)

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024  # 64 KiB request body limit

MAX_URLS = 100
ALLOWED_SCHEMES = {"http", "https"}

HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>CTF Scanner Web UI</title>
</head>
<body>
  <h2>CTF Scanner Web UI</h2>
  <form method="post">
    <label for="urls">URLs (one per line, http:// or https://):</label><br>
    <textarea id="urls" name="urls" rows="6" cols="60"></textarea><br>
    <input type="submit" value="Start Scan">
  </form>
  <p>Status: {{ status }}</p>
  {% if error %}
  <p role="alert">{{ error }}</p>
  {% endif %}
</body>
</html>
"""

_STATE_LOCK = threading.Lock()
SCAN_THREAD = None
STATUS = "idle"


def validate_urls(urls_text: str, max_urls: int = MAX_URLS) -> Tuple[List[str], List[str]]:
    """Parse and validate newline-separated HTTP(S) URLs.

    Returns a tuple of (valid_urls, invalid_entries).
    """
    valid: List[str] = []
    invalid: List[str] = []
    for raw_line in urls_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parsed = urlparse(line)
        if parsed.scheme.lower() in ALLOWED_SCHEMES and parsed.netloc:
            valid.append(line)
        else:
            invalid.append(line)
        if len(valid) > max_urls:
            break
    return valid, invalid


def _is_scan_active_locked() -> bool:
    return STATUS in {"queued", "running"} or (SCAN_THREAD is not None and SCAN_THREAD.is_alive())


def run_scan_background(urls: List[str]) -> None:
    global STATUS
    tmp_path = None
    try:
        from tools import ctf_scanner

        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            prefix="web_ctf_urls_",
            suffix=".txt",
            delete=False,
        ) as handle:
            handle.write("\n".join(urls) + "\n")
            tmp_path = Path(handle.name)

        with _STATE_LOCK:
            STATUS = "running"

        ctf_scanner.main(["-i", str(tmp_path), "--concurrency", "2"])

        with _STATE_LOCK:
            STATUS = "completed"
    except Exception:
        logger.exception("Background CTF scan failed")
        with _STATE_LOCK:
            STATUS = "error: scan failed (see server logs)"
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                logger.warning("Failed to remove temporary URL file: %s", tmp_path)


@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = "default-src 'self'; form-action 'self'"
    return response


@app.route("/status", methods=["GET"])
def status_endpoint():
    with _STATE_LOCK:
        current_status = STATUS
        active = _is_scan_active_locked()
    return jsonify({"status": current_status, "active": active})


@app.route("/", methods=["GET", "POST"])
def index():
    global SCAN_THREAD, STATUS
    error_message = None
    status_code = 200

    if request.method == "POST":
        urls_text = request.form.get("urls", "")
        valid_urls, invalid_urls = validate_urls(urls_text)

        if not valid_urls:
            error_message = "Please provide at least one valid http:// or https:// URL."
            status_code = 400
        elif invalid_urls:
            error_message = f"Rejected {len(invalid_urls)} invalid URL(s); only http:// and https:// URLs are allowed."
            status_code = 400
        elif len(valid_urls) > MAX_URLS:
            error_message = f"Too many URLs; maximum allowed per scan is {MAX_URLS}."
            status_code = 400
        else:
            with _STATE_LOCK:
                if _is_scan_active_locked():
                    error_message = "A scan is already in progress. Please wait for it to finish."
                    status_code = 409
                else:
                    STATUS = "queued"
                    SCAN_THREAD = threading.Thread(
                        target=run_scan_background,
                        args=(valid_urls,),
                        daemon=True,
                    )
                    SCAN_THREAD.start()
                    return redirect(url_for("index"))

    with _STATE_LOCK:
        current_status = STATUS

    return render_template_string(HTML, status=current_status, error=error_message), status_code


if __name__ == "__main__":
    host = os.environ.get("WEB_UI_HOST", "127.0.0.1")
    port = int(os.environ.get("WEB_UI_PORT", "5001"))
    app.run(host=host, port=port, debug=False)
