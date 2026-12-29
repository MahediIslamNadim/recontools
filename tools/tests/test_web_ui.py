import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tools import ctf_scanner, web_ui


def _reset_ui_state():
    with web_ui._STATE_LOCK:
        web_ui.STATUS = "idle"
        web_ui.SCAN_THREAD = None


def test_validate_urls_accepts_http_and_https():
    valid, invalid = web_ui.validate_urls(
        "# comment\nhttps://example.com/a\nhttp://localhost:8080/test\n\n"
    )
    assert valid == ["https://example.com/a", "http://localhost:8080/test"]
    assert invalid == []


def test_validate_urls_rejects_unsafe_schemes():
    valid, invalid = web_ui.validate_urls(
        "file:///etc/passwd\njavascript:alert(1)\nftp://example.com\nnot-a-url\n"
    )
    assert valid == []
    assert len(invalid) == 4


def test_security_headers_present_on_get():
    _reset_ui_state()
    client = web_ui.app.test_client()
    resp = client.get("/")
    assert resp.status_code == 200
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert resp.headers.get("Referrer-Policy") == "no-referrer"
    assert "default-src 'self'" in resp.headers.get("Content-Security-Policy", "")


def test_post_rejects_invalid_urls_with_400():
    _reset_ui_state()
    client = web_ui.app.test_client()
    resp = client.post("/", data={"urls": "file:///etc/passwd"})
    assert resp.status_code == 400


def test_post_rejects_concurrent_scan_with_409():
    _reset_ui_state()
    with web_ui._STATE_LOCK:
        web_ui.STATUS = "running"
    client = web_ui.app.test_client()
    resp = client.post("/", data={"urls": "https://example.com"})
    assert resp.status_code == 409
    _reset_ui_state()


def test_run_scan_background_passes_argv_and_cleans_tempfile(monkeypatch):
    _reset_ui_state()
    captured = {}

    def fake_main(argv=None):
        captured["argv"] = argv
        input_path = Path(argv[argv.index("-i") + 1])
        captured["path"] = input_path
        captured["exists_during_run"] = input_path.exists()
        captured["contents"] = input_path.read_text(encoding="utf-8")

    monkeypatch.setattr(ctf_scanner, "main", fake_main)
    web_ui.run_scan_background(["https://example.com"])

    assert captured["exists_during_run"] is True
    assert captured["contents"].strip() == "https://example.com"
    assert captured["argv"][0] == "-i"
    assert not captured["path"].exists()
    assert web_ui.STATUS == "completed"


def test_safe_filename_prevents_dot_and_traversal_names():
    assert ctf_scanner.safe_filename("..") == "page"
    assert ctf_scanner.safe_filename(".") == "page"
    assert ctf_scanner.safe_filename("") == "page"
    assert ".." not in ctf_scanner.safe_filename("https://example.com/../../secret")
