"""Unit tests for recon1.0.py, active_recon.py, and active_recon_scan.sh."""

import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent


def _load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


recon = _load_module("recon_v1", ROOT / "recon1.0.py")
active_cli = _load_module("active_recon_cli", ROOT / "active_recon.py")


class TestReconDomainAndReporting(unittest.TestCase):
    def test_normalize_domain_valid_inputs(self):
        self.assertEqual(recon.normalize_domain("Example.COM"), "example.com")
        self.assertEqual(recon.normalize_domain("https://Sub.Example.com:8443/path?a=1"), "sub.example.com")
        self.assertEqual(recon.normalize_domain("http://example.com/"), "example.com")
        self.assertEqual(recon.normalize_domain("example.com."), "example.com")

    def test_normalize_domain_rejects_traversal_and_injection(self):
        bad_inputs = [
            "",
            "   ",
            "../../etc/passwd",
            "https://../../evil",
            "example.com;id",
            "example.com $(whoami)",
            "localhost",
            "-bad.example.com",
            "bad..example.com",
        ]
        for bad in bad_inputs:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    recon.normalize_domain(bad)

    def test_get_crtsh_subdomains_strict_suffix_matching(self):
        fake_resp = mock.Mock()
        fake_resp.status_code = 200
        fake_resp.json.return_value = [
            {"name_value": "*.api.example.com\nwww.example.com\nexample.com"},
            {"name_value": "evil-example.com\nexample.com.attacker.tld"},
            "not-a-dict",
        ]
        with mock.patch.object(recon.session, "get", return_value=fake_resp) as mock_get:
            subs = recon.get_crtsh_subdomains("example.com")
        self.assertEqual(subs, ["api.example.com", "example.com", "www.example.com"])
        _, kwargs = mock_get.call_args
        self.assertEqual(kwargs["params"], {"q": "%.example.com", "output": "json"})

    def test_get_wayback_urls_edge_cases(self):
        fake_resp = mock.Mock()
        fake_resp.status_code = 200
        fake_resp.json.return_value = [
            ["original"],
            ["https://example.com/b"],
            [],
            ["https://example.com/a"],
            ["https://example.com/a"],
        ]
        with mock.patch.object(recon.session, "get", return_value=fake_resp) as mock_get:
            urls = recon.get_wayback_urls("example.com", limit=2)
        self.assertEqual(urls, ["https://example.com/a", "https://example.com/b"])
        args, _ = mock_get.call_args
        self.assertTrue(args[0].startswith("https://"))
        self.assertEqual(recon.get_wayback_urls("example.com", limit=-5), [])

    def test_save_reports_prevent_path_traversal(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            data = {"whois": {}, "dns": {}, "asn": {}, "headers": {}, "subdomains": [], "wayback": []}
            txt_path = Path(recon.save_report_text("../../evil", data, tmpdir))
            json_path = Path(recon.save_report_json("../../evil", data, tmpdir))
            self.assertEqual(txt_path.parent.resolve(), Path(tmpdir).resolve())
            self.assertEqual(json_path.parent.resolve(), Path(tmpdir).resolve())
            payload = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertIn("generated", payload)
            self.assertIn("+00:00", payload["generated"])


class TestActiveReconCLI(unittest.TestCase):
    def test_clean_forwarded_args_strips_single_separator(self):
        self.assertEqual(active_cli._clean_forwarded_args(["--", "-d", "example.com"]), ["-d", "example.com"])
        self.assertEqual(active_cli._clean_forwarded_args(["-d", "example.com"]), ["-d", "example.com"])

    def test_missing_script_returns_127(self):
        rc = active_cli._exec_script(ROOT / "does_not_exist.py", [], use_python=True)
        self.assertEqual(rc, 127)

    def test_main_dispatches_passive_subcommand(self):
        with mock.patch.object(active_cli, "run_passive", return_value=0) as mock_run:
            rc = active_cli.main(["passive", "--", "-d", "example.com"])
        self.assertEqual(rc, 0)
        mock_run.assert_called_once_with(["--", "-d", "example.com"])


class TestActiveReconScanScript(unittest.TestCase):
    SCRIPT = ROOT / "active_recon_scan.sh"

    def test_bash_syntax_valid(self):
        proc = subprocess.run(["bash", "-n", str(self.SCRIPT)], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_rejects_command_injection_target(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            marker = Path(tmpdir) / "pwned"
            payload = f"example.com;touch {marker}"
            proc = subprocess.run(
                ["bash", str(self.SCRIPT), "-t", payload, "-o", tmpdir, "--dry-run"],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertFalse(marker.exists())

    def test_dry_run_valid_target_succeeds(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            proc = subprocess.run(
                ["bash", str(self.SCRIPT), "-t", "example.com", "-o", tmpdir, "--dry-run", "--only", "curl"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("Finished: example.com", proc.stdout)


if __name__ == "__main__":
    unittest.main()
