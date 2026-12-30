"""Security and regression tests for tools/active_recon_scan.sh and passive_recon1.py."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent


def _load_passive_recon1():
    spec = importlib.util.spec_from_file_location("passive_recon1_mod", str(ROOT / "passive_recon1.py"))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


pr1 = _load_passive_recon1()


class TestToolsActiveReconScan(unittest.TestCase):
    SCRIPT = ROOT / "tools" / "active_recon_scan.sh"

    def test_bash_syntax_valid(self) -> None:
        proc = subprocess.run(["bash", "-n", str(self.SCRIPT)], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_blocks_shell_injection_in_target(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            marker = Path(tmpdir) / "injected"
            proc = subprocess.run(
                ["bash", str(self.SCRIPT), "-t", f"example.com;touch {marker}", "-o", tmpdir, "--dry-run"],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertFalse(marker.exists())

    def test_dry_run_valid_target_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            proc = subprocess.run(
                ["bash", str(self.SCRIPT), "-t", "example.com", "-o", tmpdir, "--dry-run", "--only", "curl"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("Finished: example.com", proc.stdout)


class TestPassiveRecon1Hardening(unittest.TestCase):
    def test_normalize_domain_validation(self) -> None:
        self.assertEqual(pr1.normalize_domain("HTTPS://Sub.Example.COM/path"), "sub.example.com")
        for bad in ("", "../../etc/passwd", "example.com;id", "bad..example.com", "localhost"):
            with self.assertRaises(ValueError):
                pr1.normalize_domain(bad)

    def test_crtsh_strict_suffix_matching(self) -> None:
        fake_resp = mock.Mock(status_code=200)
        fake_resp.json.return_value = [
            {"name_value": "*.api.example.com\nexample.com\nevil-example.com\nexample.com.bad.tld"}
        ]
        with mock.patch.object(pr1.session, "get", return_value=fake_resp):
            subs = pr1.get_crtsh_subdomains("example.com")
        self.assertEqual(subs, ["api.example.com", "example.com"])

    def test_asn_and_wayback_enforce_timeout_and_https(self) -> None:
        fake_asn = mock.Mock(status_code=200)
        fake_asn.json.return_value = {"org": "AS12345 Example", "city": "Dhaka", "region": "Dhaka", "country": "BD"}
        with mock.patch("socket.gethostbyname", return_value="93.184.216.34"), mock.patch.object(
            pr1.session, "get", return_value=fake_asn
        ) as mock_get:
            info = pr1.get_asn_info("example.com", timeout=7.5)
        self.assertEqual(info["IP"], "93.184.216.34")
        self.assertEqual(mock_get.call_args.kwargs["timeout"], 7.5)

        fake_wb = mock.Mock(status_code=200)
        fake_wb.json.return_value = [["original"], ["https://example.com/a"]]
        with mock.patch.object(pr1.session, "get", return_value=fake_wb) as mock_wb:
            urls = pr1.get_wayback_urls("example.com", timeout=8.0)
        self.assertEqual(urls, ["https://example.com/a"])
        self.assertTrue(mock_wb.call_args.args[0].startswith("https://"))
        self.assertEqual(mock_wb.call_args.kwargs["timeout"], 8.0)

    def test_save_report_blocks_path_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            report_path = Path(
                pr1.save_report(
                    "../../etc/passwd",
                    {"whois": {}, "dns": {}, "asn": {}, "headers": {}, "subdomains": [], "wayback": []},
                    directory=tmpdir,
                )
            )
            self.assertEqual(report_path.parent.resolve(), Path(tmpdir).resolve())
            self.assertTrue(report_path.exists())


if __name__ == "__main__":
    unittest.main()
