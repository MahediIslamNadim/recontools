"""Security and regression tests for Test.py and studytimer/study.sh."""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent


def _load_test_py():
    spec = importlib.util.spec_from_file_location("test_py_mod", str(ROOT / "Test.py"))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


test_recon = _load_test_py()


class TestPassiveReconTestPy(unittest.TestCase):
    def test_normalize_domain_accepts_valid_inputs(self) -> None:
        self.assertEqual(test_recon.normalize_domain("Example.COM"), "example.com")
        self.assertEqual(
            test_recon.normalize_domain("https://Sub.Example.com:8443/path?a=1"),
            "sub.example.com",
        )
        self.assertEqual(test_recon.normalize_domain("example.com."), "example.com")

    def test_normalize_domain_rejects_traversal_and_injection(self) -> None:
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
                    test_recon.normalize_domain(bad)

    def test_crtsh_strict_suffix_matching_and_wildcard_stripping(self) -> None:
        fake_resp = mock.Mock(status_code=200)
        fake_resp.json.return_value = [
            {"name_value": "*.api.example.com\nwww.example.com\nexample.com"},
            {"name_value": "evil-example.com\nexample.com.attacker.tld"},
            "non-dict-entry",
        ]
        with mock.patch.object(test_recon.session, "get", return_value=fake_resp) as mock_get:
            subs = test_recon.get_crtsh_subdomains("example.com", timeout=6.5)
        self.assertEqual(subs, ["api.example.com", "example.com", "www.example.com"])
        self.assertEqual(mock_get.call_args.kwargs["params"], {"q": "%.example.com", "output": "json"})
        self.assertEqual(mock_get.call_args.kwargs["timeout"], 6.5)

    def test_wayback_uses_https_deterministic_sort_and_handles_edge_cases(self) -> None:
        fake_resp = mock.Mock(status_code=200)
        fake_resp.json.return_value = [
            ["original"],
            ["https://example.com/b"],
            [],
            ["https://example.com/a"],
            ["https://example.com/a"],
        ]
        with mock.patch.object(test_recon.session, "get", return_value=fake_resp) as mock_get:
            urls = test_recon.get_wayback_urls("example.com", limit=2, timeout=8.0)
        self.assertEqual(urls, ["https://example.com/a", "https://example.com/b"])
        self.assertTrue(mock_get.call_args.args[0].startswith("https://"))
        self.assertEqual(mock_get.call_args.kwargs["timeout"], 8.0)
        self.assertEqual(test_recon.get_wayback_urls("example.com", limit=-1), [])

    def test_save_reports_prevent_path_traversal_and_use_utc(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            data = {
                "whois": {},
                "dns": {},
                "asn": {},
                "headers": {},
                "subdomains": [],
                "wayback": [],
            }
            txt_path = Path(test_recon.save_report_text("../../etc/passwd", data, tmpdir))
            json_path = Path(test_recon.save_report_json("../../etc/passwd", data, tmpdir))
            self.assertEqual(txt_path.parent.resolve(), Path(tmpdir).resolve())
            self.assertEqual(json_path.parent.resolve(), Path(tmpdir).resolve())
            payload = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertIn("+00:00", payload["generated"])

    def test_main_returns_exit_code_2_for_invalid_domain(self) -> None:
        self.assertEqual(test_recon.main(["-d", "../../evil"]), 2)


class TestStudyTimerScript(unittest.TestCase):
    SCRIPT = ROOT / "studytimer" / "study.sh"

    def _run(self, *args: str, data_dir: str) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env["STUDY_GAMIFY_DIR"] = data_dir
        return subprocess.run(
            ["bash", str(self.SCRIPT), *args],
            capture_output=True,
            text=True,
            env=env,
        )

    def test_bash_syntax_valid(self) -> None:
        proc = subprocess.run(["bash", "-n", str(self.SCRIPT)], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_start_status_stop_records_utc_session(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            self.assertEqual(self._run("start", data_dir=tmpdir).returncode, 0)
            # Duplicate start must fail
            self.assertNotEqual(self._run("start", data_dir=tmpdir).returncode, 0)

            status_proc = self._run("status", data_dir=tmpdir)
            self.assertEqual(status_proc.returncode, 0)
            self.assertIn("Active session:", status_proc.stdout)

            stop_proc = self._run("stop", data_dir=tmpdir)
            self.assertEqual(stop_proc.returncode, 0)
            self.assertIn("Session stopped", stop_proc.stdout)

            data_file = Path(tmpdir) / "data.json"
            data = json.loads(data_file.read_text(encoding="utf-8"))
            self.assertEqual(len(data["sessions"]), 1)
            session = data["sessions"][0]
            self.assertIn("+00:00", session["start"])
            self.assertIn("+00:00", session["end"])
            self.assertGreaterEqual(session["duration_seconds"], 0)
            self.assertFalse((Path(tmpdir) / "active_session.json").exists())

    def test_config_validation_rejects_negative_nan_inf_and_unknown_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            for bad_val in ("0", "-5", "nan", "inf", "abc"):
                with self.subTest(bad_val=bad_val):
                    proc = self._run("config", "set", "xp_per_min", bad_val, data_dir=tmpdir)
                    self.assertNotEqual(proc.returncode, 0)

            bad_key = self._run("config", "set", "unknown_key", "2", data_dir=tmpdir)
            self.assertEqual(bad_key.returncode, 2)

            ok = self._run("config", "set", "xp_per_min", "2.5", data_dir=tmpdir)
            self.assertEqual(ok.returncode, 0)
            data = json.loads((Path(tmpdir) / "data.json").read_text(encoding="utf-8"))
            self.assertEqual(data["config"]["xp_per_min"], 2.5)

    def test_stats_validation_and_legacy_naive_timestamp_support(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            # Initialize data file via export
            self.assertEqual(self._run("export", data_dir=tmpdir).returncode, 0)
            data_file = Path(tmpdir) / "data.json"
            data_file.write_text(
                json.dumps(
                    {
                        "sessions": [
                            {
                                "start": "2020-01-01T00:00:00",
                                "end": "2020-01-01T00:30:00",
                                "duration_seconds": 1800,
                                "minutes": 30,
                                "xp": 120,
                            }
                        ],
                        "config": {"xp_per_min": 1},
                        "achievements": [],
                    }
                ),
                encoding="utf-8",
            )
            stats_all = self._run("stats", "all", data_dir=tmpdir)
            self.assertEqual(stats_all.returncode, 0)
            self.assertIn("Sessions: 1", stats_all.stdout)
            self.assertIn("Level: Bronze", stats_all.stdout)

            stats_week = self._run("stats", "week", data_dir=tmpdir)
            self.assertEqual(stats_week.returncode, 0)
            self.assertIn("Sessions: 0", stats_week.stdout)

            bad_period = self._run("stats", "decade", data_dir=tmpdir)
            self.assertEqual(bad_period.returncode, 2)

    def test_unknown_command_returns_nonzero(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            proc = self._run("nonexistent-cmd", data_dir=tmpdir)
            self.assertEqual(proc.returncode, 2)

    def test_corrupted_data_file_fails_gracefully(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            (Path(tmpdir) / "data.json").write_text("{corrupted", encoding="utf-8")
            proc = self._run("stats", data_dir=tmpdir)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("Error reading data file", proc.stderr)


if __name__ == "__main__":
    unittest.main()
