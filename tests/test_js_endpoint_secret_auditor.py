"""Unit tests for js_endpoint_secret_auditor."""

from __future__ import annotations

import unittest

from js_endpoint_secret_auditor import (
    audit_js_content,
    format_markdown_report,
    redact_secret,
)


class TestJsEndpointSecretAuditor(unittest.TestCase):
    def test_redact_secret_masks_middle(self) -> None:
        self.assertEqual(redact_secret("short"), "***")
        self.assertEqual(redact_secret("AKIAIOSFODNN7EXAMPLE"), "AKIAIO...MPLE")

    def test_extracts_endpoints_websockets_sourcemaps_and_redacts_secrets(self) -> None:
        # Build synthetic test tokens dynamically so no real secret literal exists
        fake_aws = "AKIA" + "0123456789ABCDEF"
        fake_gh = "ghp_" + ("a1B2c3D4e5F6" * 3)
        sample_js = "\n".join(
            [
                'const api = "/api/v1/users";',
                'const admin = "/admin/debug/panel";',
                'const ws = "wss://realtime.example.com/socket";',
                f'const cfg = {{ aws: "{fake_aws}", gh: "{fake_gh}" }};',
                "//# sourceMappingURL=app.bundle.js.map",
            ]
        )

        res = audit_js_content(sample_js, source_name="app.bundle.js")
        self.assertEqual(res["endpoint_count"], 2)
        self.assertIn("/admin/debug/panel", res["sensitive_endpoints"])
        self.assertEqual(res["websocket_urls"], ["wss://realtime.example.com/socket"])
        self.assertEqual(res["source_maps"], ["app.bundle.js.map"])
        self.assertEqual(res["secret_count"], 2)

        # Ensure full raw secrets never appear in report output
        md = format_markdown_report(res)
        self.assertNotIn(fake_aws, md)
        self.assertNotIn(fake_gh, md)
        self.assertIn("AKIA01...CDEF", md)


if __name__ == "__main__":
    unittest.main()
