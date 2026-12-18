#!/usr/bin/env python3
"""Unit tests for scripts/import_scope_manifest.py (stdlib unittest)."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import import_scope_manifest as m  # noqa: E402


class ManifestTranslationTest(unittest.TestCase):
    def test_webull_manifest_golden(self):
        manifest = {
            "target_apex": "webull.ca",
            "in_scope": ["webull.ca", "*.webull.ca", "www.webull.ca", "147.0.0.0/24", "147.0.0.1", "https://app.webull.ca/x"],
            "exclusions": ["/signup", "/deposit", "orders.webull.ca"],
            "destructive_actions": {
                "allow_credential_spray": False,
                "allow_foothold": False,
                "allow_lateral_movement": False,
                "forbid_delete_operations": True,
                "forbid_mass_pii_reads": True,
            },
            "max_scan_duration_hours": 3,
            "max_scan_cost_usd": 15,
        }
        actions = m.manifest_to_actions(manifest, 42)
        scopes = [a for a in actions if a["path"].endswith("/scope")]
        self.assertEqual(
            [(a["body"]["kind"], a["body"]["value"]) for a in scopes],
            [
                ("root_domain", "webull.ca"),  # target_apex; *.webull.ca dedupes to the same
                ("subdomain", "www.webull.ca"),
                ("cidr", "147.0.0.0/24"),
                ("ip", "147.0.0.1"),
                ("subdomain", "app.webull.ca"),
            ],
        )
        self.assertEqual(len(scopes), 5)
        cons = [a for a in actions if a["path"].endswith("/constraints")]
        self.assertEqual(len(cons), 3)
        self.assertTrue(all(c["body"]["kind"] == "deny" for c in cons))
        self.assertIn("/signup (scope manifest exclusion)", cons[0]["body"]["text"])
        self.assertIn("orders.webull.ca", cons[2]["body"]["text"])
        pol = [a for a in actions if a["path"].endswith("/action-policy")]
        self.assertEqual(len(pol), 1)
        self.assertEqual(pol[0]["method"], "PUT")
        body = pol[0]["body"]
        self.assertTrue(body["forbid_delete_operations"])
        self.assertTrue(body["forbid_mass_pii_reads"])
        self.assertFalse(body["allow_foothold"])
        self.assertEqual(body["max_scan_duration_hours"], 3)
        self.assertEqual(body["max_scan_cost_usd"], 15)

    def test_top_level_policy_fields_and_dry_run_output(self):
        manifest = {
            "target_apex": "example.com",
            "in_scope": ["10.0.0.5"],
            "allow_onchain_broadcast": False,
            "max_tx_value_usd": 5,
            "customer_authorization_signed": False,
            "allow_origin_probe": True,
            "c2_host": "oob.example.com",
            "c2_ports": [80, 443],
        }
        actions = m.manifest_to_actions(manifest, "7")
        scope = [a for a in actions if a["path"].endswith("/scope")]
        self.assertEqual([(a["body"]["kind"], a["body"]["value"]) for a in scope], [("root_domain", "example.com"), ("ip", "10.0.0.5")])
        pol = [a for a in actions if a["path"].endswith("/action-policy")][0]["body"]
        self.assertEqual(pol["max_tx_value_usd"], 5)
        self.assertTrue(pol["allow_origin_probe"])
        self.assertEqual(pol["c2_host"], "oob.example.com")
        self.assertEqual(pol["c2_ports"], [80, 443])

        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump(manifest, fh)
            path = fh.name
        try:
            import io
            from contextlib import redirect_stdout
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = m.main(["--manifest", path, "--task", "7", "--dry-run", "--json"])
            self.assertEqual(rc, 0)
            planned = json.loads(buf.getvalue())
            self.assertEqual(len(planned), 3)
            self.assertEqual(planned[0]["path"], "/api/tasks/7/scope")
        finally:
            os.unlink(path)

    def test_url_entries_and_empty_manifest(self):
        self.assertEqual(m.classify_scope_entry("https://api.example.com/v1"), ("subdomain", "api.example.com"))
        self.assertIsNone(m.classify_scope_entry(""))
        self.assertEqual(m.manifest_to_actions({}, 1), [])


if __name__ == "__main__":
    unittest.main()
