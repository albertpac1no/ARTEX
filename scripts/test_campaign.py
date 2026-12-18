"""Unit tests for scripts/campaign.py (fake REST server, no network)."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import campaign  # noqa: E402


REPORT_T1 = """# Penetration Test Report — Shop

## Summary

- Confirmed findings: **2**

## Findings

### 1. [HIGH] XSS in profile

details

### 2. [LOW] Missing HSTS

details
"""

REPORT_T2 = """# Penetration Test Report — API

## Summary

- Confirmed findings: **2**

## Findings

### 1. [HIGH] xss in profile

### 2. [CRITICAL] Reentrancy drain
"""


class FakeArtex(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _text(self, code, text):
        body = text.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/markdown; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or b"{}")
        if self.path == "/api/auth/login":
            if body.get("username") == "ARTEX" and body.get("password") == "pw":
                return self._json(200, {"token": "tok-1"})
            return self._json(401, {"error": "bad credentials"})
        if self.path == "/api/tasks":
            if self.headers.get("Authorization") != "Bearer tok-1":
                return self._json(401, {"error": "unauthorized"})
            self.server.created.append(body)
            return self._json(200, {"id": str(100 + len(self.server.created))})
        return self._json(404, {"error": "not found"})

    def do_GET(self):
        if self.headers.get("Authorization") != "Bearer tok-1":
            return self._json(401, {"error": "unauthorized"})
        path = self.path.split("?")[0]
        if path == "/api/tasks/t1":
            return self._json(200, {"id": "t1", "name": "Shop", "status": "completed"})
        if path == "/api/tasks/t2":
            return self._json(200, {"id": "t2", "name": "API", "status": "running"})
        if path.startswith("/api/tasks/") and not path.endswith("/report"):
            tid = path.rsplit("/", 1)[-1]
            self.server.polls += 1
            status = "completed" if self.server.polls > 2 else "running"
            return self._json(200, {"id": tid, "name": "New", "status": status})
        if path == "/api/report":
            from urllib.parse import parse_qs, urlparse
            q = parse_qs(urlparse(self.path).query)
            tid = q.get("task", [""])[0]
            if tid == "t1":
                return self._text(200, REPORT_T1)
            if tid == "t2":
                return self._text(200, REPORT_T2)
            if tid in ("101", "102"):
                return self._text(200, REPORT_T1.replace("Shop", "New " + tid))
            return self._json(404, {"error": "no task"})
        return self._json(404, {"error": "not found"})


class CampaignTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeArtex)
        cls.srv.created = []
        cls.srv.polls = 0
        cls.port = cls.srv.server_address[1]
        cls.thread = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.thread.start()
        cls.url = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def setUp(self):
        self.srv.created.clear()
        self.srv.polls = 0

    def test_family_grouping_and_tags(self):
        tasks = [
            {"id": "a", "tech_stack": ["Next", "node"]},
            {"id": "b", "tech_stack": ["node", "postgres"]},
            {"id": "c", "tech_stack": ["solidity"]},
            {"id": "d"},
        ]
        fam = campaign.family_names(tasks)
        self.assertEqual(fam["a"], fam["b"])
        self.assertNotEqual(fam["a"], fam["c"])
        self.assertNotEqual(fam["c"], fam["d"])
        tags = campaign.family_tags(tasks)
        self.assertEqual(tags[fam["a"]], ["next", "node", "postgres"])
        self.assertEqual(tags[fam["c"]], ["solidity"])
        self.assertEqual(tags[fam["d"]], [])

    def test_parse_report_and_duplicates(self):
        r1 = campaign.parse_report(REPORT_T1)
        self.assertEqual(r1["counts"]["high"], 1)
        self.assertEqual(r1["counts"]["low"], 1)
        self.assertEqual(r1["total"], 2)
        r2 = campaign.parse_report(REPORT_T2)
        self.assertEqual(r2["counts"]["critical"], 1)
        dup = campaign.find_duplicates([
            {"id": "t1", "report": r1}, {"id": "t2", "report": r2},
        ])
        self.assertEqual(len(dup), 1)
        self.assertEqual(dup[0]["tasks"], ["t1", "t2"])
        self.assertEqual(dup[0]["severity"], "high")

    def test_login(self):
        self.assertEqual(campaign.login(self.url, "ARTEX", "pw"), "tok-1")
        with self.assertRaises(campaign.ApiError):
            campaign.login(self.url, "ARTEX", "bad")

    def test_aggregate_existing_tasks(self):
        out = os.path.join(tempfile.mkdtemp(), "camp.md")
        jout = os.path.join(tempfile.mkdtemp(), "camp.json")
        specs = [{"id": "t1", "tech_stack": ["next"]}, {"id": "t2", "tech_stack": ["next"]}]
        res = campaign.run_campaign(self.url, "tok-1", ["t1", "t2"], specs, 2, False, 0, "acme", out, jout)
        md = res["markdown"]
        self.assertIn("# Campaign report — acme", md)
        self.assertIn("| t1 | Shop | completed | fam-1 | 0 | 1 | 0 | 1 | 2 |", md)
        self.assertIn("| t2 | API | running | fam-1 | 1 | 1 | 0 | 0 | 2 |", md)
        self.assertIn("Cross-task duplicate findings", md)
        self.assertIn("fam-1", md)
        self.assertIn("tags: next", md)
        self.assertTrue(os.path.exists(out))
        data = json.load(open(jout))
        self.assertEqual(len(data["tasks"]), 2)
        self.assertEqual(len(data["duplicates"]), 1)
        self.assertEqual(data["families"], {"fam-1": ["next"]})

    def test_create_and_wait(self):
        specs = [
            {"name": "n1", "goal": "goal 1", "tech_stack": ["next"], "budget_usd": 1.0},
            {"name": "n2", "goal": "goal 2", "tech_stack": ["solidity"]},
        ]
        res = campaign.run_campaign(self.url, "tok-1", [], specs, 1, True, 5, "new", None, None, poll=0.01)
        result = res["result"]
        self.assertEqual(result["created"], ["101", "102"])
        self.assertEqual(len(self.srv.created), 2)
        # tech_stack is a client-side grouping hint only; not sent to the API.
        self.assertNotIn("tech_stack", self.srv.created[0])
        self.assertEqual(self.srv.created[0]["budget_usd"], 1.0)
        by_id = {t["id"]: t for t in result["tasks"]}
        self.assertNotEqual(by_id["101"]["family"], by_id["102"]["family"])
        self.assertEqual(by_id["101"]["tech_stack"], ["next"])
        self.assertEqual(result["families"][by_id["101"]["family"]], ["next"])
        # wait_tasks polled until the fake task completed.
        self.assertGreaterEqual(self.srv.polls, 2)

    def test_wait_tasks_never_resumes(self):
        # No POST other than task creation happens during wait.
        before = len(self.srv.created)
        statuses = campaign.wait_tasks(self.url, "tok-1", ["t1", "t2"], 0.05, poll=0.01)
        self.assertEqual(statuses["t1"], "completed")
        self.assertEqual(statuses["t2"], "running")
        self.assertEqual(len(self.srv.created), before)

    def test_cli_no_auth_errors(self):
        rc = campaign.main(["--url", self.url, "--tasks", "t1"])
        self.assertEqual(rc, 2)
        rc = campaign.main(["--url", self.url, "--username", "ARTEX", "--password", "bad", "--tasks", "t1"])
        self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
