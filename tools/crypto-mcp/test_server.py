# Copyright (C) 2025 Keygraph, Inc.  AGPL-3.0-or-later.
"""Unit tests for the crypto-tools MCP sidecar (stdlib unittest, fake binaries)."""
from __future__ import annotations

import importlib.util
import json
import os
import shutil
import stat
import sys
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load_server(env: dict[str, str]):
    for k, v in env.items():
        os.environ[k] = v
    spec = importlib.util.spec_from_file_location("crypto_mcp_server", HERE / "server.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


def make_fake_binary(bindir: Path, name: str, script: str) -> None:
    p = bindir / name
    p.write_text("#!/usr/bin/env bash\n" + script + "\n")
    p.chmod(p.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)


class SidecarTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="crypto-mcp-root-"))
        self.bin = Path(tempfile.mkdtemp(prefix="crypto-mcp-bin-"))
        self.outside = Path(tempfile.mkdtemp(prefix="crypto-mcp-outside-"))
        (self.root / "proj").mkdir()
        (self.root / "proj" / "Vault.sol").write_text("contract Vault {}\n")
        (self.outside / "secret.txt").write_text("outside")
        os.symlink(self.outside / "secret.txt", self.root / "escape.txt")
        self.old_path = os.environ.get("PATH", "")
        self.old_root = os.environ.get("CRYPTO_MCP_ROOT")
        os.environ["PATH"] = f"{self.bin}:{self.old_path}"
        self.srv = load_server({"CRYPTO_MCP_ROOT": str(self.root), "CRYPTO_MCP_MAX_OUT": "8192"})

    def tearDown(self):
        os.environ["PATH"] = self.old_path
        if self.old_root is None:
            os.environ.pop("CRYPTO_MCP_ROOT", None)
        else:
            os.environ["CRYPTO_MCP_ROOT"] = self.old_root
        shutil.rmtree(self.root, ignore_errors=True)
        shutil.rmtree(self.bin, ignore_errors=True)
        shutil.rmtree(self.outside, ignore_errors=True)

    def test_tools_list_contains_all_tools(self):
        resp = self.srv.handle_rpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        names = {t["name"] for t in resp["result"]["tools"]}
        for want in ["slither", "aderyn", "mythril", "halmos", "solana_fender", "cosmwasm_check",
                     "trufflehog", "gitleaks", "forge_build", "forge_test", "anvil_fork"]:
            self.assertIn(want, names)
        for t in resp["result"]["tools"]:
            self.assertEqual(t["inputSchema"]["type"], "object")
            self.assertTrue(t["description"])

    def test_initialize_and_unknown_method(self):
        r = self.srv.handle_rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}})
        self.assertEqual(r["result"]["protocolVersion"], "2025-06-18")
        self.assertEqual(r["result"]["serverInfo"]["name"], "crypto-tools")
        self.assertIsNone(self.srv.handle_rpc({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}))
        r = self.srv.handle_rpc({"jsonrpc": "2.0", "id": 2, "method": "nope"})
        self.assertEqual(r["error"]["code"], -32601)

    def test_missing_binary_reports_not_installed(self):
        res = self.srv.call_tool("gitleaks", {"path": "proj"})
        self.assertFalse(res["installed"])
        self.assertEqual(res["exit_code"], None)

    def test_fixed_argv_and_cwd_confinement(self):
        make_fake_binary(self.bin, "slither", 'echo "ARGS:$@"; echo "PWD:$(pwd)"')
        res = self.srv.call_tool("slither", {"path": "proj/Vault.sol"})
        self.assertTrue(res["installed"])
        self.assertEqual(res["exit_code"], 0)
        target = str((self.root / "proj" / "Vault.sol").resolve())
        self.assertIn(f"ARGS:--no-color --json - {target}", res["stdout"])
        self.assertIn(f"PWD:{self.root}", res["stdout"])
        # Shell metacharacters in a file name are passed as argv, not evaluated.
        weird = self.root / "proj" / "a;touch pwned.sol"
        weird.write_text("x")
        make_fake_binary(self.bin, "gitleaks", 'printf "%s\\n" "$@"')
        res = self.srv.call_tool("gitleaks", {"path": "proj/a;touch pwned.sol"})
        self.assertTrue(res["installed"])
        self.assertIn(str(weird.resolve()), res["stdout"])
        self.assertFalse((self.root / "proj" / "pwned").exists())

    def test_path_traversal_and_symlink_escape_rejected(self):
        make_fake_binary(self.bin, "slither", 'echo ok')
        for bad in ["../outside", "/etc/passwd", "escape.txt", "proj/../../x", ""]:
            with self.assertRaises(self.srv.ToolError):
                self.srv.call_tool("slither", {"path": bad})
        # Whole workspace "." is allowed.
        self.assertEqual(self.srv.call_tool("slither", {"path": "."})["exit_code"], 0)

    def test_timeout_and_output_cap(self):
        make_fake_binary(self.bin, "gitleaks", 'sleep 5')
        old = self.srv.DEFAULT_TIMEOUT
        self.srv.DEFAULT_TIMEOUT = 1
        try:
            res = self.srv.call_tool("gitleaks", {"path": "proj"})
            self.assertTrue(res["timed_out"])
            self.assertIsNone(res["exit_code"])
        finally:
            self.srv.DEFAULT_TIMEOUT = old
        make_fake_binary(self.bin, "gitleaks", 'python3 -c "print(\'x\'*500)"')
        self.srv.MAX_OUT = 64
        try:
            res = self.srv.call_tool("gitleaks", {"path": "proj"})
        finally:
            self.srv.MAX_OUT = 8192
        self.assertIn("truncated at 64 chars", res["stdout"])
        self.assertLessEqual(len(res["stdout"]), 64 + 40)

    def test_forge_test_argv_and_anvil_fork(self):
        make_fake_binary(self.bin, "forge", 'echo "FORGE:$@"')
        res = self.srv.call_tool("forge_test", {"project": "proj", "match_test": "test_drain", "fork_url": "https://rpc.example", "fork_block": 123})
        self.assertEqual(res["exit_code"], 0)
        self.assertIn("FORGE:test -vvvv --match-test test_drain --fork-url https://rpc.example --fork-block-number 123", res["stdout"])
        make_fake_binary(self.bin, "anvil", 'sleep 10')
        res = self.srv.call_tool("anvil_fork", {"fork_url": "https://rpc.example"})
        self.assertTrue(res["installed"])
        self.assertEqual(res["exit_code"], 0)
        info = json.loads(res["stdout"])
        self.assertIn("rpc_url", info)
        self.assertTrue(info["rpc_url"].startswith("http://127.0.0.1:"))
        with self.assertRaises(self.srv.ToolError):
            self.srv.call_tool("anvil_fork", {"fork_url": "ftp://x"})
        # Cleanup spawned anvil.
        for proc in self.srv._ANVIL_PROCS.values():
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except Exception:
                proc.kill()

    def test_tools_call_error_and_is_error(self):
        r = self.srv.handle_rpc({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "gitleaks", "arguments": {"path": "escape.txt"}}})
        self.assertTrue(r["result"]["isError"])
        self.assertIn("escapes workspace", r["result"]["content"][0]["text"])
        r = self.srv.handle_rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "nope", "arguments": {}}})
        self.assertTrue(r["result"]["isError"])

    def test_http_roundtrip(self):
        from http.server import ThreadingHTTPServer
        srv = ThreadingHTTPServer(("127.0.0.1", 0), self.srv.Handler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            def post(body):
                req = urllib.request.Request(f"http://127.0.0.1:{port}/mcp", data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
                with urllib.request.urlopen(req, timeout=5) as resp:
                    return resp.status, json.loads(resp.read() or b"null")
            status, body = post({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}})
            self.assertEqual(status, 200)
            self.assertEqual(body["result"]["serverInfo"]["name"], "crypto-tools")
            status, body = post({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            self.assertEqual(status, 200)
            self.assertTrue(any(t["name"] == "slither" for t in body["result"]["tools"]))
            status, body = post({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
            self.assertEqual(status, 202)
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5) as resp:
                self.assertTrue(json.loads(resp.read())["ok"])
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
