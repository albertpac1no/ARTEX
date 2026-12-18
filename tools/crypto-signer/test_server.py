# Copyright (C) 2025 Keygraph, Inc.  AGPL-3.0-or-later.
"""Unit tests for the chimera-signer sidecar (stdlib unittest, fake cast)."""
from __future__ import annotations

import json
import os
import shutil
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import server as signer  # noqa: E402


class SignerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="signer-test-"))
        self.cfg = signer.SignerConfig(str(self.tmp / "s.sock"), "0xkey", 1000, cast_bin="cast")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _call(self, body, runner=None):
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        return json.loads(signer.handle_request(self.cfg, raw, runner))

    def test_sign_tx_builds_fixed_argv_and_cap(self):
        seen = {}

        def runner(argv):
            seen["argv"] = argv
            return "0xsigned\n"

        ok = self._call({"method": "sign_tx", "params": {"txJson": {"to": "0xAbC", "data": "0xdead", "nonce": 3, "gas": 21000, "chainId": 1}, "valueWei": "1000"}}, runner)
        self.assertEqual(ok, {"signedTx": "0xsigned"})
        self.assertEqual(seen["argv"][:6], ["cast", "mktx", "--private-key", "0xkey", "--value", "1000"])
        self.assertIn("--nonce", seen["argv"])
        self.assertIn("--chain", seen["argv"])
        self.assertEqual(seen["argv"][-2:], ["0xAbC", "0xdead"])

        # Cap enforced before runner is called.
        called = []

        def should_not_run(argv):
            called.append(argv)
            return "0x"

        over = self._call({"method": "sign_tx", "params": {"txJson": {"to": "0x1"}, "valueWei": "1001"}}, should_not_run)
        self.assertIn("exceeds operator cap", over["error"])
        self.assertEqual(called, [])

    def test_protocol_and_validation_errors(self):
        self.assertEqual(self._call(b"not json")["error"], "invalid JSON")
        self.assertEqual(self._call({"method": "other"})["error"], "unknown method")
        for params, needle in [
            ({}, "txJson"),
            ({"txJson": {}}, "to is required"),
            ({"txJson": {"to": "0xzz"}}, "invalid hex"),
            ({"txJson": {"to": "0x1"}, "valueWei": "abc"}, "invalid integer"),
            ({"txJson": {"to": "0x1"}, "valueWei": "-1"}, "valueWei must be >= 0"),
            ({"txJson": {"to": "0x1", "nonce": "x"}}, "invalid integer"),
        ]:
            res = self._call({"method": "sign_tx", "params": params}, lambda a: "0x1")
            self.assertIn(needle, res.get("error", ""), params)
        no_key = signer.SignerConfig(self.cfg.socket_path, "", 10)
        res = json.loads(signer.handle_request(no_key, json.dumps({"method": "sign_tx", "params": {"txJson": {"to": "0x1"}}}).encode()))
        self.assertIn("no private key", res["error"])
        # runner failure surfaces as error.
        def fail(argv):
            raise signer.SignerError("cast mktx failed: boom")
        self.assertIn("boom", self._call({"method": "sign_tx", "params": {"txJson": {"to": "0x1"}}}, fail)["error"])

    def test_unix_socket_roundtrip(self):
        sock = str(self.tmp / "sign.sock")
        cfg = signer.SignerConfig(sock, "0xkey", 0)
        srv = signer.SignerServer(cfg)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            self.assertEqual(os.stat(sock).st_mode & 0o777, 0o600)
            client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            client.settimeout(5)
            client.connect(sock)
            client.sendall(json.dumps({"method": "sign_tx", "params": {"txJson": {"to": "0x1"}, "valueWei": "0"}}).encode())
            client.shutdown(socket.SHUT_WR)
            # No cast binary configured/installed in PATH snapshot: either real cast or error.
            data = client.recv(65536)
            client.close()
            res = json.loads(data)
            self.assertTrue("signedTx" in res or "error" in res)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_config_from_env(self):
        old = {k: os.environ.get(k) for k in ("CHIMERA_SIGNER_SOCKET", "CHIMERA_SIGNER_PRIVATE_KEY", "CHIMERA_SIGNER_KEY_FILE", "CHIMERA_SIGNER_MAX_VALUE_WEI")}
        try:
            keyfile = self.tmp / "key"
            keyfile.write_text("0xfromfile\n")
            os.environ["CHIMERA_SIGNER_SOCKET"] = str(self.tmp / "x.sock")
            os.environ["CHIMERA_SIGNER_PRIVATE_KEY"] = ""
            os.environ["CHIMERA_SIGNER_KEY_FILE"] = str(keyfile)
            os.environ["CHIMERA_SIGNER_MAX_VALUE_WEI"] = "0x10"
            cfg = signer.config_from_env()
            self.assertEqual(cfg.private_key, "0xfromfile")
            self.assertEqual(cfg.max_value_wei, 16)
            self.assertEqual(cfg.socket_path, str(self.tmp / "x.sock"))
        finally:
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v


if __name__ == "__main__":
    unittest.main()
