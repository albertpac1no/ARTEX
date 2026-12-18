#!/usr/bin/env python3
"""chimera-signer sidecar (Cerberos port, Phase 3 Stage C/D).

Copyright (C) 2025 Keygraph, Inc.  AGPL-3.0-or-later.

A tiny UNIX-domain-socket signer. The worker never holds the raw key: it sends
{"method":"sign_tx","params":{"txJson":{...},"valueWei":"..."}} and receives
{"signedTx":"0x..."} or {"error":"..."}.

Defense in depth: the sidecar enforces the operator's per-tx value cap
(CHIMERA_SIGNER_MAX_VALUE_WEI, default 0) again after the Go client
(cryptogate.SignerClient) already checked it. Signing is delegated to the
pinned `cast` binary with a fixed argv (never a shell):

  cast mktx --private-key KEY --value WEI --nonce N --gas-limit G --gas-price P
           [--chain CHAIN_ID] [--legacy|--type TYPE] TO [DATA]

Environment:
  CHIMERA_SIGNER_SOCKET       unix socket path (default /run/chimera-signer/signer.sock)
  CHIMERA_SIGNER_PRIVATE_KEY  raw key (prefer key file)
  CHIMERA_SIGNER_KEY_FILE     file containing the raw key (read at startup)
  CHIMERA_SIGNER_MAX_VALUE_WEI per-tx value cap in wei (default 0 = only zero-value txs)
  CHIMERA_SIGNER_CAST         cast binary name (default cast)
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import socketserver
import subprocess
import sys
from typing import Any

HEXCHARS = set("0123456789abcdefABCDEF")


class SignerError(Exception):
    pass


def parse_int(value: Any, field: str) -> int:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, str):
        s = value.strip()
        if s.startswith(("0x", "0X")):
            try:
                return int(s, 16)
            except ValueError:
                pass
        else:
            try:
                return int(s, 10)
            except ValueError:
                pass
    raise SignerError(f"invalid integer for {field}")


def clean_hex(value: Any, field: str) -> str:
    s = str(value).strip()
    if s and s.startswith(("0x", "0X")):
        s = s[2:]
    if s and (any(c not in HEXCHARS for c in s)):
        raise SignerError(f"invalid hex for {field}")
    return "0x" + s if s else ""


class SignerConfig:
    def __init__(self, socket_path: str, private_key: str, max_value_wei: int, cast_bin: str = "cast"):
        self.socket_path = socket_path
        self.private_key = private_key
        self.max_value_wei = max_value_wei
        self.cast_bin = cast_bin


def sign_tx(cfg: SignerConfig, params: dict[str, Any], runner=None) -> str:
    if not isinstance(params, dict):
        raise SignerError("params must be an object")
    tx = params.get("txJson")
    if not isinstance(tx, dict):
        raise SignerError("params.txJson must be an object")
    value_wei = parse_int(params.get("valueWei", "0"), "valueWei")
    if value_wei < 0:
        raise SignerError("valueWei must be >= 0")
    if value_wei > cfg.max_value_wei:
        raise SignerError(f"Tx value {value_wei} wei exceeds operator cap {cfg.max_value_wei} wei")
    to = clean_hex(tx.get("to", ""), "to")
    if not to:
        raise SignerError("txJson.to is required")
    data = clean_hex(tx.get("data", "0x"), "data")
    argv = [cfg.cast_bin, "mktx", "--private-key", cfg.private_key, "--value", str(value_wei)]
    for key, flag in (("nonce", "--nonce"), ("gas", "--gas-limit"), ("gasLimit", "--gas-limit"),
                      ("gasPrice", "--gas-price"), ("maxFeePerGas", "--gas-price"),
                      ("chainId", "--chain")):
        if tx.get(key) is not None:
            argv += [flag, str(parse_int(tx[key], key))]
    if tx.get("maxPriorityFeePerGas") is not None:
        argv += ["--priority-gas-price", str(parse_int(tx["maxPriorityFeePerGas"], "maxPriorityFeePerGas"))]
    argv.append(to)
    if data and data != "0x":
        argv.append(data)
    if runner is None:
        path = shutil.which(cfg.cast_bin)
        if path is None:
            raise SignerError(f"{cfg.cast_bin} not installed")
        argv[0] = path
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=30, shell=False)
        if proc.returncode != 0:
            raise SignerError("cast mktx failed: " + (proc.stderr.strip() or f"exit {proc.returncode}"))
        out = proc.stdout
    else:
        out = runner(argv)
    signed = out.strip().splitlines()[-1].strip() if out.strip() else ""
    if not signed:
        raise SignerError("signer produced no signed tx")
    return signed


def handle_request(cfg: SignerConfig, raw: bytes, runner=None) -> bytes:
    try:
        req = json.loads(raw.decode("utf-8"))
    except Exception:
        return json.dumps({"error": "invalid JSON"}).encode()
    if not isinstance(req, dict) or req.get("method") != "sign_tx":
        return json.dumps({"error": "unknown method"}).encode()
    if not cfg.private_key:
        return json.dumps({"error": "signer has no private key configured"}).encode()
    try:
        signed = sign_tx(cfg, req.get("params") or {}, runner)
        return json.dumps({"signedTx": signed}).encode()
    except SignerError as e:
        return json.dumps({"error": str(e)}).encode()


class Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        self.request.settimeout(15)
        chunks = []
        total = 0
        while True:
            try:
                data = self.request.recv(65536)
            except socket.timeout:
                break
            if not data:
                break
            chunks.append(data)
            total += len(data)
            if total > 1 << 20:
                break
        raw = b"".join(chunks).strip()
        if not raw:
            return
        try:
            self.request.sendall(handle_request(self.server.cfg, raw))
        except OSError:
            pass


class SignerServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, cfg: SignerConfig):
        self.cfg = cfg
        if os.path.exists(cfg.socket_path):
            os.unlink(cfg.socket_path)
        os.makedirs(os.path.dirname(os.path.abspath(cfg.socket_path)), exist_ok=True)
        super().__init__(cfg.socket_path, Handler)
        os.chmod(cfg.socket_path, 0o600)


def config_from_env() -> SignerConfig:
    key = os.environ.get("CHIMERA_SIGNER_PRIVATE_KEY", "").strip()
    key_file = os.environ.get("CHIMERA_SIGNER_KEY_FILE", "").strip()
    if not key and key_file:
        with open(key_file, encoding="utf-8") as fh:
            key = fh.read().strip()
    return SignerConfig(
        socket_path=os.environ.get("CHIMERA_SIGNER_SOCKET", "/run/chimera-signer/signer.sock"),
        private_key=key,
        max_value_wei=int(os.environ.get("CHIMERA_SIGNER_MAX_VALUE_WEI", "0") or "0", 0),
        cast_bin=os.environ.get("CHIMERA_SIGNER_CAST", "cast"),
    )


def main() -> int:
    cfg = config_from_env()
    srv = SignerServer(cfg)
    print(f"[chimera-signer] listening on {cfg.socket_path} cap={cfg.max_value_wei} wei", file=sys.stderr)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
