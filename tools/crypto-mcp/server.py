#!/usr/bin/env python3
"""crypto-tools MCP sidecar (Cerberos port, Phase 3 Stage B).

Copyright (C) 2025 Keygraph, Inc.  AGPL-3.0-or-later.

A tiny stdlib-only MCP Streamable-HTTP server that exposes the crypto/web3
analysis binaries to ARTEX agents with fixed argv construction (never a
shell), workspace path confinement, per-call timeouts, an output size cap and
a concurrency cap.

Tools (each accepts a workspace-relative *path* or *project*):
  slither, aderyn, mythril, halmos, solana_fender, cosmwasm_check,
  trufflehog, gitleaks, forge_build, forge_test, anvil_fork

Environment:
  CRYPTO_MCP_ROOT      workspace root (default /workspace)
  CRYPTO_MCP_BIND      listen address (default 0.0.0.0)
  CRYPTO_MCP_PORT      listen port (default 8791)
  CRYPTO_MCP_MAX_CONC  max concurrent tool calls (default 4)
  CRYPTO_MCP_TIMEOUT   default tool timeout seconds (default 120)
  CRYPTO_MCP_MAX_OUT   output cap per stream in bytes (default 262144)

When a binary is not installed the tool returns {installed: false} instead of
failing, so the sidecar can be built slim and grow tools independently.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import shutil
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

PROTOCOL_VERSION = "2025-06-18"
SERVER_NAME = "crypto-tools"
SERVER_VERSION = "1.0.0"

MAX_OUT = int(os.environ.get("CRYPTO_MCP_MAX_OUT", "262144"))
DEFAULT_TIMEOUT = int(os.environ.get("CRYPTO_MCP_TIMEOUT", "120"))
MAX_CONC = int(os.environ.get("CRYPTO_MCP_MAX_CONC", "4"))
WORKSPACE_ROOT = Path(os.environ.get("CRYPTO_MCP_ROOT", "/workspace")).resolve()


class ToolError(Exception):
    pass


def confine(rel: str) -> Path:
    """Resolve a workspace-relative path, rejecting traversal/symlink escapes."""
    if not isinstance(rel, str) or not rel.strip():
        raise ToolError("path must be a non-empty workspace-relative path")
    if "\x00" in rel:
        raise ToolError("path contains a NUL byte")
    p = Path(rel)
    if p.is_absolute():
        raise ToolError("path must be relative to the workspace root")
    root = WORKSPACE_ROOT.resolve()
    target = (root / p)
    # Resolve the deepest existing ancestor and verify containment.
    try:
        real = target.resolve(strict=True)
    except FileNotFoundError:
        raise ToolError(f"path not found in workspace: {rel}")
    try:
        real.relative_to(root)
    except ValueError:
        raise ToolError(f"path escapes workspace: {rel}")
    return real


def cap(text: str | bytes | None, limit: int | None = None) -> str:
    if limit is None:
        limit = MAX_OUT
    if text is None:
        return ""
    if isinstance(text, bytes):
        text = text.decode("utf-8", errors="replace")
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n...[truncated at {limit} chars]"


def run_argv(command: str, args: list[str], cwd: Path | None, timeout: int) -> dict[str, Any]:
    """Run a fixed argv (never a shell), bounded in time and output."""
    path = shutil.which(command)
    if path is None:
        return {"installed": False, "exit_code": None, "stdout": "", "stderr": f"{command} not installed", "timed_out": False}
    start = time.monotonic()
    try:
        proc = subprocess.run(
            [path, *args],
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            timeout=timeout,
            shell=False,
            env={**os.environ, "NO_COLOR": "1"},
        )
        return {
            "installed": True,
            "exit_code": proc.returncode,
            "stdout": cap(proc.stdout),
            "stderr": cap(proc.stderr),
            "timed_out": False,
            "duration_ms": int((time.monotonic() - start) * 1000),
        }
    except subprocess.TimeoutExpired as e:
        return {
            "installed": True,
            "exit_code": None,
            "stdout": cap(e.stdout),
            "stderr": cap(e.stderr) or f"timed out after {timeout}s",
            "timed_out": True,
            "duration_ms": int((time.monotonic() - start) * 1000),
        }


def _path_arg(args: dict[str, Any]) -> Path:
    return confine(args.get("path", "."))


def _project_arg(args: dict[str, Any]) -> Path:
    return confine(args.get("project", "."))


TOOLS: dict[str, dict[str, Any]] = {
    "slither": {
        "description": "Static analysis of Solidity contracts with slither (workspace-relative path).",
        "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
        "build": lambda a: ("slither", ["--no-color", "--json", "-", str(_path_arg(a))], _project_arg(a), DEFAULT_TIMEOUT),
    },
    "aderyn": {
        "description": "Static analysis of Solidity projects with aderyn (workspace-relative project dir).",
        "inputSchema": {"type": "object", "properties": {"project": {"type": "string"}}, "required": ["project"]},
        "build": lambda a: ("aderyn", [str(_project_arg(a))], _project_arg(a), DEFAULT_TIMEOUT),
    },
    "mythril": {
        "description": "Symbolic execution of a Solidity file with mythril (workspace-relative path).",
        "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
        "build": lambda a: ("myth", ["analyze", str(_path_arg(a)), "--solc-json", "mythril.json"], _project_arg(a), min(300, DEFAULT_TIMEOUT * 2)),
    },
    "halmos": {
        "description": "Symbolic testing of Foundry tests with halmos (match_test optional).",
        "inputSchema": {"type": "object", "properties": {"project": {"type": "string"}, "match_test": {"type": "string"}}, "required": ["project"]},
        "build": lambda a: ("halmos", (["--match-test", str(a["match_test"])] if a.get("match_test") else []), _project_arg(a), min(300, DEFAULT_TIMEOUT * 2)),
    },
    "solana_fender": {
        "description": "Solana program static analysis with solana-fender (workspace-relative project dir).",
        "inputSchema": {"type": "object", "properties": {"project": {"type": "string"}}, "required": ["project"]},
        "build": lambda a: ("solana-fender", [str(_project_arg(a))], _project_arg(a), DEFAULT_TIMEOUT),
    },
    "cosmwasm_check": {
        "description": "CosmWasm contract checks (workspace-relative project dir).",
        "inputSchema": {"type": "object", "properties": {"project": {"type": "string"}}, "required": ["project"]},
        "build": lambda a: ("cosmwasm-check", [str(_project_arg(a))], _project_arg(a), DEFAULT_TIMEOUT),
    },
    "trufflehog": {
        "description": "Secret scanning of files/dirs with trufflehog (workspace-relative path, no verification).",
        "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
        "build": lambda a: ("trufflehog", ["filesystem", "--no-update", "--json", str(_path_arg(a))], None, DEFAULT_TIMEOUT),
    },
    "gitleaks": {
        "description": "Secret scanning with gitleaks (workspace-relative path).",
        "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
        "build": lambda a: ("gitleaks", ["detect", "--no-banner", "--source", str(_path_arg(a))], None, DEFAULT_TIMEOUT),
    },
    "forge_build": {
        "description": "Run `forge build` in a workspace-relative Foundry project (offline-friendly).",
        "inputSchema": {"type": "object", "properties": {"project": {"type": "string"}}, "required": ["project"]},
        "build": lambda a: ("forge", ["build"], _project_arg(a), min(300, DEFAULT_TIMEOUT * 2)),
    },
    "forge_test": {
        "description": "Run `forge test` in a workspace-relative Foundry project; fork_url/match_test optional.",
        "inputSchema": {"type": "object", "properties": {"project": {"type": "string"}, "match_test": {"type": "string"}, "fork_url": {"type": "string"}, "fork_block": {"type": "integer"}}, "required": ["project"]},
        "build": lambda a: (
            "forge",
            (["test", "-vvvv"]
             + (["--match-test", str(a["match_test"])] if a.get("match_test") else [])
             + (["--fork-url", str(a["fork_url"])] if a.get("fork_url") else [])
             + (["--fork-block-number", str(int(a["fork_block"]))] if a.get("fork_block") is not None else [])),
            _project_arg(a),
            min(300, DEFAULT_TIMEOUT * 2),
        ),
    },
    "anvil_fork": {
        "description": "Start an ephemeral local anvil fork of a chain RPC (returns pid and rpc_url; never touches mainnet).",
        "inputSchema": {"type": "object", "properties": {"fork_url": {"type": "string"}, "block": {"type": "integer"}}, "required": ["fork_url"]},
        "build": None,
    },
}

_SEM = threading.BoundedSemaphore(max(1, MAX_CONC))
_ANVIL_PROCS: dict[int, subprocess.Popen] = {}
_ANVIL_LOCK = threading.Lock()


def anvil_fork(args: dict[str, Any]) -> dict[str, Any]:
    fork_url = str(args.get("fork_url", ""))
    if not fork_url.startswith(("http://", "https://")):
        raise ToolError("fork_url must be http(s)")
    path = shutil.which("anvil")
    if path is None:
        return {"installed": False, "stdout": "", "stderr": "anvil not installed", "exit_code": None, "timed_out": False}
    port = 18000 + (len(_ANVIL_PROCS) % 1000)
    cmd = [path, "--fork-url", fork_url, "--port", str(port), "--host", "127.0.0.1"]
    if args.get("block") is not None:
        cmd += ["--fork-block-number", str(int(args["block"]))]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    time.sleep(1.0)
    if proc.poll() is not None:
        err = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
        return {"installed": True, "exit_code": proc.returncode, "stdout": "", "stderr": cap(err), "timed_out": False}
    with _ANVIL_LOCK:
        _ANVIL_PROCS[port] = proc
    return {"installed": True, "exit_code": 0, "stdout": json.dumps({"pid": proc.pid, "port": port, "rpc_url": f"http://127.0.0.1:{port}"}), "stderr": "", "timed_out": False}


def call_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    spec = TOOLS.get(name)
    if spec is None:
        raise ToolError(f"unknown tool {name}")
    with _SEM:
        if name == "anvil_fork":
            return anvil_fork(args)
        command, argv, cwd, timeout = spec["build"](args)
        if not any(ch in command for ch in ";&|`$<>"):
            pass
        res = run_argv(command, argv, cwd, timeout)
    res["tool"] = name
    return res


def _rpc_result(rid: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": rid, "result": result}


def _rpc_error(rid: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}}


def handle_rpc(req: dict[str, Any]) -> dict[str, Any] | None:
    method = req.get("method")
    rid = req.get("id")
    params = req.get("params") or {}
    if method == "initialize":
        return _rpc_result(rid, {
            "protocolVersion": params.get("protocolVersion") if params.get("protocolVersion") in (PROTOCOL_VERSION, "2025-03-26", "2024-11-05") else PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
        })
    if method == "notifications/initialized":
        return None
    if method == "ping":
        return _rpc_result(rid, {})
    if method == "tools/list":
        return _rpc_result(rid, {"tools": [
            {"name": name, "description": spec["description"], "inputSchema": spec["inputSchema"]}
            for name, spec in TOOLS.items()
        ]})
    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        try:
            res = call_tool(str(name), args if isinstance(args, dict) else {})
            return _rpc_result(rid, {"content": [{"type": "text", "text": json.dumps(res)}], "isError": False})
        except ToolError as e:
            return _rpc_result(rid, {"content": [{"type": "text", "text": str(e)}], "isError": True})
    if method == "notifications/cancelled":
        return None
    return _rpc_error(rid, -32601, f"method not found: {method}")


class Handler(BaseHTTPRequestHandler):
    server_version = SERVER_NAME

    def log_message(self, fmt: str, *args: Any) -> None:  # keep stderr quiet in prod
        if os.environ.get("CRYPTO_MCP_VERBOSE"):
            super().log_message(fmt, *args)

    def _send(self, code: int, payload: Any = None) -> None:
        body = b"" if payload is None else json.dumps(payload).encode("utf-8")
        self.send_response(code)
        if payload is not None:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("MCP-Protocol-Version", PROTOCOL_VERSION)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):  # health and SSE-less discovery
        if self.path in ("/health", "/healthz"):
            self._send(200, {"ok": True, "tools": sorted(TOOLS)})
        else:
            self._send(405, {"error": "POST JSON-RPC to this endpoint"})

    def do_DELETE(self):
        self._send(200, {})

    def do_POST(self):
        if self.path not in ("/", "/mcp"):
            self._send(404, {"error": "not found"})
            return
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > 2 * 1024 * 1024:
            self._send(413, {"error": "invalid body size"})
            return
        try:
            req = json.loads(self.rfile.read(length))
        except json.JSONDecodeError:
            self._send(400, {"error": "invalid JSON"})
            return
        if isinstance(req, list):
            out = [r for r in (handle_rpc(x) for x in req if isinstance(x, dict)) if r is not None]
            if not out:
                self._send(202)
            else:
                self._send(200, out)
            return
        if not isinstance(req, dict):
            self._send(400, {"error": "invalid JSON-RPC frame"})
            return
        resp = handle_rpc(req)
        if resp is None:
            self._send(202)
        else:
            self._send(200, resp)


def main() -> int:
    global WORKSPACE_ROOT
    ap = argparse.ArgumentParser()
    ap.add_argument("--bind", default=os.environ.get("CRYPTO_MCP_BIND", "0.0.0.0"))
    ap.add_argument("--port", type=int, default=int(os.environ.get("CRYPTO_MCP_PORT", "8791")))
    ap.add_argument("--root", default=str(WORKSPACE_ROOT))
    ns = ap.parse_args()
    WORKSPACE_ROOT = Path(ns.root).resolve()
    WORKSPACE_ROOT.mkdir(parents=True, exist_ok=True)
    srv = ThreadingHTTPServer((ns.bind, ns.port), Handler)
    print(f"[crypto-tools] listening on {ns.bind}:{ns.port} root={WORKSPACE_ROOT} tools={sorted(TOOLS)}", file=sys.stderr)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
