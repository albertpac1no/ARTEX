#!/usr/bin/env python3
"""Import a Cerberos ScopeManifest (YAML/JSON) into an ARTEX task.

Reads a Cerberos scope manifest (in_scope/exclusions/destructive_actions/c2/
max_scan_* fields, optionally extended with the crypto-arm policy fields) and
translates it into ARTEX REST calls:

  * POST /api/tasks/{id}/scope        for each in_scope host/domain/ip/cidr
  * POST /api/tasks/{id}/constraints  for each exclusion (kind=deny)
  * PUT  /api/tasks/{id}/action-policy for the typed destructive-action policy

Usage:
  ARTEX_URL=http://5.230.75.143:8787 ARTEX_USER=ARTEX ARTEX_PASS=... \
    python3 scripts/import_scope_manifest.py --manifest scope.yaml --task 42 --dry-run
  python3 scripts/import_scope_manifest.py --manifest scope.yaml --task 42 \
    --api-url http://... --token "$JWT"

Without --dry-run the script performs the calls in order and prints each
response status. Login uses POST /api/auth/login when no --token is given.
YAML input needs PyYAML (available in the dev environment); JSON always works.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import sys
import urllib.error
import urllib.request

POLICY_FIELDS = [
    "allow_credential_spray",
    "max_creds_sprayed_per_hour",
    "allow_foothold",
    "allow_lateral_movement",
    "allow_onchain_broadcast",
    "max_tx_value_usd",
    "customer_authorization_signed",
    "forbid_delete_operations",
    "forbid_mass_pii_reads",
    "max_scan_duration_hours",
    "max_scan_cost_usd",
    "one_live_account_max",
    "avoid_paid_orders",
    "c2_host",
    "c2_ports",
    "allow_origin_probe",
    "allow_cf_bypass",
]


def load_manifest(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        text = fh.read()
    if path.endswith(".json"):
        return json.loads(text)
    try:
        import yaml  # type: ignore
    except ImportError as exc:  # pragma: no cover
        raise SystemExit("YAML manifest needs PyYAML (pip install pyyaml) or use JSON") from exc
    data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise SystemExit("manifest root must be a mapping")
    return data


def classify_scope_entry(value: str) -> tuple[str, str] | None:
    """Maps one manifest in_scope entry to (kind, value), or None to skip."""
    v = value.strip()
    if not v:
        return None
    # URLs: take the host part. Host/path entries drop the path, CIDR entries keep the mask.
    if "://" in v:
        v = v.split("://", 1)[1].split("/", 1)[0]
    elif "/" in v:
        head, tail = v.split("/", 1)
        if not tail.isdigit():
            v = head
    if v.startswith("*."):
        return ("root_domain", v[2:])
    try:
        ip = ipaddress.ip_network(v, strict=False)
    except ValueError:
        ip = None
    if ip is not None:
        if "/" in v and ip.prefixlen not in (ip.max_prefixlen,):
            return ("cidr", str(ip))
        return ("ip", v)
    if not v:
        return None
    return ("subdomain", v)


def merge_policy(manifest: dict) -> dict:
    policy: dict = {}
    da = manifest.get("destructive_actions") or {}
    if isinstance(da, dict):
        for k in POLICY_FIELDS:
            if k in da and da[k] not in (None, ""):
                policy[k] = da[k]
    for k in POLICY_FIELDS:
        if k in manifest and manifest[k] not in (None, ""):
            policy[k] = manifest[k]
    return policy


def manifest_to_actions(manifest: dict, task_id: str) -> list[dict]:
    """Pure translation: returns the ordered list of planned HTTP calls."""
    actions: list[dict] = []
    base = f"/api/tasks/{task_id}"
    seen_scope: set[tuple[str, str]] = set()

    def add_scope(kind: str, value: str, reason: str) -> None:
        key = (kind, value)
        if key in seen_scope:
            return
        seen_scope.add(key)
        actions.append({
            "method": "POST",
            "path": base + "/scope",
            "body": {"kind": kind, "value": value, "reason": reason},
            "label": f"scope {kind} {value}",
        })

    apex = manifest.get("target_apex")
    if isinstance(apex, str) and apex.strip():
        add_scope("root_domain", apex.strip(), "scope manifest target_apex")

    for entry in manifest.get("in_scope") or []:
        if not isinstance(entry, str):
            continue
        mapped = classify_scope_entry(entry)
        if mapped is None:
            continue
        kind, value = mapped
        if kind == "subdomain":
            if isinstance(apex, str) and value.lower() == apex.strip().lower():
                kind = "root_domain"
            else:
                try:
                    ipaddress.ip_network(value, strict=False)
                    kind = "ip"
                except ValueError:
                    pass
        add_scope(kind, value, "scope manifest in_scope")

    for entry in manifest.get("exclusions") or []:
        if not isinstance(entry, str) or not entry.strip():
            continue
        text = entry.strip()
        if text.startswith("/"):
            text = "Do not target path or URL prefix " + text
        else:
            text = "Do not target " + text
        actions.append({
            "method": "POST",
            "path": base + "/constraints",
            "body": {"kind": "deny", "text": text + " (scope manifest exclusion)"},
            "label": "constraint deny " + entry.strip(),
        })

    policy = merge_policy(manifest)
    if policy:
        actions.append({
            "method": "PUT",
            "path": base + "/action-policy",
            "body": policy,
            "label": "action policy",
        })
    return actions


class Client:
    def __init__(self, base_url: str, token: str = ""):
        self.base_url = base_url.rstrip("/")
        self.token = token

    def _raw(self, method: str, path: str, body=None, timeout: int = 30):
        data = None if body is None else json.dumps(body).encode("utf-8")
        req = urllib.request.Request(self.base_url + path, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        if self.token:
            req.add_header("Authorization", "Bearer " + self.token)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", "replace")
                try:
                    return resp.status, json.loads(raw) if raw else None
                except json.JSONDecodeError:
                    return resp.status, raw
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", "replace")
            try:
                parsed = json.loads(raw) if raw else None
            except json.JSONDecodeError:
                parsed = raw
            return exc.code, parsed

    def login(self, username: str, password: str) -> None:
        status, data = self._raw("POST", "/api/auth/login", {"username": username, "password": password})
        if status != 200:
            raise RuntimeError(f"ARTEX login failed (HTTP {status}): {str(data)[:200]}")
        token = data.get("token") if isinstance(data, dict) else None
        if not token:
            raise RuntimeError("ARTEX login response carried no token")
        self.token = token

    def call(self, action: dict):
        return self._raw(action["method"], action["path"], action["body"], timeout=60)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Import a Cerberos ScopeManifest into an ARTEX task")
    p.add_argument("--manifest", required=True, help="ScopeManifest YAML/JSON file")
    p.add_argument("--task", required=True, help="ARTEX task id")
    p.add_argument("--api-url", default=os.environ.get("ARTEX_URL", "http://5.230.75.143:8787"))
    p.add_argument("--token", default=os.environ.get("ARTEX_TOKEN", ""))
    p.add_argument("--username", default=os.environ.get("ARTEX_USER", "ARTEX"))
    p.add_argument("--password", default=os.environ.get("ARTEX_PASS", ""))
    p.add_argument("--dry-run", action="store_true", help="print planned calls, do not call the API")
    p.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    args = p.parse_args(argv)

    manifest = load_manifest(args.manifest)
    actions = manifest_to_actions(manifest, str(args.task))

    if args.dry_run:
        if args.json:
            print(json.dumps(actions, indent=2, sort_keys=True))
        else:
            print(f"DRY RUN: {len(actions)} planned call(s) for task {args.task} -> {args.api_url.rstrip('/')}")
            for a in actions:
                print(f"  {a['method']} {a['path']}  [{a['label']}]")
                print("    " + json.dumps(a["body"], sort_keys=True))
        return 0

    client = Client(args.api_url, args.token)
    if not client.token:
        client.login(args.username, args.password)
    failures = 0
    for a in actions:
        status, data = client.call(a)
        ok = 200 <= status < 300
        if not ok:
            failures += 1
        if args.json:
            print(json.dumps({"action": a["label"], "method": a["method"], "path": a["path"], "status": status, "ok": ok}))
        else:
            print(f"{'OK ' if ok else 'ERR'} {status} {a['method']} {a['path']}  [{a['label']}]")
            if not ok:
                print("    " + str(data)[:400])
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
