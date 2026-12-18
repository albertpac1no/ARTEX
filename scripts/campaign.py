#!/usr/bin/env python3
"""ARTEX campaign runner (Cerberos port, Phase 4).

Copyright (C) 2025 Keygraph, Inc.  AGPL-3.0-or-later.

Runs a small campaign of ARTEX tasks over the REST API with bounded
concurrency, groups tasks into families by shared tech-stack tags, and
aggregates the per-task reports into one Markdown/JSON campaign report with
cross-family duplicate detection.

Examples:
  # aggregate existing tasks without creating anything
  scripts/campaign.py --url http://5.230.75.143:8787 --tasks 12,15 --out campaign.md

  # create tasks from a campaign file (each task is a normal ARTEX task; keep
  # budgets tight) and wait (bounded) for them to finish/pause
  scripts/campaign.py --file campaign.json --create --wait 1800 --concurrency 2

campaign.json:
  {"name": "acme-web",
   "tasks": [{"name": "acme shop", "description": "acme shop",
              "goal": "Find and verify vulnerabilities in https://shop.acme.test in scope.",
              "tech_stack": ["next", "node"], "budget_usd": 2.0,
              "timeout_seconds": 3600}]}

Auth: --token or ARTEX_TOKEN, else --username/--password or ARTEX_USERNAME /
ARTEX_PASSWORD (POST /api/auth/login). The script never resumes or modifies
paused tasks unless --create is given; waiting only polls.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low", "info")
FINDING_HEADING_RE = re.compile(r"^### \d+\. \[([A-Z]+)\] (.+?)\s*$", re.M)


class ApiError(RuntimeError):
    pass


def _request(url: str, method: str = "GET", token: str | None = None, body: Any = None, timeout: float = 60.0) -> Any:
    data = None if body is None else json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, method=method)
    if body is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            ctype = resp.headers.get("Content-Type", "")
            if "json" in ctype or raw[:1] in (b"{", b"["):
                return json.loads(raw or b"null")
            return raw.decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", errors="replace")[:500]
        raise ApiError(f"{method} {url} -> HTTP {e.code}: {detail}") from e
    except urllib.error.URLError as e:
        raise ApiError(f"{method} {url} -> {e.reason}") from e


def login(base_url: str, username: str, password: str) -> str:
    res = _request(base_url.rstrip("/") + "/api/auth/login", "POST", body={"username": username, "password": password})
    if not isinstance(res, dict) or not res.get("token"):
        raise ApiError("login response did not include a token")
    return str(res["token"])


def normalize_tech(tokens: list[str] | None) -> list[str]:
    out = []
    for t in tokens or []:
        s = str(t).strip().lower()
        if s and s not in out:
            out.append(s)
    return out


def _families(tasks: list[dict[str, Any]]) -> tuple[dict[str, str], dict[str, list[str]]]:
    """Group tasks into families by shared tech-stack tags (connected
    components over shared tags). Returns (task_id -> family label,
    family label -> sorted shared tags). Labels are 'fam-<n>' ordered by first
    task appearance; tasks without tags get their own singleton family."""
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: str, b: str) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[max(ra, rb)] = min(ra, rb)

    tags_by_task: dict[str, list[str]] = {}
    for t in tasks:
        tid = str(t.get("id") or t.get("name") or "")
        find("task:" + tid)
        tags = normalize_tech(t.get("tech_stack"))
        tags_by_task[tid] = tags
        for tag in tags:
            union("task:" + tid, "tag:" + tag)
    groups: dict[str, list[str]] = {}
    for t in tasks:
        tid = str(t.get("id") or t.get("name") or "")
        groups.setdefault(find("task:" + tid), []).append(tid)
    task_family: dict[str, str] = {}
    family_tags: dict[str, list[str]] = {}
    for i, root in enumerate(sorted(groups, key=lambda r: min(groups[r]))):
        label = "fam-%d" % (i + 1)
        tags: set[str] = set()
        for tid in groups[root]:
            task_family[tid] = label
            tags.update(tags_by_task.get(tid, []))
        family_tags[label] = sorted(tags)
    return task_family, family_tags


def family_names(tasks: list[dict[str, Any]]) -> dict[str, str]:
    """Return task id -> family label ('fam-<n>')."""
    return _families(tasks)[0]


def family_tags(tasks: list[dict[str, Any]]) -> dict[str, list[str]]:
    """Return family label -> shared tag list."""
    return _families(tasks)[1]


def parse_report(markdown: str) -> dict[str, Any]:
    """Extract finding headings and severity counts from a task report."""
    findings = []
    for sev, title in FINDING_HEADING_RE.findall(markdown):
        findings.append({"severity": sev.lower(), "title": title.strip()})
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return {"findings": findings, "counts": counts, "total": len(findings)}


def aggregate(campaign_name: str, entries: list[dict[str, Any]], families: dict[str, list[str]], duplicates: list[dict[str, Any]]) -> str:
    """entries: [{id, name, status, tech_stack, family, report: {findings, counts, total}}]"""
    lines = [f"# Campaign report — {campaign_name}", ""]
    lines.append("Generated by `scripts/campaign.py`. Each task's full report is available at `GET /api/report?task=<id>`.")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append("| Task | Name | Status | Family | Critical | High | Medium | Low | Total |")
    lines.append("|---|---|---|---|---|---|---|---|---|")
    tot = {s: 0 for s in SEVERITIES}
    for e in entries:
        c = e["report"]["counts"]
        for s in SEVERITIES:
            tot[s] += c.get(s, 0)
        lines.append("| %s | %s | %s | %s | %d | %d | %d | %d | %d |" % (
            e["id"], (e.get("name") or "").replace("|", "\\|"), e.get("status") or "?", e.get("family") or "-",
            c.get("critical", 0), c.get("high", 0), c.get("medium", 0), c.get("low", 0), e["report"]["total"]))
    lines.append("| **total** | | | | **%d** | **%d** | **%d** | **%d** | **%d** |" % (
        tot["critical"], tot["high"], tot["medium"], tot["low"], sum(tot.values())))
    lines.append("")
    lines.append("## Families (by tech stack)")
    lines.append("")
    if families:
        for label in sorted(families):
            members = [e["id"] for e in entries if e.get("family") == label]
            lines.append(f"- **{label}** — tags: {', '.join(families[label]) or '(none)'}; tasks: {', '.join(members) or '-'}")
    else:
        lines.append("- (no tech_stack tags on any task)")
    lines.append("")
    lines.append("## Cross-task duplicate findings")
    lines.append("")
    if duplicates:
        for d in duplicates:
            lines.append(f"- [{d['severity'].upper()}] {d['title']} — appears in tasks {', '.join(d['tasks'])}")
    else:
        lines.append("- none")
    lines.append("")
    lines.append("## Per-task findings")
    lines.append("")
    for e in entries:
        lines.append(f"### Task {e['id']} — {e.get('name') or '(unnamed)'}")
        lines.append("")
        if e["report"]["findings"]:
            for f in e["report"]["findings"]:
                lines.append(f"- [{f['severity'].upper()}] {f['title']}")
        else:
            lines.append("- no visible findings")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def find_duplicates(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: dict[tuple[str, str], list[str]] = {}
    for e in entries:
        for f in e["report"]["findings"]:
            key = (f["severity"], re.sub(r"\s+", " ", f["title"].strip().lower()))
            seen.setdefault(key, [])
            if e["id"] not in seen[key]:
                seen[key].append(e["id"])
    return [
        {"severity": sev, "title": title, "tasks": ids}
        for (sev, title), ids in sorted(seen.items()) if len(ids) > 1
    ]


def fetch_reports(base_url: str, token: str, task_ids: list[str], concurrency: int) -> dict[str, Any]:
    """Fetch task metadata + reports concurrently (bounded)."""
    base = base_url.rstrip("/")

    def one(tid: str) -> tuple[str, dict[str, Any]]:
        meta: dict[str, Any] = {}
        try:
            got = _request(f"{base}/api/tasks/{urllib.parse.quote(tid)}", token=token)
            if isinstance(got, dict):
                meta = got.get("task", got) if isinstance(got.get("task"), dict) else got
        except ApiError as e:
            meta = {"error": str(e)}
        try:
            md = _request(f"{base}/api/report?task={urllib.parse.quote(tid)}", token=token)
            report_data = parse_report(md if isinstance(md, str) else str(md))
        except ApiError as e:
            report_data = {"findings": [], "counts": {s: 0 for s in SEVERITIES}, "total": 0, "error": str(e)}
        tech = meta.get("tech_stack") or meta.get("tech") or []
        if isinstance(tech, str):
            tech = [x.strip() for x in tech.split(",") if x.strip()]
        return tid, {"id": tid, "name": meta.get("name") or meta.get("description") or "", "status": meta.get("status") or meta.get("state") or "",
                     "tech_stack": normalize_tech(tech), "report": report_data}

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool:
        return dict(pool.map(one, task_ids))


def create_tasks(base_url: str, token: str, specs: list[dict[str, Any]], concurrency: int) -> list[str]:
    base = base_url.rstrip("/")

    def one(spec: dict[str, Any]) -> str:
        body = {k: v for k, v in spec.items() if k not in ("tech_stack", "family")}
        body.setdefault("description", spec.get("name") or "campaign task")
        res = _request(base + "/api/tasks", "POST", token=token, body=body)
        tid = str(res.get("id") or (res.get("task") or {}).get("id") or "")
        if not tid:
            raise ApiError(f"create failed for {spec.get('name')}: {res}")
        return tid

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool:
        return list(pool.map(one, specs))


def wait_tasks(base_url: str, token: str, task_ids: list[str], wait_seconds: float, poll: float = 10.0) -> dict[str, str]:
    """Poll tasks until they are paused/completed/failed or the wait budget runs out.
    Never resumes or modifies a task."""
    base = base_url.rstrip("/")
    terminal = {"completed", "complete", "done", "failed", "error", "cancelled", "canceled", "paused", "stopped"}
    deadline = time.monotonic() + max(0.0, wait_seconds)
    statuses = {t: "unknown" for t in task_ids}
    while True:
        pending = []
        for tid in task_ids:
            try:
                got = _request(f"{base}/api/tasks/{urllib.parse.quote(tid)}", token=token)
                meta = got.get("task", got) if isinstance(got, dict) and isinstance(got.get("task"), dict) else got
                st = str((meta or {}).get("status") or (meta or {}).get("state") or "unknown").lower()
                statuses[tid] = st
                paused = bool((meta or {}).get("paused"))
                if st not in terminal and not paused:
                    pending.append(tid)
            except ApiError:
                pending.append(tid)
        if not pending or time.monotonic() >= deadline:
            return statuses
        time.sleep(min(poll, max(0.0, deadline - time.monotonic())))


def run_campaign(base_url: str, token: str, task_ids: list[str], task_specs: list[dict[str, Any]],
                 concurrency: int, create: bool, wait_seconds: float, campaign_name: str,
                 out_path: str | None, json_path: str | None, poll: float = 10.0) -> dict[str, Any]:
    specs_by_id: dict[str, dict[str, Any]] = {}
    created: list[str] = []
    if create:
        if not task_specs:
            raise ApiError("--create needs task specs from --file")
        created = create_tasks(base_url, token, task_specs, concurrency)
        for spec, tid in zip(task_specs, created):
            specs_by_id[tid] = spec
        task_ids = list(task_ids) + created
    else:
        for spec in task_specs:
            if spec.get("id"):
                specs_by_id[str(spec["id"])] = spec
    if not task_ids:
        raise ApiError("no task ids to aggregate (use --tasks or --file with --create)")
    if wait_seconds > 0 and created:
        wait_tasks(base_url, token, created, wait_seconds, poll)
    fetched = fetch_reports(base_url, token, task_ids, concurrency)
    entries = []
    for tid in task_ids:
        e = fetched[tid]
        spec = specs_by_id.get(tid, {})
        if spec.get("tech_stack") and not e.get("tech_stack"):
            e["tech_stack"] = normalize_tech(spec["tech_stack"])
        if spec.get("name") and not e.get("name"):
            e["name"] = spec["name"]
        entries.append(e)
    # Family matching uses tags from task metadata (specs provide them when the
    # API does not carry a tech_stack field).
    family_input = [{"id": e["id"], "name": e["name"], "tech_stack": e.get("tech_stack") or []} for e in entries]
    fam = family_names(family_input)
    tags = family_tags(family_input)
    for e in entries:
        e["family"] = fam.get(e["id"], "")
    duplicates = find_duplicates(entries)
    md = aggregate(campaign_name, entries, tags, duplicates)
    if out_path:
        with open(out_path, "w", encoding="utf-8") as fh:
            fh.write(md)
    result = {"campaign": campaign_name, "created": created, "tasks": entries, "families": tags, "duplicates": duplicates}
    if json_path:
        with open(json_path, "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=2)
    return {"markdown": md, "result": result}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="ARTEX campaign CLI (bounded concurrency, aggregate report)")
    ap.add_argument("--url", default=os.environ.get("ARTEX_URL", "http://127.0.0.1:8787"))
    ap.add_argument("--token", default=os.environ.get("ARTEX_TOKEN", ""))
    ap.add_argument("--username", default=os.environ.get("ARTEX_USERNAME", ""))
    ap.add_argument("--password", default=os.environ.get("ARTEX_PASSWORD", ""))
    ap.add_argument("--tasks", default="", help="comma-separated task ids to aggregate")
    ap.add_argument("--file", default="", help="campaign JSON file (tasks with goal/description/tech_stack/...)")
    ap.add_argument("--create", action="store_true", help="create the tasks listed in --file")
    ap.add_argument("--concurrency", type=int, default=2)
    ap.add_argument("--wait", type=float, default=0.0, help="seconds to wait for created tasks (poll only, never resumes)")
    ap.add_argument("--poll", type=float, default=10.0)
    ap.add_argument("--out", default="", help="write aggregate Markdown here")
    ap.add_argument("--json", dest="json_out", default="", help="write aggregate JSON here")
    ap.add_argument("--name", default="", help="campaign name (overrides --file)")
    ns = ap.parse_args(argv)

    token = ns.token
    if not token:
        if not (ns.username and ns.password):
            print("error: provide --token or --username/--password (or ARTEX_TOKEN / ARTEX_USERNAME / ARTEX_PASSWORD)", file=sys.stderr)
            return 2
        try:
            token = login(ns.url, ns.username, ns.password)
        except ApiError as e:
            print(f"error: {e}", file=sys.stderr)
            return 1
    task_ids = [t.strip() for t in ns.tasks.split(",") if t.strip()]
    specs: list[dict[str, Any]] = []
    campaign_name = ns.name or "campaign"
    if ns.file:
        with open(ns.file, encoding="utf-8") as fh:
            cfg = json.load(fh)
        if not isinstance(cfg, dict) or not isinstance(cfg.get("tasks"), list):
            print("error: --file must contain a JSON object with a 'tasks' array", file=sys.stderr)
            return 2
        specs = [t for t in cfg["tasks"] if isinstance(t, dict)]
        campaign_name = ns.name or cfg.get("name") or campaign_name
    try:
        res = run_campaign(ns.url, token, task_ids, specs, ns.concurrency, ns.create, ns.wait,
                           campaign_name, ns.out or None, ns.json_out or None, ns.poll)
    except ApiError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    if not ns.out:
        print(res["markdown"])
    else:
        print(f"wrote {ns.out} ({len(res['result']['tasks'])} tasks)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
