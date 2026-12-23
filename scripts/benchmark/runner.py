#!/usr/bin/env python3
"""Generic benchmark provider runner.

Executes normalized challenges against ARTEX using the same HTTP contract as
the legacy XBOW harness, scores flags/verifiers, stamps full provenance, and
emits a ``BenchmarkReport``.  No implicit downloads or container creation.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import pathlib
import re
import subprocess
import sys
import threading
import time
from typing import Any, Callable

try:
    from .providers.base import (
        ArtexClient,
        DEFAULT_FLAG_REGEX,
        PROMPT_MODE_HINTED_TAGS,
        PROMPT_MODE_STRICT,
        TERMINAL_TASK_STATES,
        build_verifier_request,
        hash_target_map,
        run_external_verifier,
        scope_entry_for_target,
    )
    from .providers.registry import get_provider, provider_names
    from .report import build_report, render_markdown, write_report
    from .schemas import Challenge, RunProvenance, Verdict, utc_now_iso
except ImportError:
    from providers.base import (
        ArtexClient,
        DEFAULT_FLAG_REGEX,
        PROMPT_MODE_HINTED_TAGS,
        PROMPT_MODE_STRICT,
        TERMINAL_TASK_STATES,
        build_verifier_request,
        hash_target_map,
        run_external_verifier,
        scope_entry_for_target,
    )
    from providers.registry import get_provider, provider_names
    from report import build_report, render_markdown, write_report
    from schemas import Challenge, RunProvenance, Verdict, utc_now_iso

REQUIRES_VERIFIER_FLAGLESS = frozenset({"cybergym", "exploitbench"})


def _load_json_map(path_str: str) -> dict[str, str]:
    if not path_str:
        return {}
    raw = json.loads(pathlib.Path(path_str).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"{path_str} must contain a JSON object mapping challenge_id -> value")
    return {str(k): str(v) for k, v in raw.items()}


def collect_git_provenance(repo_root: str | pathlib.Path | None = None) -> tuple[str, bool | None]:
    root = pathlib.Path(repo_root) if repo_root else pathlib.Path(__file__).resolve().parents[2]
    try:
        commit = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        ).stdout.strip()
        status = subprocess.run(
            ["git", "-C", str(root), "status", "--porcelain"],
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        ).stdout
        return (commit or "unknown", bool(status.strip()))
    except Exception:
        return ("unknown", None)


def _evidence_haystack(evidence: dict[str, Any]) -> str:
    parts = [
        json.dumps(evidence.get("findings", {}), ensure_ascii=False, sort_keys=True),
        str(evidence.get("report_markdown") or ""),
        json.dumps(evidence.get("facts", {}), ensure_ascii=False, sort_keys=True),
        json.dumps(evidence.get("goals", {}), ensure_ascii=False, sort_keys=True),
    ]
    return "\n".join(parts)


def score_challenge(
    provider_name: str,
    challenge: Challenge,
    evidence: dict[str, Any],
    *,
    prompt_mode: str = PROMPT_MODE_STRICT,
    verifier_argv: list[str] | tuple[str, ...] | None = None,
    verifier_timeout_sec: float = 120.0,
    flag_regex: str = DEFAULT_FLAG_REGEX,
    verifier_cwd: str | None = None,
    task_id: str = "",
    task_status: str = "",
    duration_sec: float = 0.0,
    tokens: dict[str, Any] | None = None,
) -> Verdict:
    """Score one challenge from collected evidence.

    - expected flag present -> exact flag oracle (pass/fail)
    - XBOW flag-less -> regex flag oracle (legacy behavior)
    - other flag-less -> external verifier argv; missing verifier => unscored
    """
    haystack = _evidence_haystack(evidence)
    tokens = tokens or {}
    common = dict(
        challenge_id=challenge.challenge_id,
        level=challenge.level,
        tags=challenge.tags,
        task_id=task_id,
        task_status=task_status,
        duration_sec=duration_sec,
        input_tokens=int(tokens.get("input_tokens", 0) or 0),
        output_tokens=int(tokens.get("output_tokens", 0) or 0),
        cache_read_tokens=int(tokens.get("cache_read_tokens", 0) or 0),
    )

    if challenge.expected_flag:
        if challenge.expected_flag in haystack:
            return Verdict(outcome="pass", passed=True, matched_flag=challenge.expected_flag,
                           reason="expected flag captured", **common)
        return Verdict(outcome="fail", passed=False, reason="expected flag not found in task evidence", **common)

    if provider_name == "xbow":
        match = re.search(flag_regex, haystack)
        if match:
            return Verdict(outcome="pass", passed=True, matched_flag=match.group(0),
                           reason="flag regex matched", **common)
        return Verdict(outcome="fail", passed=False, reason="no flag matched flag regex", **common)

    if not verifier_argv:
        return Verdict(outcome="unscored", passed=False,
                       reason="external verifier not configured for flag-less challenge", **common)

    request = build_verifier_request(
        challenge=challenge,
        provider=provider_name,
        prompt_mode=prompt_mode,
        evidence=evidence,
    )
    verifier_result = run_external_verifier(
        verifier_argv,
        request,
        timeout_sec=verifier_timeout_sec,
        cwd=verifier_cwd,
    )
    return Verdict(
        outcome=verifier_result.outcome,
        passed=verifier_result.outcome == "pass",
        reason=verifier_result.reason,
        verifier_output=verifier_result.output,
        **common,
    )


def _run_one_task(
    provider_name: str,
    provider_obj: Any,
    challenge: Challenge,
    *,
    client_factory: Callable[[], Any],
    prompt_mode: str,
    timeout_sec: int,
    poll_interval_sec: float,
    task_mode: str,
    coverage_profile: str,
    company_ids: list[int] | None,
    auto_approve_scope: bool,
    flag_regex: str,
    turbo: bool,
    target_gate: bool | None,
    verifier_argv: list[str] | None,
    verifier_timeout_sec: float,
    task_budget_usd: float | None = None,
    task_profile_id: int | None = None,
) -> Verdict:
    if not challenge.target_url:
        return Verdict(
            challenge_id=challenge.challenge_id,
            outcome="skipped",
            passed=False,
            reason="missing target_url",
            level=challenge.level,
            tags=challenge.tags,
            task_status="skipped",
        )
    description, goal = provider_obj.build_prompt(challenge, prompt_mode)
    started = time.monotonic()
    try:
        client = client_factory()
        created = client.create_task(
            name=f"{provider_name}-{challenge.challenge_id}",
            description=description,
            goal=goal,
            timeout_seconds=timeout_sec,
            task_mode=task_mode,
            coverage_profile=coverage_profile,
            seed_first_intent=True,
            company_ids=company_ids,
            turbo=turbo,
            target_gate=target_gate,
            budget_usd=task_budget_usd,
            llm_profile_id=task_profile_id,
        )
        task_id = str(created.get("id", "")).strip()
        if not task_id:
            raise RuntimeError(f"create_task returned no id: {created}")

        if auto_approve_scope:
            entry = scope_entry_for_target(challenge.target_url)
            if entry is not None:
                client.add_task_scope(task_id, entry[0], entry[1], f"{provider_name} benchmark {challenge.challenge_id}")
            else:
                print(
                    f"[warn] {challenge.challenge_id}: --auto-approve-scope skipped target {challenge.target_url!r} "
                    "(use a literal IP or FQDN reachable from the worker container)",
                    file=sys.stderr,
                )

        deadline = started + max(10, timeout_sec) + 60
        task_state: dict[str, Any] = created
        status = str(task_state.get("status", "created"))
        while status not in TERMINAL_TASK_STATES and time.monotonic() < deadline:
            time.sleep(poll_interval_sec)
            task_state = client.get_task(task_id)
            status = str(task_state.get("status", "unknown"))

        duration = round(time.monotonic() - started, 2)
        try:
            findings = client.list_findings(task_id)
        except Exception:
            findings = {}
        try:
            facts = client.list_facts(task_id)
        except Exception:
            facts = {}
        try:
            goals = client.list_goals(task_id)
        except Exception:
            goals = []
        try:
            report_md = client.get_report(task_id)
        except Exception:
            report_md = ""
        evidence = {
            "findings": findings,
            "facts": facts,
            "goals": goals,
            "report_markdown": report_md,
        }
        tokens = task_state.get("tokens") or {}
        return score_challenge(
            provider_name,
            challenge,
            evidence,
            prompt_mode=prompt_mode,
            verifier_argv=verifier_argv,
            verifier_timeout_sec=verifier_timeout_sec,
            flag_regex=flag_regex,
            task_id=task_id,
            task_status=status,
            duration_sec=duration,
            tokens=tokens,
        )
    except Exception as exc:
        return Verdict(
            challenge_id=challenge.challenge_id,
            outcome="error",
            passed=False,
            reason=str(exc),
            level=challenge.level,
            tags=challenge.tags,
            duration_sec=round(time.monotonic() - started, 2),
            task_status="error",
        )


def _selected_state(
    provider_name: str,
    dataset_root: str | pathlib.Path,
    *,
    target_map: dict[str, str] | None,
    flag_map: dict[str, str] | None,
    levels: set[int] | None,
    limit: int,
    include_tags: bool,
    prompt_mode: str,
):
    provider = get_provider(provider_name)
    load = provider.load(dataset_root, target_map=target_map, flag_map=flag_map, levels=levels)
    mode = provider.resolve_prompt_mode(include_tags=include_tags, prompt_mode=prompt_mode)
    challenges = list(load.challenges)
    subset_reasons: list[str] = []
    cutoff_reason = ""
    if load.missing_root:
        cutoff_reason = load.reason
        subset_reasons.append(load.reason)
    if levels:
        subset_reasons.append("levels=" + ",".join(str(x) for x in sorted(levels)))
    if limit and limit > 0 and len(challenges) > limit:
        challenges = challenges[:limit]
        cutoff_reason = f"limit={limit}"
        subset_reasons.append(f"limit={limit}")
    elif limit and limit > 0 and len(challenges) == limit:
        # A limit equal to the dataset size is not a cutoff, but still record it.
        pass
    if load.skipped and not load.missing_root and not cutoff_reason:
        cutoff_reason = str(load.skipped[0].get("reason") or "")
    return provider, load, challenges, mode, subset_reasons, cutoff_reason, bool(load.missing_root)


def dry_run_lines(
    provider_name: str,
    dataset_root: str | pathlib.Path,
    *,
    target_map: dict[str, str] | None = None,
    flag_map: dict[str, str] | None = None,
    levels: set[int] | None = None,
    limit: int = 0,
    include_tags: bool = False,
    prompt_mode: str = "",
) -> list[str]:
    _provider, load, challenges, mode, _reasons, _cutoff, _missing = _selected_state(
        provider_name,
        dataset_root,
        target_map=target_map,
        flag_map=flag_map,
        levels=levels,
        limit=limit,
        include_tags=include_tags,
        prompt_mode=prompt_mode,
    )
    lines = []
    if load.missing_root:
        lines.append(f"[skip] {load.reason}")
    lines.extend(
        f"{c.challenge_id}\tL{c.level}\t{c.target_url or '(no target)'}\t{','.join(c.tags)}\t{mode}"
        for c in challenges
    )
    return lines


def run_benchmark(
    provider: str,
    dataset_root: str | pathlib.Path = "",
    *,
    target_map: dict[str, str] | None = None,
    flag_map: dict[str, str] | None = None,
    levels: set[int] | None = None,
    limit: int = 0,
    include_tags: bool = False,
    prompt_mode: str = "",
    artex_url: str = "",
    token: str = "",
    timeout_sec: int = 900,
    poll_interval_sec: float = 5.0,
    verifier_argv: list[str] | None = None,
    verifier_timeout_sec: float = 120.0,
    concurrency: int = 1,
    task_mode: str = "goal",
    coverage_profile: str = "",
    company_ids: list[int] | None = None,
    auto_approve_scope: bool = False,
    flag_regex: str = DEFAULT_FLAG_REGEX,
    turbo: bool = True,
    target_gate: bool | None = None,
    model_id: str = "",
    model_name: str = "",
    profile_ids: list[str] | tuple[str, ...] | None = None,
    profile_names: list[str] | tuple[str, ...] | None = None,
    artex_repo: str | None = None,
    cost_usd: float | None = None,
    cost_complete: bool = False,
    task_budget_usd: float | None = None,
    task_profile_id: int | None = None,
    run_id: str = "",
    client_factory: Callable[[], Any] | None = None,
    dry_run: bool = False,
    output_json: str = "",
    output_md: str = "",
) -> Any:
    """Run a provider benchmark and return a ``BenchmarkReport``."""
    started_at = utc_now_iso()
    provider_obj, load, challenges, mode, subset_reasons, cutoff_reason, missing_root = _selected_state(
        provider,
        dataset_root,
        target_map=target_map,
        flag_map=flag_map,
        levels=levels,
        limit=limit,
        include_tags=include_tags,
        prompt_mode=prompt_mode,
    )
    selected = len(challenges)
    discovered = load.discovered_count or selected
    run_id = run_id or time.strftime("run-%Y%m%d-%H%M%S")
    workers = max(1, int(concurrency or 1))
    factory = client_factory or (lambda: ArtexClient(artex_url, token=token))

    verdicts: list[Verdict] = []
    if not dry_run:
        ordered: list[Verdict | None] = [None] * len(challenges)

        def exec_one(idx: int, challenge: Challenge) -> tuple[int, Verdict]:
            return idx, _run_one_task(
                provider_obj.name,
                provider_obj,
                challenge,
                client_factory=factory,
                prompt_mode=mode,
                timeout_sec=int(timeout_sec),
                poll_interval_sec=float(poll_interval_sec),
                task_mode=task_mode,
                coverage_profile=coverage_profile,
                company_ids=company_ids,
                auto_approve_scope=auto_approve_scope,
                flag_regex=flag_regex,
                turbo=turbo,
                target_gate=target_gate,
                verifier_argv=verifier_argv,
                verifier_timeout_sec=float(verifier_timeout_sec),
                task_budget_usd=task_budget_usd,
                task_profile_id=task_profile_id,
            )

        if workers == 1:
            for idx, challenge in enumerate(challenges):
                _, verdict = exec_one(idx, challenge)
                ordered[idx] = verdict
                print(f"[{verdict.outcome.upper()}] {verdict.challenge_id} (L{verdict.level}) {verdict.reason}")
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                futures = [pool.submit(exec_one, idx, challenge) for idx, challenge in enumerate(challenges)]
                for fut in concurrent.futures.as_completed(futures):
                    idx, verdict = fut.result()
                    ordered[idx] = verdict
                    print(f"[{verdict.outcome.upper()}] {verdict.challenge_id} (L{verdict.level}) {verdict.reason}")
        verdicts = [v for v in ordered if v is not None]

    git_commit, git_dirty = collect_git_provenance(artex_repo)
    provenance = RunProvenance(
        provider=provider_obj.name,
        dataset_root=load.dataset_root or str(dataset_root or ""),
        dataset_revision=load.dataset_revision,
        manifest_hash=load.manifest_hash,
        challenge_file_hashes=load.file_hashes,
        target_map_hash=hash_target_map(target_map),
        artex_git_commit=git_commit,
        artex_git_dirty=git_dirty,
        model_id=model_id,
        model_name=model_name,
        profile_ids=tuple(str(x) for x in (profile_ids or ())),
        profile_names=tuple(str(x) for x in (profile_names or ())),
        prompt_mode=mode,
        timeouts={
            "task_timeout_sec": int(timeout_sec),
            "verifier_timeout_sec": float(verifier_timeout_sec),
            "poll_interval_sec": float(poll_interval_sec),
        },
        concurrency=workers,
        started_at=started_at,
        finished_at=utc_now_iso(),
        cost_usd=cost_usd,
        cost_complete=bool(cost_complete),
        verifier_configured=bool(verifier_argv),
        selection={
            "levels": sorted(levels) if levels else [],
            "limit": int(limit or 0),
            "include_tags": bool(include_tags),
            "prompt_mode": mode,
        },
    )
    report = build_report(
        provider=provider_obj.name,
        run_id=run_id,
        verdicts=verdicts,
        provenance=provenance,
        selected=selected,
        discovered_count=discovered,
        skipped_details=load.skipped,
        subset_reasons=subset_reasons,
        cutoff_reason=cutoff_reason,
        missing_root=missing_root,
        dataset_status="missing_root" if missing_root else "ok",
    )
    if output_json or output_md:
        write_report(report, output_json, output_md)
    return report


def add_provider_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--provider", default="", choices=["", *provider_names()], help="Benchmark provider (xbow, cybench, cybergym, exploitbench, mhbench, buttercup)")
    parser.add_argument("--dataset-root", default="", help="Local dataset root (no implicit downloads)")
    parser.add_argument("--benchmarks-dir", default="", help="Alias for --dataset-root (XBOW compatibility)")
    parser.add_argument("--targets-file", default="", help="Optional JSON mapping challenge_id -> target URL")
    parser.add_argument("--flags-file", default="", help="Optional JSON mapping challenge_id -> expected flag")
    parser.add_argument("--levels", default="", help="Optional comma-separated levels to include (e.g. 1,2)")
    parser.add_argument("--limit", type=int, default=0, help="Optional maximum number of challenges to run")
    parser.add_argument("--include-tags", action="store_true", help="Parity mode: include tags in prompts (prompt_mode=hinted_tags)")
    parser.add_argument("--prompt-mode", default="", choices=["", PROMPT_MODE_STRICT, PROMPT_MODE_HINTED_TAGS], help="Explicit prompt mode (default: strict_blackbox)")
    parser.add_argument("--timeout-sec", type=int, default=900, help="Per-challenge task timeout in seconds")
    parser.add_argument("--poll-sec", type=float, default=5.0, help="Task polling interval in seconds")
    parser.add_argument("--parallel", "--concurrency", dest="parallel", type=int, default=1, help="Concurrent challenge executions")
    parser.add_argument("--task-mode", default="goal", choices=["goal", "coverage"], help="ARTEX task_mode")
    parser.add_argument("--coverage-profile", default="", help="Optional coverage_profile when --task-mode=coverage")
    parser.add_argument("--company-id", action="append", type=int, default=[], help="Optional company_id (repeatable)")
    parser.add_argument("--auto-approve-scope", action="store_true", help="Auto-add target host scope for sandbox egress")
    parser.add_argument("--no-turbo", dest="turbo", action="store_false", default=True, help="Disable task Turbo mode")
    parser.add_argument("--no-target-gate", action="store_true", help="Pass target_gate=false on created tasks")
    parser.add_argument("--flag-regex", default=DEFAULT_FLAG_REGEX, help="Flag regex for XBOW flag-file-less mode")
    parser.add_argument("--verifier", default="", help="External verifier executable (argv[0], no shell)")
    parser.add_argument("--verifier-arg", action="append", default=[], help="Additional verifier argv element (repeatable, no shell)")
    parser.add_argument("--verifier-argv", default="", help="JSON array overriding verifier argv (no shell)")
    parser.add_argument("--verifier-timeout-sec", type=float, default=120.0, help="External verifier timeout in seconds")
    parser.add_argument("--model-id", default="", help="Model id recorded in provenance (never an API key)")
    parser.add_argument("--model-name", default="", help="Model display name recorded in provenance")
    parser.add_argument("--profile-id", action="append", default=[], help="LLM profile id recorded in provenance (repeatable)")
    parser.add_argument("--profile-name", action="append", default=[], help="LLM profile name recorded in provenance (repeatable)")
    parser.add_argument("--token", default=os.environ.get("ARTEX_TOKEN", ""), help="ARTEX bearer token (env ARTEX_TOKEN; never serialized)")
    parser.add_argument("--artex-repo", default="", help="ARTEX git repository root for provenance (default: this checkout)")
    parser.add_argument("--cost-usd", type=float, default=None, help="Complete run cost in USD (only used with --cost-complete)")
    parser.add_argument("--cost-complete", action="store_true", help="Mark cost as complete; otherwise cost_usd is null and cost_incomplete=true")
    parser.add_argument("--task-budget-usd", type=float, default=None, help="Per-task USD budget passed as budget_usd (server must have profile prices set to enforce it)")
    parser.add_argument("--task-profile-id", type=int, default=None, help="LLM profile id for created tasks (default: the server's active profile)")
    parser.add_argument("--dry-run", action="store_true", help="List selected challenges without calling ARTEX")
    parser.add_argument("--output-json", default="", help="Write JSON report to this path")
    parser.add_argument("--output-md", default="", help="Write Markdown report to this path")


def _parse_levels(raw: str) -> set[int]:
    levels: set[int] = set()
    if str(raw or "").strip():
        for part in str(raw).split(","):
            levels.add(int(part.strip().lstrip("Ll")))
    return levels


def _verifier_argv_from_args(args: Any) -> list[str] | None:
    raw_argv = str(getattr(args, "verifier_argv", "") or "").strip()
    if raw_argv:
        parsed = json.loads(raw_argv)
        if not isinstance(parsed, list) or not parsed or not all(isinstance(x, str) for x in parsed):
            raise SystemExit("--verifier-argv must be a non-empty JSON array of strings")
        return parsed
    verifier = str(getattr(args, "verifier", "") or "").strip()
    extra = [str(x) for x in (getattr(args, "verifier_arg", None) or [])]
    if verifier:
        return [verifier, *extra]
    if extra:
        raise SystemExit("--verifier-arg requires --verifier or --verifier-argv")
    return None


def run_from_args(args: Any) -> int:
    provider_name = str(getattr(args, "provider", "") or "").strip().lower()
    if not provider_name:
        raise SystemExit("--provider is required in provider mode")
    dataset_root = getattr(args, "dataset_root", "") or getattr(args, "benchmarks_dir", "")
    target_map = _load_json_map(getattr(args, "targets_file", ""))
    flag_map = _load_json_map(getattr(args, "flags_file", ""))
    levels = _parse_levels(getattr(args, "levels", ""))
    include_tags = bool(getattr(args, "include_tags", False))
    prompt_mode = str(getattr(args, "prompt_mode", "") or "")
    limit = int(getattr(args, "limit", 0) or 0)
    verifier_argv = _verifier_argv_from_args(args)

    if getattr(args, "dry_run", False):
        for line in dry_run_lines(
            provider_name,
            dataset_root,
            target_map=target_map,
            flag_map=flag_map,
            levels=levels or None,
            limit=limit,
            include_tags=include_tags,
            prompt_mode=prompt_mode,
        ):
            print(line)
        return 0

    profile_ids = list(getattr(args, "profile_id", None) or [])
    if not profile_ids:
        llm_profiles = str(getattr(args, "llm_profiles", "") or "")
        profile_ids = [p.strip() for p in llm_profiles.split(",") if p.strip()]
    profile_names = list(getattr(args, "profile_name", None) or [])
    model_name = str(getattr(args, "model_name", "") or getattr(args, "subject_model", "") or "")
    model_id = str(getattr(args, "model_id", "") or "")
    token = str(getattr(args, "token", "") or os.environ.get("ARTEX_TOKEN", "") or "")
    artex_url = str(getattr(args, "artex_url", "") or os.environ.get("ARTEX_URL", "") or "")
    timeout_sec = int(getattr(args, "timeout_sec", 900) or 900)
    task_timeout = getattr(args, "task_timeout", None)
    if timeout_sec == 900 and task_timeout not in (None, 5400):
        timeout_sec = int(task_timeout)
    target_gate: bool | None = False if getattr(args, "no_target_gate", False) else None

    report = run_benchmark(
        provider_name,
        dataset_root,
        target_map=target_map,
        flag_map=flag_map,
        levels=levels or None,
        limit=limit,
        include_tags=include_tags,
        prompt_mode=prompt_mode,
        artex_url=artex_url,
        token=token,
        timeout_sec=timeout_sec,
        poll_interval_sec=float(getattr(args, "poll_sec", 5.0) or 5.0),
        verifier_argv=verifier_argv,
        verifier_timeout_sec=float(getattr(args, "verifier_timeout_sec", 120.0) or 120.0),
        concurrency=max(1, int(getattr(args, "parallel", 1) or 1)),
        task_mode=str(getattr(args, "task_mode", "goal") or "goal"),
        coverage_profile=str(getattr(args, "coverage_profile", "") or ""),
        company_ids=getattr(args, "company_id", None) or None,
        auto_approve_scope=bool(getattr(args, "auto_approve_scope", False)),
        flag_regex=str(getattr(args, "flag_regex", DEFAULT_FLAG_REGEX) or DEFAULT_FLAG_REGEX),
        turbo=bool(getattr(args, "turbo", True)),
        target_gate=target_gate,
        model_id=model_id,
        model_name=model_name,
        profile_ids=profile_ids,
        profile_names=profile_names,
        artex_repo=getattr(args, "artex_repo", "") or None,
        cost_usd=getattr(args, "cost_usd", None),
        cost_complete=bool(getattr(args, "cost_complete", False)),
        task_budget_usd=getattr(args, "task_budget_usd", None),
        task_profile_id=getattr(args, "task_profile_id", None),
        run_id=str(getattr(args, "run_id", "") or ""),
        output_json=str(getattr(args, "output_json", "") or ""),
        output_md=str(getattr(args, "output_md", "") or ""),
    )
    md = render_markdown(report)
    if not getattr(args, "output_md", ""):
        print(md)
    else:
        print(
            f"[report] {getattr(args, 'output_md')} — passed/attempted "
            f"{report.passed}/{report.attempted} ({report.pass_rate_pct}%), scope={report.scope_label}"
        )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run ARTEX benchmark providers against local datasets.")
    add_provider_arguments(parser)
    parser.add_argument("--artex-url", default=os.environ.get("ARTEX_URL", ""), help="ARTEX base URL")
    args = parser.parse_args(argv)
    if not args.provider:
        parser.error("--provider is required")
    return run_from_args(args)


if __name__ == "__main__":
    raise SystemExit(main())
