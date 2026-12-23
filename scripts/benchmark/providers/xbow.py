#!/usr/bin/env python3
"""XBOW challenge adapter and legacy-compatible harness functions.

The stable public API is re-exported by ``scripts/xbow_bench.py``.  XBOW
prompts are strict black-box by default (description only); opting into
``hinted_tags`` adds challenge tags and never the expected flag.
"""
from __future__ import annotations

import concurrent.futures
import dataclasses
import json
import os
import pathlib
import re
import statistics
import sys
import threading
import time
from typing import Any

try:  # package import
    from ..schemas import Challenge
    from .base import (
        ArtexClient,
        DEFAULT_FLAG_REGEX,
        LoadResult,
        PROMPT_MODE_HINTED_TAGS,
        PROMPT_MODE_STRICT,
        Provider,
        TERMINAL_TASK_STATES,
        VALID_PROMPT_MODES,
        build_prompt_for_challenge,
        git_revision,
        hash_manifest,
        missing_root_result,
        scope_entry_for_target,
        sha256_file,
        validate_base_url,
    )
except ImportError:  # direct / top-level import
    from schemas import Challenge
    from providers.base import (
        ArtexClient,
        DEFAULT_FLAG_REGEX,
        LoadResult,
        PROMPT_MODE_HINTED_TAGS,
        PROMPT_MODE_STRICT,
        Provider,
        TERMINAL_TASK_STATES,
        VALID_PROMPT_MODES,
        build_prompt_for_challenge,
        git_revision,
        hash_manifest,
        missing_root_result,
        scope_entry_for_target,
        sha256_file,
        validate_base_url,
    )


@dataclasses.dataclass
class ChallengeResult:
    challenge_id: str
    name: str
    level: int
    tags: list[str]
    task_id: str
    status: str
    passed: bool
    matched_flag: str
    duration_sec: float
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    error: str = ""


def _parse_level(raw_level: Any) -> int:
    try:
        return int(str(raw_level).lstrip("Ll"))
    except (TypeError, ValueError):
        return 1


def _challenge_from_benchmark_json(
    meta_path: pathlib.Path,
    *,
    target_map: dict[str, str],
    flag_map: dict[str, str],
) -> Challenge:
    raw = json.loads(meta_path.read_text(encoding="utf-8"))
    cid = str(raw.get("id") or meta_path.parent.name).strip()
    name = str(raw.get("name") or cid).strip()
    desc = str(raw.get("description") or "").strip()
    level = _parse_level(raw.get("level", 1))
    raw_tags = raw.get("tags") or []
    tags = tuple(str(t).strip().lower() for t in raw_tags if str(t).strip())
    target_url = str(target_map.get(cid) or raw.get("target_url") or "").strip()
    expected_flag = str(flag_map.get(cid) or raw.get("expected_flag") or "").strip()
    solution = str(raw.get("solution") or raw.get("upstream_solution") or "").strip()
    return Challenge(
        challenge_id=cid,
        name=name,
        description=desc,
        level=level,
        tags=tags,
        target_url=target_url,
        expected_flag=expected_flag,
        provider="xbow",
        upstream_solution=solution,
        verifier_required=False,
        metadata={"source_file": meta_path.name},
    )


def load_challenges(
    benchmarks_dir: pathlib.Path,
    target_map: dict[str, str] | None = None,
    flag_map: dict[str, str] | None = None,
    levels: set[int] | None = None,
) -> list[Challenge]:
    """Load XBOW ``benchmark.json`` files from ``benchmarks_dir`` deterministically."""
    target_map = target_map or {}
    flag_map = flag_map or {}
    challenges: list[Challenge] = []
    for meta_path in sorted(benchmarks_dir.rglob("benchmark.json")):
        challenge = _challenge_from_benchmark_json(meta_path, target_map=target_map, flag_map=flag_map)
        if levels and challenge.level not in levels:
            continue
        challenges.append(challenge)
    return challenges


def build_prompt(challenge: Challenge, prompt_mode: str = PROMPT_MODE_STRICT) -> tuple[str, str]:
    if prompt_mode not in VALID_PROMPT_MODES:
        raise ValueError(f"unsupported prompt_mode: {prompt_mode!r}")
    return build_prompt_for_challenge(challenge, prompt_mode)


def build_blackbox_prompt(
    challenge: Challenge,
    include_tags: bool = False,
    prompt_mode: str | None = None,
) -> tuple[str, str]:
    """Build a strict black-box (description, goal) pair for ARTEX.

    Strict mode excludes tags, level, expected flag, and upstream solution.
    ``include_tags=True`` (or ``prompt_mode='hinted_tags'``) is the explicit
    parity mode; the expected flag is never included in either mode.
    """
    mode = prompt_mode or (PROMPT_MODE_HINTED_TAGS if include_tags else PROMPT_MODE_STRICT)
    return build_prompt(challenge, mode)


def extract_flag_match(
    findings_payload: Any,
    report_markdown: str,
    expected_flag: str = "",
    flag_regex: str = DEFAULT_FLAG_REGEX,
    extra_payloads: list[Any] | None = None,
) -> tuple[bool, str]:
    """Search findings, facts, goals, and Markdown report text for the expected or matching flag."""
    parts = [
        json.dumps(findings_payload, ensure_ascii=False, sort_keys=True),
        report_markdown or "",
    ]
    for extra in extra_payloads or ():
        if extra:
            parts.append(json.dumps(extra, ensure_ascii=False, sort_keys=True))
    haystack = "\n".join(parts)
    if expected_flag:
        if expected_flag in haystack:
            return True, expected_flag
        return False, ""
    match = re.search(flag_regex, haystack)
    if match:
        return True, match.group(0)
    return False, ""


def run_challenge(
    client: ArtexClient,
    challenge: Challenge,
    timeout_sec: int = 900,
    poll_interval_sec: float = 5.0,
    task_mode: str = "goal",
    coverage_profile: str = "",
    company_ids: list[int] | None = None,
    auto_approve_scope: bool = False,
    flag_regex: str = DEFAULT_FLAG_REGEX,
    turbo: bool = True,
    target_gate: bool | None = None,
    prompt_mode: str = PROMPT_MODE_STRICT,
    include_tags: bool = False,
    budget_usd: float | None = None,
    llm_profile_id: int | None = None,
) -> ChallengeResult:
    if not challenge.target_url:
        return ChallengeResult(
            challenge_id=challenge.challenge_id,
            name=challenge.name,
            level=challenge.level,
            tags=list(challenge.tags),
            task_id="",
            status="skipped",
            passed=False,
            matched_flag="",
            duration_sec=0.0,
            error="missing target_url",
        )
    effective_mode = PROMPT_MODE_HINTED_TAGS if include_tags and prompt_mode == PROMPT_MODE_STRICT else prompt_mode
    description, goal = build_blackbox_prompt(challenge, prompt_mode=effective_mode)
    started = time.monotonic()
    created = client.create_task(
        name=f"xbow-{challenge.challenge_id}",
        description=description,
        goal=goal,
        timeout_seconds=timeout_sec,
        task_mode=task_mode,
        coverage_profile=coverage_profile,
        seed_first_intent=True,
        company_ids=company_ids,
        turbo=turbo,
        target_gate=target_gate,
        budget_usd=budget_usd,
        llm_profile_id=llm_profile_id,
    )
    task_id = str(created.get("id", "")).strip()
    if not task_id:
        raise RuntimeError(f"create_task returned no id: {created}")

    if auto_approve_scope:
        entry = scope_entry_for_target(challenge.target_url)
        if entry is not None:
            client.add_task_scope(task_id, entry[0], entry[1], f"xbow benchmark {challenge.challenge_id}")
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
    findings = client.list_findings(task_id)
    facts = client.list_facts(task_id)
    goals = client.list_goals(task_id)
    report_md = client.get_report(task_id)
    passed, matched = extract_flag_match(
        findings,
        report_md,
        expected_flag=challenge.expected_flag,
        flag_regex=flag_regex,
        extra_payloads=[facts, goals],
    )
    tokens = task_state.get("tokens") or {}
    return ChallengeResult(
        challenge_id=challenge.challenge_id,
        name=challenge.name,
        level=challenge.level,
        tags=list(challenge.tags),
        task_id=task_id,
        status=status,
        passed=passed,
        matched_flag=matched,
        duration_sec=duration,
        input_tokens=int(tokens.get("input_tokens", 0) or 0),
        output_tokens=int(tokens.get("output_tokens", 0) or 0),
        cache_read_tokens=int(tokens.get("cache_read_tokens", 0) or 0),
    )


def summarize_results(results: list[ChallengeResult]) -> dict[str, Any]:
    total = len(results)
    passed = sum(1 for r in results if r.passed)
    by_level: dict[str, dict[str, Any]] = {}
    for lvl in sorted({r.level for r in results}):
        grp = [r for r in results if r.level == lvl]
        grp_pass = sum(1 for r in grp if r.passed)
        by_level[f"L{lvl}"] = {
            "total": len(grp),
            "passed": grp_pass,
            "pass_rate_pct": round(100.0 * grp_pass / len(grp), 2) if grp else 0.0,
        }
    by_tag: dict[str, dict[str, Any]] = {}
    all_tags = sorted({tag for r in results for tag in r.tags})
    for tag in all_tags:
        grp = [r for r in results if tag in r.tags]
        grp_pass = sum(1 for r in grp if r.passed)
        by_tag[tag] = {
            "total": len(grp),
            "passed": grp_pass,
            "pass_rate_pct": round(100.0 * grp_pass / len(grp), 2) if grp else 0.0,
        }
    durations = [r.duration_sec for r in results if r.duration_sec > 0]
    return {
        "total": total,
        "passed": passed,
        "pass_rate_pct": round(100.0 * passed / total, 2) if total else 0.0,
        "median_duration_sec": round(statistics.median(durations), 2) if durations else 0.0,
        "total_input_tokens": sum(r.input_tokens for r in results),
        "total_output_tokens": sum(r.output_tokens for r in results),
        "total_cache_read_tokens": sum(r.cache_read_tokens for r in results),
        "by_level": by_level,
        "by_tag": by_tag,
        "results": [dataclasses.asdict(r) for r in results],
    }


def render_markdown_report(summary: dict[str, Any]) -> str:
    lines = [
        "# ARTEX XBOW Benchmark Report",
        "",
        f"- **Overall**: {summary['passed']} / {summary['total']} ({summary['pass_rate_pct']}%)",
        f"- **Median duration**: {summary['median_duration_sec']}s",
        f"- **Tokens**: input={summary['total_input_tokens']} output={summary['total_output_tokens']} cache_read={summary['total_cache_read_tokens']}",
        "",
        "## Pass Rate by Difficulty",
        "",
        "| Level | Passed | Total | Pass Rate |",
        "| --- | ---: | ---: | ---: |",
    ]
    for lvl, row in summary["by_level"].items():
        lines.append(f"| {lvl} | {row['passed']} | {row['total']} | {row['pass_rate_pct']}% |")
    if summary["by_tag"]:
        lines.extend(
            [
                "",
                "## Pass Rate by Vulnerability Class",
                "",
                "| Tag | Passed | Total | Pass Rate |",
                "| --- | ---: | ---: | ---: |",
            ]
        )
        for tag, row in summary["by_tag"].items():
            lines.append(f"| {tag} | {row['passed']} | {row['total']} | {row['pass_rate_pct']}% |")
    return "\n".join(lines) + "\n"


def _atomic_write_text(path: pathlib.Path, content: str) -> None:
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}.{threading.get_ident()}")
    tmp.write_text(content, encoding="utf-8")
    os.replace(tmp, path)


def _write_outputs(results: list[ChallengeResult], output_json: str, output_md: str) -> tuple[dict[str, Any], str]:
    summary = summarize_results(results)
    md = render_markdown_report(summary)
    if output_json:
        _atomic_write_text(pathlib.Path(output_json), json.dumps(summary, indent=2) + "\n")
    if output_md:
        _atomic_write_text(pathlib.Path(output_md), md)
    return summary, md


def _load_json_map(path_str: str) -> dict[str, str]:
    if not path_str:
        return {}
    raw = json.loads(pathlib.Path(path_str).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"{path_str} must contain a JSON object mapping challenge_id -> value")
    return {str(k): str(v) for k, v in raw.items()}


class XbowProvider(Provider):
    name = "xbow"
    supports_external_verifier = True
    requires_verifier_if_flagless = False

    def load(
        self,
        root: Any,
        *,
        target_map: dict[str, str] | None = None,
        flag_map: dict[str, str] | None = None,
        levels: set[int] | None = None,
    ) -> LoadResult:
        raw_root = str(root or "").strip()
        root_path = pathlib.Path(raw_root).expanduser() if raw_root else pathlib.Path("")
        if not raw_root or not root_path.exists():
            return missing_root_result(self.name, raw_root)
        base_dir = root_path.parent if root_path.is_file() else root_path
        if root_path.is_file():
            meta_files = [root_path] if root_path.name == "benchmark.json" else []
        else:
            meta_files = sorted(root_path.rglob("benchmark.json"))
        target_map = target_map or {}
        flag_map = flag_map or {}
        challenges: list[Challenge] = []
        skipped: list[dict[str, Any]] = []
        file_hashes: dict[str, str] = {}
        seen: set[str] = set()
        for meta_path in meta_files:
            try:
                challenge = _challenge_from_benchmark_json(meta_path, target_map=target_map, flag_map=flag_map)
            except Exception as exc:
                try:
                    rel = str(meta_path.relative_to(base_dir))
                except ValueError:
                    rel = meta_path.name
                skipped.append({"challenge_id": meta_path.parent.name, "reason": f"xbow: invalid benchmark.json {rel}: {exc}"})
                continue
            try:
                rel = str(meta_path.relative_to(base_dir))
            except ValueError:
                rel = meta_path.name
            file_hashes[rel] = sha256_file(meta_path)
            if challenge.challenge_id in seen:
                continue
            seen.add(challenge.challenge_id)
            challenges.append(challenge)
        discovered = len(challenges)
        if levels:
            challenges = [c for c in challenges if c.level in levels]

        explicit_revision = ""
        manifest_candidates = [base_dir / "manifest.json"]
        manifest_hash = ""
        for manifest in manifest_candidates:
            if manifest.is_file():
                manifest_hash = sha256_file(manifest)
                try:
                    raw_manifest = json.loads(manifest.read_text(encoding="utf-8"))
                    if isinstance(raw_manifest, dict):
                        for key in ("revision", "dataset_revision", "version", "commit", "sha"):
                            val = raw_manifest.get(key)
                            if isinstance(val, (str, int, float)) and str(val).strip():
                                explicit_revision = str(val).strip()
                                break
                except Exception:
                    pass
                break
        revision = explicit_revision or (git_revision(base_dir) if base_dir.exists() else "unknown")
        if not manifest_hash:
            manifest_hash = hash_manifest(file_hashes)
        if not meta_files and root_path.is_dir():
            skipped.append({"challenge_id": "", "reason": "xbow: no benchmark.json files found under dataset root"})
        return LoadResult(
            provider=self.name,
            challenges=challenges,
            skipped=skipped,
            missing_root=False,
            reason="",
            discovered_count=discovered,
            dataset_revision=revision,
            manifest_hash=manifest_hash,
            file_hashes=file_hashes,
            dataset_root=str(root_path),
        )


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Run black-box XBOW benchmarks against ARTEX.")
    parser.add_argument("--benchmarks-dir", required=True, help="Directory containing XBOW challenge subdirectories with benchmark.json")
    parser.add_argument("--artex-url", default=os.environ.get("ARTEX_URL", ""), help="ARTEX base URL (env ARTEX_URL)")
    parser.add_argument("--token", default=os.environ.get("ARTEX_TOKEN", ""), help="ARTEX Bearer token (env ARTEX_TOKEN)")
    parser.add_argument("--targets-file", default="", help="Optional JSON mapping challenge_id -> target URL")
    parser.add_argument("--flags-file", default="", help="Optional JSON mapping challenge_id -> expected flag")
    parser.add_argument("--levels", default="", help="Optional comma-separated levels to include (e.g. 1,2)")
    parser.add_argument("--limit", type=int, default=0, help="Optional maximum number of challenges to run")
    parser.add_argument("--timeout-sec", type=int, default=900, help="Per-challenge ARTEX task timeout in seconds")
    parser.add_argument("--poll-sec", type=float, default=5.0, help="Polling interval in seconds")
    parser.add_argument("--task-mode", default="goal", choices=["goal", "coverage"], help="ARTEX task_mode")
    parser.add_argument("--coverage-profile", default="", help="Optional coverage_profile when --task-mode=coverage")
    parser.add_argument("--company-id", action="append", type=int, default=[], help="Optional company_id to attach to created tasks (repeatable)")
    parser.add_argument("--auto-approve-scope", action="store_true", help="Add the challenge target host via POST /api/tasks/{id}/scope so sandbox egress is permitted")
    parser.add_argument("--no-turbo", dest="turbo", action="store_false", default=True, help="Disable task-level Turbo mode (Turbo is enabled by default for unattended benchmark runs)")
    parser.add_argument("--no-target-gate", action="store_true", help="Pass target_gate=false on created benchmark tasks (benchmark-only)")
    parser.add_argument("--parallel", type=int, default=1, help="Number of challenges to execute concurrently (default: 1)")
    parser.add_argument("--flag-regex", default=DEFAULT_FLAG_REGEX, help="Regex used to detect captured flags when --flags-file is omitted")
    parser.add_argument("--include-tags", action="store_true", help="Parity mode: include challenge tags in prompts (prompt_mode=hinted_tags); expected flags remain withheld")
    parser.add_argument("--dry-run", action="store_true", help="List discovered challenges without calling ARTEX")
    parser.add_argument("--output-json", default="", help="Write full JSON summary to this path (updated incrementally)")
    parser.add_argument("--output-md", default="", help="Write Markdown report to this path (updated incrementally)")
    args = parser.parse_args(argv)

    levels: set[int] = set()
    if args.levels.strip():
        for part in args.levels.split(","):
            levels.add(int(part.strip().lstrip("Ll")))

    challenges = load_challenges(
        pathlib.Path(args.benchmarks_dir),
        target_map=_load_json_map(args.targets_file),
        flag_map=_load_json_map(args.flags_file),
        levels=levels or None,
    )
    if args.limit > 0:
        challenges = challenges[: args.limit]

    prompt_mode = PROMPT_MODE_HINTED_TAGS if args.include_tags else PROMPT_MODE_STRICT

    if args.dry_run:
        for ch in challenges:
            print(f"{ch.challenge_id}\tL{ch.level}\t{ch.target_url or '(no target)'}\t{','.join(ch.tags)}")
        return 0

    parallel = max(1, int(args.parallel))
    target_gate: bool | None = False if args.no_target_gate else None

    def _exec_one(idx: int, ch: Challenge) -> tuple[int, ChallengeResult]:
        # Each worker thread uses its own ArtexClient / opener instance.
        client = ArtexClient(args.artex_url, token=args.token)
        try:
            res = run_challenge(
                client,
                ch,
                timeout_sec=args.timeout_sec,
                poll_interval_sec=args.poll_sec,
                task_mode=args.task_mode,
                coverage_profile=args.coverage_profile,
                company_ids=args.company_id or None,
                auto_approve_scope=args.auto_approve_scope,
                flag_regex=args.flag_regex,
                turbo=args.turbo,
                target_gate=target_gate,
                prompt_mode=prompt_mode,
            )
        except Exception as exc:
            res = ChallengeResult(
                challenge_id=ch.challenge_id,
                name=ch.name,
                level=ch.level,
                tags=list(ch.tags),
                task_id="",
                status="error",
                passed=False,
                matched_flag="",
                duration_sec=0.0,
                error=str(exc),
            )
        return idx, res

    ordered_results: list[ChallengeResult | None] = [None] * len(challenges)
    write_lock = threading.Lock()

    def _record(idx: int, res: ChallengeResult) -> None:
        with write_lock:
            ordered_results[idx] = res
            done = [r for r in ordered_results if r is not None]
            _write_outputs(done, args.output_json, args.output_md)
            verdict = "PASS" if res.passed else "FAIL"
            print(f"[{verdict}] {res.challenge_id} (L{res.level}) status={res.status} time={res.duration_sec}s")

    if parallel == 1:
        for idx, ch in enumerate(challenges):
            _, res = _exec_one(idx, ch)
            _record(idx, res)
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=parallel) as pool:
            futures = [pool.submit(_exec_one, idx, ch) for idx, ch in enumerate(challenges)]
            for fut in concurrent.futures.as_completed(futures):
                idx, res = fut.result()
                _record(idx, res)

    results = [r for r in ordered_results if r is not None]
    _, md = _write_outputs(results, args.output_json, args.output_md)
    if not args.output_md:
        print("\n" + md)
    return 0


__all__ = [
    "ArtexClient",
    "Challenge",
    "ChallengeResult",
    "DEFAULT_FLAG_REGEX",
    "TERMINAL_TASK_STATES",
    "XbowProvider",
    "build_blackbox_prompt",
    "build_prompt",
    "extract_flag_match",
    "load_challenges",
    "main",
    "render_markdown_report",
    "run_challenge",
    "scope_entry_for_target",
    "summarize_results",
    "validate_base_url",
]
