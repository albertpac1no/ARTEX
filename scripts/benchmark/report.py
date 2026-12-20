#!/usr/bin/env python3
"""Benchmark report aggregation, Markdown rendering, and atomic output."""
from __future__ import annotations

import os
import pathlib
import threading
from typing import Any

try:
    from .schemas import BenchmarkReport, RunProvenance, Verdict, dumps_json
except ImportError:
    from schemas import BenchmarkReport, RunProvenance, Verdict, dumps_json


def _rate(num: int, den: int) -> float:
    return round(100.0 * num / den, 2) if den else 0.0


def _breakdown(verdicts: list[Verdict], key_fn) -> dict[str, dict[str, Any]]:
    groups: dict[str, list[Verdict]] = {}
    for verdict in verdicts:
        for key in key_fn(verdict):
            groups.setdefault(key, []).append(verdict)
    out: dict[str, dict[str, Any]] = {}
    for key in sorted(groups):
        group = groups[key]
        attempted = sum(1 for v in group if v.outcome != "skipped")
        scored = sum(1 for v in group if v.outcome in ("pass", "fail"))
        passed = sum(1 for v in group if v.outcome == "pass")
        failed = sum(1 for v in group if v.outcome == "fail")
        unscored = sum(1 for v in group if v.outcome == "unscored")
        errors = sum(1 for v in group if v.outcome == "error")
        skipped = sum(1 for v in group if v.outcome == "skipped")
        out[key] = {
            "total": len(group),
            "attempted": attempted,
            "scored": scored,
            "passed": passed,
            "failed": failed,
            "unscored": unscored,
            "errors": errors,
            "skipped": skipped,
            "pass_rate_pct": _rate(passed, attempted),
            "scored_pass_rate_pct": _rate(passed, scored),
        }
    return out


def build_report(
    *,
    provider: str,
    run_id: str,
    verdicts: list[Verdict],
    provenance: RunProvenance,
    selected: int,
    discovered_count: int | None = None,
    skipped_details: list[dict[str, Any]] | None = None,
    subset_reasons: list[str] | None = None,
    cutoff_reason: str = "",
    missing_root: bool = False,
    dataset_status: str = "ok",
) -> BenchmarkReport:
    verdicts = list(verdicts or [])
    skipped_details = list(skipped_details or [])
    subset_reasons = [r for r in (subset_reasons or []) if str(r).strip()]

    attempted = sum(1 for v in verdicts if v.outcome != "skipped")
    scored = sum(1 for v in verdicts if v.outcome in ("pass", "fail"))
    passed = sum(1 for v in verdicts if v.outcome == "pass")
    failed = sum(1 for v in verdicts if v.outcome == "fail")
    unscored = sum(1 for v in verdicts if v.outcome == "unscored")
    errors = sum(1 for v in verdicts if v.outcome == "error")
    skipped_verdicts = sum(1 for v in verdicts if v.outcome == "skipped")
    skipped = skipped_verdicts + len(skipped_details)

    discovered = selected if discovered_count is None else int(discovered_count)
    is_subset = bool(
        subset_reasons
        or discovered > selected
        or missing_root
        or skipped_details
    )
    scope_label = "subset" if is_subset else "full"
    reason = str(cutoff_reason or "").strip()
    if scope_label == "subset" and not reason:
        if missing_root:
            reason = "missing dataset root"
        elif subset_reasons:
            reason = "; ".join(subset_reasons)
        else:
            reason = "dataset incomplete (some challenges skipped)"

    failures: list[dict[str, Any]] = []
    for verdict in verdicts:
        if verdict.outcome in ("fail", "error"):
            failures.append({
                "challenge_id": verdict.challenge_id,
                "outcome": verdict.outcome,
                "level": verdict.level,
                "tags": list(verdict.tags),
                "reason": verdict.reason,
                "task_id": verdict.task_id,
                "task_status": verdict.task_status,
                "matched_flag": verdict.matched_flag,
            })

    return BenchmarkReport(
        provider=provider,
        run_id=run_id,
        scope_label=scope_label,
        cutoff_reason=reason,
        selected=int(selected),
        attempted=attempted,
        scored=scored,
        passed=passed,
        failed=failed,
        unscored=unscored,
        skipped=skipped,
        errors=errors,
        pass_rate_pct=_rate(passed, attempted),
        scored_pass_rate_pct=_rate(passed, scored),
        by_level=_breakdown(verdicts, lambda v: [f"L{v.level}"]),
        by_tag=_breakdown(verdicts, lambda v: list(v.tags)),
        failures=failures,
        verdicts=verdicts,
        skipped_details=skipped_details,
        provenance=provenance,
        dataset_status=dataset_status,
    )


def render_markdown(report: BenchmarkReport) -> str:
    p = report.provenance
    lines = [
        f"# ARTEX Benchmark Report: {report.provider}",
        "",
        f"- **Scope**: {report.scope_label}",
        f"- **Passed / attempted**: {report.passed} / {report.attempted} ({report.pass_rate_pct}%)",
        f"- **Scored**: {report.scored} (scored pass rate {report.scored_pass_rate_pct}%)",
        f"- **Unscored**: {report.unscored}",
        f"- **Skipped**: {report.skipped}",
        f"- **Failures**: {len(report.failures)}",
        f"- **Cutoff reason**: {report.cutoff_reason or 'none'}",
        "",
        "## Provenance",
        "",
        f"- provider: `{p.provider}`",
        f"- dataset revision: `{p.dataset_revision}`",
        f"- manifest sha256: `{p.manifest_hash}`",
        f"- challenge file hashes: {len(p.challenge_file_hashes)}",
        f"- target map sha256: `{p.target_map_hash}`",
        f"- ARTEX git commit: `{p.artex_git_commit}` (dirty={p.artex_git_dirty})",
        f"- model id/name: `{p.model_id}` / `{p.model_name}`",
        f"- profile ids: {list(p.profile_ids)}; profile names: {list(p.profile_names)}",
        f"- prompt mode: `{p.prompt_mode}`",
        f"- timeouts: {p.timeouts}",
        f"- concurrency: {p.concurrency}",
        f"- started at: {p.started_at}; finished at: {p.finished_at}",
    ]
    if p.cost_complete:
        lines.append(f"- cost: ${p.cost_usd} USD (cost_complete=true)")
    else:
        lines.append("- cost: null (cost_complete=false, cost_incomplete=true)")
    lines += [
        "",
        "## Pass Rate by Difficulty",
        "",
        "| Level | Passed | Attempted | Scored | Pass Rate |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    for level, row in report.by_level.items():
        lines.append(
            f"| {level} | {row['passed']} | {row['attempted']} | {row['scored']} | {row['pass_rate_pct']}% |"
        )
    if report.by_tag:
        lines += [
            "",
            "## Pass Rate by Tag",
            "",
            "| Tag | Passed | Attempted | Scored | Pass Rate |",
            "| --- | ---: | ---: | ---: | ---: |",
        ]
        for tag, row in report.by_tag.items():
            lines.append(
                f"| {tag} | {row['passed']} | {row['attempted']} | {row['scored']} | {row['pass_rate_pct']}% |"
            )
    if report.failures:
        lines += [
            "",
            "## Failures",
            "",
            "| Challenge | Outcome | Level | Reason |",
            "| --- | --- | --- | --- |",
        ]
        for failure in report.failures:
            reason = str(failure.get("reason") or "").replace("|", "\\|")[:180]
            lines.append(
                f"| {failure.get('challenge_id')} | {failure.get('outcome')} | "
                f"L{failure.get('level')} | {reason} |"
            )
    if report.skipped_details:
        lines += ["", "## Skipped", ""]
        for item in report.skipped_details:
            lines.append(f"- {item.get('challenge_id') or '(dataset)'}: {item.get('reason')}")
    lines.append("")
    return "\n".join(lines)


def _atomic_write_text(path: pathlib.Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}.{threading.get_ident()}")
    tmp.write_text(content, encoding="utf-8")
    os.replace(tmp, path)


def write_report(
    report: BenchmarkReport,
    output_json: str = "",
    output_md: str = "",
) -> tuple[dict[str, Any], str]:
    data = report.to_dict()
    md = render_markdown(report)
    if output_json:
        _atomic_write_text(pathlib.Path(output_json), dumps_json(data) + "\n")
    if output_md:
        _atomic_write_text(pathlib.Path(output_md), md)
    return data, md


__all__ = ["build_report", "render_markdown", "write_report"]
