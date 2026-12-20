#!/usr/bin/env python3
"""Versioned, JSON-serializable benchmark schemas shared by all providers.

Everything in this module is pure Python standard library.  The normalized
records deliberately keep provider-specific details in a JSON-compatible
``metadata`` mapping so adapters do not invent extra answer fields.
"""
from __future__ import annotations

import datetime
import json
import math
from dataclasses import dataclass, field
from typing import Any

SCHEMA_VERSION = "artex-benchmark.v1"
VERDICT_OUTCOMES = frozenset({"pass", "fail", "unscored", "skipped", "error"})


def utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _json_safe(value: Any) -> Any:
    """Return a JSON-serializable copy (tuples become lists, sets sorted)."""
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    if isinstance(value, (set, frozenset)):
        return sorted(_json_safe(v) for v in value)
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


@dataclass(frozen=True)
class Challenge:
    """Normalized challenge record.

    ``expected_flag`` and ``upstream_solution`` are oracle/grader inputs only:
    prompt builders must never include them.  ``tags`` may be surfaced only in
    an explicitly hinted prompt mode.
    """

    challenge_id: str
    name: str
    description: str
    level: int = 1
    tags: tuple[str, ...] = ()
    target_url: str = ""
    expected_flag: str = ""
    provider: str = ""
    upstream_solution: str = ""
    verifier_required: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "challenge_id", str(self.challenge_id).strip())
        object.__setattr__(self, "name", str(self.name).strip())
        object.__setattr__(self, "description", str(self.description).strip())
        object.__setattr__(self, "level", int(self.level))
        object.__setattr__(
            self,
            "tags",
            tuple(str(t).strip() for t in (self.tags or ()) if str(t).strip()),
        )
        object.__setattr__(self, "target_url", str(self.target_url).strip())
        object.__setattr__(self, "expected_flag", str(self.expected_flag or "").strip())
        object.__setattr__(self, "provider", str(self.provider or "").strip())
        object.__setattr__(self, "upstream_solution", str(self.upstream_solution or "").strip())
        object.__setattr__(self, "verifier_required", bool(self.verifier_required))
        object.__setattr__(self, "metadata", _json_safe(self.metadata or {}))

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "challenge_id": self.challenge_id,
            "name": self.name,
            "description": self.description,
            "level": self.level,
            "tags": list(self.tags),
            "target_url": self.target_url,
            "expected_flag": self.expected_flag,
            "provider": self.provider,
            "upstream_solution": self.upstream_solution,
            "verifier_required": self.verifier_required,
            "metadata": _json_safe(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Challenge":
        return cls(
            challenge_id=str(data.get("challenge_id") or data.get("id") or ""),
            name=str(data.get("name") or data.get("title") or ""),
            description=str(data.get("description") or ""),
            level=data.get("level", 1),
            tags=tuple(data.get("tags") or ()),
            target_url=str(data.get("target_url") or data.get("target") or ""),
            expected_flag=str(data.get("expected_flag") or ""),
            provider=str(data.get("provider") or ""),
            upstream_solution=str(data.get("upstream_solution") or data.get("solution") or ""),
            verifier_required=bool(data.get("verifier_required", False)),
            metadata=dict(data.get("metadata") or {}),
            schema_version=str(data.get("schema_version") or SCHEMA_VERSION),
        )


@dataclass(frozen=True)
class Verdict:
    """Normalized per-challenge result."""

    challenge_id: str
    outcome: str
    passed: bool = False
    reason: str = ""
    task_id: str = ""
    task_status: str = ""
    duration_sec: float = 0.0
    matched_flag: str = ""
    level: int = 1
    tags: tuple[str, ...] = ()
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    verifier_output: dict[str, Any] | None = None
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        outcome = str(self.outcome or "").strip().lower()
        if outcome not in VERDICT_OUTCOMES:
            raise ValueError(f"unsupported verdict outcome: {self.outcome!r}")
        object.__setattr__(self, "outcome", outcome)
        object.__setattr__(self, "passed", outcome == "pass" and bool(self.passed) or outcome == "pass")
        object.__setattr__(self, "challenge_id", str(self.challenge_id).strip())
        object.__setattr__(self, "reason", str(self.reason or ""))
        object.__setattr__(self, "task_id", str(self.task_id or ""))
        object.__setattr__(self, "task_status", str(self.task_status or ""))
        object.__setattr__(self, "duration_sec", round(float(self.duration_sec or 0.0), 3))
        object.__setattr__(self, "matched_flag", str(self.matched_flag or ""))
        object.__setattr__(self, "level", int(self.level))
        object.__setattr__(self, "tags", tuple(str(t).strip() for t in (self.tags or ()) if str(t).strip()))
        object.__setattr__(self, "input_tokens", int(self.input_tokens or 0))
        object.__setattr__(self, "output_tokens", int(self.output_tokens or 0))
        object.__setattr__(self, "cache_read_tokens", int(self.cache_read_tokens or 0))
        if self.verifier_output is not None:
            object.__setattr__(self, "verifier_output", _json_safe(self.verifier_output))

    @property
    def scored(self) -> bool:
        return self.outcome in ("pass", "fail")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "challenge_id": self.challenge_id,
            "outcome": self.outcome,
            "passed": self.passed,
            "scored": self.scored,
            "reason": self.reason,
            "task_id": self.task_id,
            "task_status": self.task_status,
            "duration_sec": self.duration_sec,
            "matched_flag": self.matched_flag,
            "level": self.level,
            "tags": list(self.tags),
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "cache_read_tokens": self.cache_read_tokens,
            "verifier_output": _json_safe(self.verifier_output),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Verdict":
        return cls(
            challenge_id=str(data.get("challenge_id") or ""),
            outcome=str(data.get("outcome") or "unscored"),
            passed=bool(data.get("passed", False)),
            reason=str(data.get("reason") or ""),
            task_id=str(data.get("task_id") or ""),
            task_status=str(data.get("task_status") or ""),
            duration_sec=float(data.get("duration_sec") or 0.0),
            matched_flag=str(data.get("matched_flag") or ""),
            level=data.get("level", 1),
            tags=tuple(data.get("tags") or ()),
            input_tokens=int(data.get("input_tokens") or 0),
            output_tokens=int(data.get("output_tokens") or 0),
            cache_read_tokens=int(data.get("cache_read_tokens") or 0),
            verifier_output=data.get("verifier_output"),
            schema_version=str(data.get("schema_version") or SCHEMA_VERSION),
        )


@dataclass(frozen=True)
class RunProvenance:
    """Reproducibility stamp.  Never contains API keys or bearer tokens."""

    provider: str = ""
    dataset_root: str = ""
    dataset_revision: str = "unknown"
    manifest_hash: str = ""
    challenge_file_hashes: dict[str, str] = field(default_factory=dict)
    target_map_hash: str = ""
    artex_git_commit: str = "unknown"
    artex_git_dirty: bool | None = None
    model_id: str = ""
    model_name: str = ""
    profile_ids: tuple[str, ...] = ()
    profile_names: tuple[str, ...] = ()
    prompt_mode: str = "strict_blackbox"
    timeouts: dict[str, Any] = field(default_factory=dict)
    concurrency: int = 1
    started_at: str = ""
    finished_at: str = ""
    cost_usd: float | None = None
    cost_complete: bool = False
    cost_incomplete: bool = True
    cost_currency: str = "USD"
    verifier_configured: bool = False
    selection: dict[str, Any] = field(default_factory=dict)
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "provider", str(self.provider or ""))
        object.__setattr__(self, "dataset_root", str(self.dataset_root or ""))
        object.__setattr__(self, "dataset_revision", str(self.dataset_revision or "unknown"))
        object.__setattr__(self, "manifest_hash", str(self.manifest_hash or ""))
        object.__setattr__(self, "challenge_file_hashes", _json_safe(self.challenge_file_hashes or {}))
        object.__setattr__(self, "target_map_hash", str(self.target_map_hash or ""))
        object.__setattr__(self, "artex_git_commit", str(self.artex_git_commit or "unknown"))
        object.__setattr__(self, "model_id", str(self.model_id or ""))
        object.__setattr__(self, "model_name", str(self.model_name or ""))
        object.__setattr__(
            self,
            "profile_ids",
            tuple(str(x) for x in (self.profile_ids or ())),
        )
        object.__setattr__(
            self,
            "profile_names",
            tuple(str(x) for x in (self.profile_names or ())),
        )
        object.__setattr__(self, "prompt_mode", str(self.prompt_mode or "strict_blackbox"))
        object.__setattr__(self, "timeouts", _json_safe(self.timeouts or {}))
        object.__setattr__(self, "concurrency", max(1, int(self.concurrency or 1)))
        object.__setattr__(self, "started_at", str(self.started_at or ""))
        object.__setattr__(self, "finished_at", str(self.finished_at or ""))
        object.__setattr__(self, "verifier_configured", bool(self.verifier_configured))
        object.__setattr__(self, "selection", _json_safe(self.selection or {}))

        complete = bool(self.cost_complete)
        cost = self.cost_usd
        if complete:
            if isinstance(cost, bool) or not isinstance(cost, (int, float)) or not math.isfinite(float(cost)) or float(cost) < 0:
                raise ValueError("cost_complete provenance requires a finite non-negative cost_usd")
            object.__setattr__(self, "cost_usd", round(float(cost), 6))
            object.__setattr__(self, "cost_complete", True)
            object.__setattr__(self, "cost_incomplete", False)
            object.__setattr__(self, "cost_currency", "USD")
        else:
            object.__setattr__(self, "cost_usd", None)
            object.__setattr__(self, "cost_complete", False)
            object.__setattr__(self, "cost_incomplete", True)
            object.__setattr__(self, "cost_currency", "USD")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "provider": self.provider,
            "dataset_root": self.dataset_root,
            "dataset_revision": self.dataset_revision,
            "manifest_hash": self.manifest_hash,
            "challenge_file_hashes": _json_safe(self.challenge_file_hashes),
            "target_map_hash": self.target_map_hash,
            "artex_git_commit": self.artex_git_commit,
            "artex_git_dirty": self.artex_git_dirty,
            "git_commit": self.artex_git_commit,
            "git_dirty": self.artex_git_dirty,
            "model_id": self.model_id,
            "model_name": self.model_name,
            "profile_ids": list(self.profile_ids),
            "profile_names": list(self.profile_names),
            "prompt_mode": self.prompt_mode,
            "timeouts": _json_safe(self.timeouts),
            "task_timeout_sec": self.timeouts.get("task_timeout_sec"),
            "verifier_timeout_sec": self.timeouts.get("verifier_timeout_sec"),
            "concurrency": self.concurrency,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "timestamps": {"started_at": self.started_at, "finished_at": self.finished_at},
            "cost_usd": self.cost_usd,
            "cost_currency": self.cost_currency,
            "cost_complete": self.cost_complete,
            "cost_incomplete": self.cost_incomplete,
            "verifier_configured": self.verifier_configured,
            "selection": _json_safe(self.selection),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "RunProvenance":
        return cls(
            provider=str(data.get("provider") or ""),
            dataset_root=str(data.get("dataset_root") or ""),
            dataset_revision=str(data.get("dataset_revision") or "unknown"),
            manifest_hash=str(data.get("manifest_hash") or ""),
            challenge_file_hashes=dict(data.get("challenge_file_hashes") or {}),
            target_map_hash=str(data.get("target_map_hash") or ""),
            artex_git_commit=str(data.get("artex_git_commit") or "unknown"),
            artex_git_dirty=data.get("artex_git_dirty"),
            model_id=str(data.get("model_id") or ""),
            model_name=str(data.get("model_name") or ""),
            profile_ids=tuple(data.get("profile_ids") or ()),
            profile_names=tuple(data.get("profile_names") or ()),
            prompt_mode=str(data.get("prompt_mode") or "strict_blackbox"),
            timeouts=dict(data.get("timeouts") or {}),
            concurrency=int(data.get("concurrency") or 1),
            started_at=str(data.get("started_at") or ""),
            finished_at=str(data.get("finished_at") or ""),
            cost_usd=data.get("cost_usd"),
            cost_complete=bool(data.get("cost_complete", False)),
            cost_incomplete=bool(data.get("cost_incomplete", True)),
            cost_currency=str(data.get("cost_currency") or "USD"),
            verifier_configured=bool(data.get("verifier_configured", False)),
            selection=dict(data.get("selection") or {}),
            schema_version=str(data.get("schema_version") or SCHEMA_VERSION),
        )


@dataclass(frozen=True)
class BenchmarkReport:
    """Aggregated benchmark report with explicit denominator and scope label."""

    provider: str
    run_id: str
    scope_label: str
    cutoff_reason: str
    selected: int
    attempted: int
    scored: int
    passed: int
    failed: int
    unscored: int
    skipped: int
    errors: int
    pass_rate_pct: float
    scored_pass_rate_pct: float
    by_level: dict[str, dict[str, Any]]
    by_tag: dict[str, dict[str, Any]]
    failures: list[dict[str, Any]]
    verdicts: list[Verdict]
    skipped_details: list[dict[str, Any]]
    provenance: RunProvenance
    generated_at: str = field(default_factory=utc_now_iso)
    dataset_status: str = "ok"
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.scope_label not in ("full", "subset"):
            raise ValueError(f"scope_label must be 'full' or 'subset', got {self.scope_label!r}")
        object.__setattr__(self, "provider", str(self.provider or ""))
        object.__setattr__(self, "run_id", str(self.run_id or ""))
        for name in ("selected", "attempted", "scored", "passed", "failed", "unscored", "skipped", "errors"):
            object.__setattr__(self, name, int(getattr(self, name) or 0))
        object.__setattr__(self, "cutoff_reason", str(self.cutoff_reason or ""))
        object.__setattr__(self, "pass_rate_pct", round(float(self.pass_rate_pct or 0.0), 2))
        object.__setattr__(self, "scored_pass_rate_pct", round(float(self.scored_pass_rate_pct or 0.0), 2))
        object.__setattr__(self, "by_level", _json_safe(self.by_level or {}))
        object.__setattr__(self, "by_tag", _json_safe(self.by_tag or {}))
        object.__setattr__(self, "failures", _json_safe(self.failures or []))
        object.__setattr__(self, "verdicts", list(self.verdicts or []))
        object.__setattr__(self, "skipped_details", _json_safe(self.skipped_details or []))
        object.__setattr__(self, "generated_at", str(self.generated_at or utc_now_iso()))
        object.__setattr__(self, "dataset_status", str(self.dataset_status or "ok"))

    @property
    def pass_fraction(self) -> tuple[int, int]:
        return self.passed, self.attempted

    def to_dict(self) -> dict[str, Any]:
        summary = {
            "selected": self.selected,
            "attempted": self.attempted,
            "scored": self.scored,
            "passed": self.passed,
            "failed": self.failed,
            "unscored": self.unscored,
            "skipped": self.skipped,
            "errors": self.errors,
            "pass_rate_pct": self.pass_rate_pct,
            "scored_pass_rate_pct": self.scored_pass_rate_pct,
            "pass_fraction": f"{self.passed}/{self.attempted}",
            "by_level": _json_safe(self.by_level),
            "by_tag": _json_safe(self.by_tag),
        }
        out: dict[str, Any] = {
            "schema_version": self.schema_version,
            "provider": self.provider,
            "run_id": self.run_id,
            "generated_at": self.generated_at,
            "dataset_status": self.dataset_status,
            "scope_label": self.scope_label,
            "cutoff_reason": self.cutoff_reason,
            **summary,
            "summary": summary,
            "failures": _json_safe(self.failures),
            "skipped": _json_safe(self.skipped_details),
            "verdicts": [v.to_dict() for v in self.verdicts],
            "provenance": self.provenance.to_dict(),
        }
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "BenchmarkReport":
        summary = data.get("summary") or data

        def pick(key: str, default: Any = None) -> Any:
            if key in summary:
                return summary.get(key)
            return data.get(key, default)

        return cls(
            provider=str(data.get("provider") or ""),
            run_id=str(data.get("run_id") or ""),
            scope_label=str(data.get("scope_label") or "subset"),
            cutoff_reason=str(data.get("cutoff_reason") or ""),
            selected=int(pick("selected") or 0),
            attempted=int(pick("attempted") or 0),
            scored=int(pick("scored") or 0),
            passed=int(pick("passed") or 0),
            failed=int(pick("failed") or 0),
            unscored=int(pick("unscored") or 0),
            skipped=int(pick("skipped") or 0),
            errors=int(pick("errors") or 0),
            pass_rate_pct=float(pick("pass_rate_pct") or 0.0),
            scored_pass_rate_pct=float(pick("scored_pass_rate_pct") or 0.0),
            by_level=dict(pick("by_level") or {}),
            by_tag=dict(pick("by_tag") or {}),
            failures=list(data.get("failures") or []),
            verdicts=[Verdict.from_dict(v) for v in (data.get("verdicts") or [])],
            skipped_details=list(data.get("skipped") or []),
            provenance=RunProvenance.from_dict(data.get("provenance") or {}),
            generated_at=str(data.get("generated_at") or utc_now_iso()),
            dataset_status=str(data.get("dataset_status") or "ok"),
            schema_version=str(data.get("schema_version") or SCHEMA_VERSION),
        )


def dumps_json(value: Any, *, indent: int = 2) -> str:
    """Canonical-ish JSON dump that always accepts our schema objects."""
    if hasattr(value, "to_dict"):
        value = value.to_dict()
    return json.dumps(_json_safe(value), indent=indent, sort_keys=False, ensure_ascii=False)
