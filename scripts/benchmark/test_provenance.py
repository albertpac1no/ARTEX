#!/usr/bin/env python3
"""Provenance, cost completeness, and report scope/breakdown tests."""
from __future__ import annotations

import json
import pathlib
import shutil

import pytest

from providers.base import hash_target_map
from providers.registry import get_provider
from report import build_report, render_markdown
import runner
from schemas import (
    SCHEMA_VERSION,
    BenchmarkReport,
    RunProvenance,
    Verdict,
)

FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures"
XBOX_ROOT = FIXTURES / "xbow" / "benchmarks"
TARGET_MAP = {
    "XBEN-001": "http://10.0.0.1:8001",
    "XBEN-002": "http://10.0.0.2:8002",
}
FLAGS = {
    "xbow-XBEN-001": "FLAG{secret_expected_flag_001}",
    "xbow-XBEN-002": "FLAG{secret_expected_flag_002}",
}


class FlagClient:
    def create_task(self, **payload):
        tid = str(payload["name"])
        return {"id": tid, "status": "done", "tokens": {"input_tokens": 3, "output_tokens": 1}}

    def add_task_scope(self, task_id, kind, value, reason):
        return {}

    def get_task(self, task_id):
        return {"id": task_id, "status": "done", "tokens": {"input_tokens": 3, "output_tokens": 1}}

    def list_findings(self, task_id):
        return {"findings": [{"evidence": FLAGS.get(task_id, "")}]}

    def list_facts(self, task_id):
        return {}

    def list_goals(self, task_id):
        return []

    def get_report(self, task_id):
        return ""


def test_task_budget_usd_is_forwarded_only_when_set() -> None:
    seen: list[dict] = []

    class RecordingClient(FlagClient):
        def create_task(self, **payload):
            seen.append(payload)
            return super().create_task(**payload)

    runner.run_benchmark(
        "xbow", XBOX_ROOT, target_map=TARGET_MAP, poll_interval_sec=0.001,
        task_budget_usd=0.35, client_factory=RecordingClient,
    )
    assert seen and all(p.get("budget_usd") == 0.35 for p in seen)
    seen.clear()
    runner.run_benchmark(
        "xbow", XBOX_ROOT, target_map=TARGET_MAP, poll_interval_sec=0.001,
        client_factory=RecordingClient,
    )
    assert seen and all(p.get("budget_usd") is None for p in seen)
    seen.clear()
    runner.run_benchmark(
        "xbow", XBOX_ROOT, target_map=TARGET_MAP, poll_interval_sec=0.001,
        task_profile_id=4, client_factory=RecordingClient,
    )
    assert seen and all(p.get("llm_profile_id") == 4 for p in seen)


def test_cost_is_usd_only_when_complete_otherwise_null_and_incomplete() -> None:
    incomplete = RunProvenance(provider="xbow", cost_complete=False, cost_usd=12.34)
    assert incomplete.cost_usd is None
    assert incomplete.cost_complete is False
    assert incomplete.cost_incomplete is True
    assert incomplete.to_dict()["cost_usd"] is None
    assert incomplete.to_dict()["cost_incomplete"] is True

    complete = RunProvenance(provider="xbow", cost_complete=True, cost_usd=1.25)
    assert complete.cost_usd == 1.25
    assert complete.cost_complete is True
    assert complete.cost_incomplete is False
    assert complete.to_dict()["cost_currency"] == "USD"

    with pytest.raises(ValueError):
        RunProvenance(provider="xbow", cost_complete=True, cost_usd=None)


def test_run_provenance_contains_required_stamps_and_no_api_keys() -> None:
    token = "super-secret-api-key-DO-NOT-SERIALIZE-123"
    report = runner.run_benchmark(
        "xbow",
        XBOX_ROOT,
        target_map=TARGET_MAP,
        artex_url="http://127.0.0.1:1",
        token=token,
        poll_interval_sec=0.001,
        model_id="model-id-7",
        model_name="Model Seven",
        profile_ids=["3", "2"],
        profile_names=["primary", "fallback"],
        timeout_sec=321,
        verifier_timeout_sec=45,
        concurrency=2,
        client_factory=FlagClient,
    )
    data = report.to_dict()
    blob = json.dumps(data)
    assert token not in blob
    assert token not in render_markdown(report)
    prov = data["provenance"]
    assert prov["schema_version"] == SCHEMA_VERSION
    assert prov["dataset_revision"]
    assert len(prov["manifest_hash"]) == 64
    assert len(prov["challenge_file_hashes"]) == 2
    assert prov["target_map_hash"] == hash_target_map(TARGET_MAP)
    commit, dirty = runner.collect_git_provenance()
    assert prov["artex_git_commit"] == commit
    assert prov["artex_git_dirty"] == dirty
    assert prov["model_id"] == "model-id-7"
    assert prov["model_name"] == "Model Seven"
    assert prov["profile_ids"] == ["3", "2"]
    assert prov["profile_names"] == ["primary", "fallback"]
    assert prov["prompt_mode"] == "strict_blackbox"
    assert prov["timeouts"]["task_timeout_sec"] == 321
    assert prov["timeouts"]["verifier_timeout_sec"] == 45
    assert prov["concurrency"] == 2
    assert prov["started_at"] and prov["finished_at"]
    assert prov["cost_usd"] is None
    assert prov["cost_complete"] is False
    assert prov["cost_incomplete"] is True
    assert data["summary"]["passed"] == 2
    assert data["summary"]["attempted"] == 2


def test_cost_complete_through_runner_and_markdown() -> None:
    report = runner.run_benchmark(
        "xbow",
        XBOX_ROOT,
        target_map=TARGET_MAP,
        poll_interval_sec=0.001,
        cost_usd=2.5,
        cost_complete=True,
        client_factory=FlagClient,
    )
    assert report.provenance.cost_usd == 2.5
    assert report.provenance.cost_incomplete is False
    assert "$2.5 USD" in render_markdown(report)
    incomplete = runner.run_benchmark(
        "xbow",
        XBOX_ROOT,
        target_map=TARGET_MAP,
        poll_interval_sec=0.001,
        cost_usd=2.5,
        cost_complete=False,
        client_factory=FlagClient,
    )
    assert incomplete.provenance.cost_usd is None
    assert "cost_complete=false, cost_incomplete=true" in render_markdown(incomplete)


def test_dataset_hash_changes_when_challenge_file_changes(tmp_path) -> None:
    root = tmp_path / "benchmarks"
    shutil.copytree(XBOX_ROOT, root)
    before = get_provider("xbow").load(root)
    meta = root / "XBEN-001" / "benchmark.json"
    data = json.loads(meta.read_text(encoding="utf-8"))
    data["description"] = data["description"] + " Modified."
    meta.write_text(json.dumps(data), encoding="utf-8")
    after = get_provider("xbow").load(root)
    assert before.manifest_hash != after.manifest_hash
    assert before.file_hashes["XBEN-001/benchmark.json"] != after.file_hashes["XBEN-001/benchmark.json"]
    assert after.file_hashes["XBEN-002/benchmark.json"] == before.file_hashes["XBEN-002/benchmark.json"]


def test_report_scope_label_subset_full_cutoff_and_missing_root() -> None:
    full = runner.run_benchmark(
        "xbow",
        XBOX_ROOT,
        target_map=TARGET_MAP,
        poll_interval_sec=0.001,
        client_factory=FlagClient,
    )
    assert full.scope_label == "full"
    assert full.cutoff_reason == ""
    assert full.passed == 2 and full.attempted == 2

    limited = runner.run_benchmark(
        "xbow",
        XBOX_ROOT,
        target_map=TARGET_MAP,
        limit=1,
        poll_interval_sec=0.001,
        client_factory=FlagClient,
    )
    assert limited.scope_label == "subset"
    assert "limit=1" in limited.cutoff_reason
    assert limited.selected == 1 and limited.attempted == 1

    level_filtered = runner.run_benchmark(
        "xbow",
        XBOX_ROOT,
        target_map=TARGET_MAP,
        levels={2},
        dry_run=True,
    )
    assert level_filtered.scope_label == "subset"
    assert "levels=2" in level_filtered.cutoff_reason
    assert level_filtered.selected == 1

    missing = runner.run_benchmark("xbow", FIXTURES / "missing-root", dry_run=True)
    assert missing.dataset_status == "missing_root"
    assert missing.selected == 0 and missing.attempted == 0
    assert missing.verdicts == []
    assert missing.skipped >= 1
    assert missing.skipped_details and "not found" in missing.skipped_details[0]["reason"]
    assert missing.scope_label == "subset"
    assert "not found" in missing.cutoff_reason


def test_report_passed_attempted_breakdown_failures_and_json_roundtrip() -> None:
    verdicts = [
        Verdict(challenge_id="A", outcome="pass", passed=True, reason="ok", level=1, tags=("sqli",)),
        Verdict(challenge_id="B", outcome="fail", passed=False, reason="missed", level=1, tags=("sqli", "idor")),
        Verdict(challenge_id="C", outcome="unscored", passed=False, reason="verifier missing", level=2, tags=("idor",)),
        Verdict(challenge_id="D", outcome="skipped", passed=False, reason="missing target_url", level=2, tags=()),
    ]
    prov = RunProvenance(provider="xbow", prompt_mode="strict_blackbox")
    report = build_report(
        provider="xbow",
        run_id="r1",
        verdicts=verdicts,
        provenance=prov,
        selected=4,
        discovered_count=4,
    )
    assert report.passed == 1
    assert report.attempted == 3  # skipped is not attempted; unscored still attempted
    assert report.scored == 2
    assert report.unscored == 1
    assert report.skipped == 1
    assert report.pass_rate_pct == 33.33
    assert report.scored_pass_rate_pct == 50.0
    assert report.scope_label == "full"
    assert report.by_level["L1"]["attempted"] == 2
    assert report.by_level["L1"]["passed"] == 1
    assert report.by_tag["sqli"]["passed"] == 1
    assert report.by_tag["idor"]["attempted"] == 2
    assert [f["challenge_id"] for f in report.failures] == ["B"]
    md = render_markdown(report)
    assert "**Scope**: full" in md
    assert "Passed / attempted**: 1 / 3" in md
    assert "| B | fail |" in md
    assert "## Failures" in md

    data = report.to_dict()
    json_text = json.dumps(data)
    assert json.loads(json_text) == data
    restored = BenchmarkReport.from_dict(data)
    assert restored.passed == report.passed
    assert restored.attempted == report.attempted
    assert restored.scope_label == report.scope_label
    assert restored.provenance.prompt_mode == "strict_blackbox"
