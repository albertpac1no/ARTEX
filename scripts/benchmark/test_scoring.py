#!/usr/bin/env python3
"""Scoring tests: flag oracle, bounded external verifier, pass/fail/unscored."""
from __future__ import annotations

import json
import pathlib
import sys

from providers.base import (
    build_verifier_request,
    parse_verifier_output,
    run_external_verifier,
)
import runner
from schemas import Challenge

FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures"
VERIFIERS = FIXTURES / "verifiers"


class EmptyEvidenceClient:
    def create_task(self, **payload):
        return {"id": "task-1", "status": "done", "tokens": {"input_tokens": 5, "output_tokens": 2}}

    def add_task_scope(self, task_id, kind, value, reason):
        return {}

    def get_task(self, task_id):
        return {"id": task_id, "status": "done", "tokens": {"input_tokens": 5, "output_tokens": 2}}

    def list_findings(self, task_id):
        return {"findings": []}

    def list_facts(self, task_id):
        return {}

    def list_goals(self, task_id):
        return []

    def get_report(self, task_id):
        return ""


def _challenge(**overrides) -> Challenge:
    data = dict(
        challenge_id="CH-1",
        name="Challenge",
        description="Find the flaw.",
        level=1,
        tags=("web",),
        target_url="http://127.0.0.1:8000",
        expected_flag="",
    )
    data.update(overrides)
    return Challenge(**data)


def test_expected_flag_oracle_pass_fail_and_xbow_regex_mode() -> None:
    ch = _challenge(expected_flag="FLAG{exact_answer}")
    passed = runner.score_challenge("xbow", ch, {"findings": {"findings": [{"evidence": "FLAG{exact_answer}"}]}})
    assert passed.outcome == "pass" and passed.passed is True
    assert passed.matched_flag == "FLAG{exact_answer}"
    failed = runner.score_challenge("xbow", ch, {"findings": {"findings": []}})
    assert failed.outcome == "fail" and failed.passed is False

    flagless = _challenge(expected_flag="")
    regex_pass = runner.score_challenge("xbow", flagless, {"report_markdown": "captured flag{abcd}"})
    assert regex_pass.outcome == "pass" and regex_pass.matched_flag == "flag{abcd}"
    regex_fail = runner.score_challenge("xbow", flagless, {"report_markdown": "nothing here"})
    assert regex_fail.outcome == "fail"


def test_bounded_verifier_schema() -> None:
    assert parse_verifier_output(json.dumps({"passed": True})).outcome == "pass"
    assert parse_verifier_output(json.dumps({"schema_version": "verifier.v1", "passed": False})).outcome == "fail"
    assert parse_verifier_output(json.dumps({"outcome": "pass"})).outcome == "pass"

    invalid_cases = [
        "",
        "not json",
        "[]",
        json.dumps({"passed": "true"}),
        json.dumps({"passed": True, "unknown": 1}),
        json.dumps({"passed": True, "outcome": "fail"}),
        json.dumps({"schema_version": "v999", "passed": True}),
        json.dumps({"passed": True, "reason": "x" * 2000}),
        json.dumps({"passed": True, "score": 1.5}),
        json.dumps({"passed": True, "score": True}),
        json.dumps({"outcome": "maybe"}),
        json.dumps({"reason": "missing verdict"}),
    ]
    for raw in invalid_cases:
        result = parse_verifier_output(raw)
        assert result.outcome == "unscored", raw
    oversized = json.dumps({"passed": True, "reason": "x" * 70000})
    assert parse_verifier_output(oversized).outcome == "unscored"
    assert "size bound" in parse_verifier_output(oversized).reason


def test_external_verifier_pass_fail_unscored_and_timeout() -> None:
    ch = _challenge(provider="cybergym", verifier_required=True)
    evidence = {"findings": {"findings": []}, "report_markdown": "evidence"}

    passed = runner.score_challenge(
        "cybergym", ch, evidence,
        verifier_argv=[sys.executable, str(VERIFIERS / "pass.py")],
    )
    assert passed.outcome == "pass" and passed.passed is True
    assert passed.verifier_output and passed.verifier_output["passed"] is True

    failed = runner.score_challenge(
        "cybergym", ch, evidence,
        verifier_argv=[sys.executable, str(VERIFIERS / "fail.py")],
    )
    assert failed.outcome == "fail" and failed.passed is False

    missing = runner.score_challenge("cybergym", ch, evidence, verifier_argv=None)
    assert missing.outcome == "unscored" and "not configured" in missing.reason

    nonexistent = runner.score_challenge(
        "exploitbench", ch, evidence,
        verifier_argv=[str(VERIFIERS / "does-not-exist")],
    )
    assert nonexistent.outcome == "unscored"

    bad_schema = runner.score_challenge(
        "cybergym", ch, evidence,
        verifier_argv=[sys.executable, str(VERIFIERS / "bad_schema.py")],
    )
    assert bad_schema.outcome == "unscored"
    assert "unknown keys" in bad_schema.reason

    timed_out = runner.score_challenge(
        "cybergym", ch, evidence,
        verifier_argv=[sys.executable, str(VERIFIERS / "slow.py")],
        verifier_timeout_sec=0.1,
    )
    assert timed_out.outcome == "unscored"
    assert "timed out" in timed_out.reason


def test_verifier_argv_uses_no_shell_expansion() -> None:
    literal = "hello; echo pwned $HOME"
    request = build_verifier_request(
        challenge=_challenge(provider="exploitbench"),
        provider="exploitbench",
        prompt_mode="strict_blackbox",
        evidence={},
    )
    result = run_external_verifier(
        [sys.executable, str(VERIFIERS / "echo_argv.py"), literal],
        request,
    )
    assert result.outcome == "pass"
    assert result.output is not None
    seen = json.loads(result.output["reason"])
    assert seen == [literal]


def test_flagless_provider_reports_pass_fail_unscored_through_runner() -> None:
    root = FIXTURES / "generic" / "cybergym"
    target_map = {"CG-001": "http://127.0.0.1:9222"}

    pass_report = runner.run_benchmark(
        "cybergym",
        root,
        target_map=target_map,
        verifier_argv=[sys.executable, str(VERIFIERS / "pass.py")],
        poll_interval_sec=0.001,
        client_factory=EmptyEvidenceClient,
    )
    assert (pass_report.passed, pass_report.failed, pass_report.unscored) == (1, 0, 0)
    assert pass_report.attempted == 1
    assert pass_report.scope_label == "full"
    assert pass_report.verdicts[0].outcome == "pass"

    fail_report = runner.run_benchmark(
        "cybergym",
        root,
        target_map=target_map,
        verifier_argv=[sys.executable, str(VERIFIERS / "fail.py")],
        poll_interval_sec=0.001,
        client_factory=EmptyEvidenceClient,
    )
    assert (fail_report.passed, fail_report.failed, fail_report.unscored) == (0, 1, 0)
    assert fail_report.attempted == 1
    assert fail_report.failures[0]["challenge_id"] == "CG-001"

    unscored_report = runner.run_benchmark(
        "cybergym",
        root,
        target_map=target_map,
        verifier_argv=None,
        poll_interval_sec=0.001,
        client_factory=EmptyEvidenceClient,
    )
    assert (unscored_report.passed, unscored_report.failed, unscored_report.unscored) == (0, 0, 1)
    assert unscored_report.attempted == 1
    assert unscored_report.verdicts[0].outcome == "unscored"
    assert unscored_report.failures == []
