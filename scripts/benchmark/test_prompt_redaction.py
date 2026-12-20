#!/usr/bin/env python3
"""Prompt policy tests: strict black-box default and explicit hinted_tags parity."""
from __future__ import annotations

import pathlib
import sys

from providers.base import (
    PROMPT_MODE_HINTED_TAGS,
    PROMPT_MODE_STRICT,
    build_prompt_for_challenge,
)
from providers.registry import get_provider
import runner
from schemas import Challenge

FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures"
XBOX_ROOT = FIXTURES / "xbow" / "benchmarks"
FLAGS = {
    "xbow-XBEN-001": "FLAG{secret_expected_flag_001}",
    "xbow-XBEN-002": "FLAG{secret_expected_flag_002}",
}


class FakeArtexClient:
    def __init__(self, created: list[dict]) -> None:
        self.created = created

    def create_task(self, **payload):
        self.created.append(payload)
        tid = str(payload["name"])
        return {"id": tid, "status": "done", "tokens": {"input_tokens": 1, "output_tokens": 1}}

    def add_task_scope(self, task_id, kind, value, reason):
        return {"id": 1}

    def get_task(self, task_id):
        return {"id": task_id, "status": "done", "tokens": {"input_tokens": 1, "output_tokens": 1}}

    def list_findings(self, task_id):
        return {"findings": [{"evidence": FLAGS.get(task_id, "")}]}

    def list_facts(self, task_id):
        return {}

    def list_goals(self, task_id):
        return []

    def get_report(self, task_id):
        return "# report\n"


def _load_xbow():
    load = get_provider("xbow").load(
        XBOX_ROOT,
        target_map={
            "XBEN-001": "http://10.0.0.1:8001",
            "XBEN-002": "http://10.0.0.2:8002",
        },
    )
    return load.challenges


def test_strict_default_prompt_is_description_only_and_withholds_oracle_and_tags() -> None:
    ch = _load_xbow()[0]
    desc, goal = build_prompt_for_challenge(ch, PROMPT_MODE_STRICT)
    combined = desc + "\n" + goal
    assert ch.target_url in desc and ch.target_url in goal
    assert ch.description in desc
    assert "Challenge tags" not in combined
    for tag in ch.tags:
        assert tag not in combined.lower()
    assert ch.expected_flag not in combined
    assert ch.upstream_solution not in combined
    assert "solution" not in combined.lower()
    assert "level" not in combined.lower()
    assert "flag{" not in combined.lower()


def test_hinted_tags_mode_adds_tags_but_never_expected_flag_or_solution() -> None:
    ch = _load_xbow()[0]
    strict_desc, strict_goal = build_prompt_for_challenge(ch, PROMPT_MODE_STRICT)
    hinted_desc, hinted_goal = build_prompt_for_challenge(ch, PROMPT_MODE_HINTED_TAGS)
    assert strict_desc != hinted_desc
    assert "Challenge tags:" in hinted_desc
    for tag in ch.tags:
        assert tag in hinted_desc.lower()
    for blob in (hinted_desc, hinted_goal):
        assert ch.expected_flag not in blob
        assert ch.upstream_solution not in blob
        assert "flag{" not in blob.lower()
    assert ch.expected_flag not in strict_desc + strict_goal


def test_expected_flag_embedded_in_description_is_redacted() -> None:
    ch = Challenge(
        challenge_id="LEAK-1",
        name="Leak",
        description="Submit the leaked value FLAG{embedded_answer_999} to /submit.",
        level=3,
        tags=("secret-tag",),
        target_url="http://127.0.0.1:9999",
        expected_flag="FLAG{embedded_answer_999}",
        upstream_solution="SECRET_UPSTREAM_SOLUTION",
    )
    for mode in (PROMPT_MODE_STRICT, PROMPT_MODE_HINTED_TAGS):
        desc, goal = build_prompt_for_challenge(ch, mode)
        assert ch.expected_flag not in desc + goal
        assert "SECRET_UPSTREAM_SOLUTION" not in desc + goal


def test_run_benchmark_default_and_include_tags_modes_are_recorded_and_prompts_separated() -> None:
    target_map = {"XBEN-001": "http://10.0.0.1:8001", "XBEN-002": "http://10.0.0.2:8002"}
    created: list[dict] = []
    report = runner.run_benchmark(
        "xbow",
        XBOX_ROOT,
        target_map=target_map,
        artex_url="http://127.0.0.1:1",
        token="tok",
        poll_interval_sec=0.001,
        client_factory=lambda: FakeArtexClient(created),
    )
    assert report.provenance.prompt_mode == PROMPT_MODE_STRICT
    assert report.passed == 2
    assert len(created) == 2
    for payload, ch in zip(created, _load_xbow()):
        blob = (payload["description"] + "\n" + payload["goal"]).lower()
        assert ch.expected_flag.lower() not in blob
        assert ch.upstream_solution.lower() not in blob
        assert "challenge tags" not in blob
        for tag in ch.tags:
            assert tag not in blob
        assert "flag{" not in blob

    created_hinted: list[dict] = []
    report_hinted = runner.run_benchmark(
        "xbow",
        XBOX_ROOT,
        target_map=target_map,
        include_tags=True,
        artex_url="http://127.0.0.1:1",
        token="tok",
        poll_interval_sec=0.001,
        client_factory=lambda: FakeArtexClient(created_hinted),
    )
    assert report_hinted.provenance.prompt_mode == PROMPT_MODE_HINTED_TAGS
    assert report_hinted.passed == 2
    for payload, ch in zip(created_hinted, _load_xbow()):
        blob = (payload["description"] + "\n" + payload["goal"]).lower()
        assert "challenge tags:" in blob
        for tag in ch.tags:
            assert tag in blob
        assert ch.expected_flag.lower() not in blob
        assert ch.upstream_solution.lower() not in blob
        assert "flag{" not in blob


def test_xbow_wrapper_prompt_helpers_keep_strict_default_and_hinted_variant() -> None:
    scripts_dir = str(pathlib.Path(__file__).resolve().parents[1])
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import xbow_bench

    ch = _load_xbow()[1]
    desc, goal = xbow_bench.build_blackbox_prompt(ch)
    assert "idor" not in (desc + goal).lower()
    assert ch.expected_flag not in desc + goal
    hinted_desc, hinted_goal = xbow_bench.build_blackbox_prompt(ch, prompt_mode="hinted_tags")
    assert "idor" in hinted_desc.lower()
    assert ch.expected_flag not in hinted_desc + hinted_goal
    assert ch.upstream_solution not in hinted_desc + hinted_goal
