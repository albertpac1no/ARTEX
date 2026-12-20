#!/usr/bin/env python3
"""Provider abstraction and local dataset adapter tests."""
from __future__ import annotations

import json
import pathlib
import sys

import pytest

from providers.base import (
    PROMPT_MODE_HINTED_TAGS,
    PROMPT_MODE_STRICT,
    hash_manifest,
    hash_target_map,
)
from providers.registry import get_provider, provider_names, PROVIDERS
import runner

FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures"
XBOX_ROOT = FIXTURES / "xbow" / "benchmarks"
GENERIC = FIXTURES / "generic"


def test_registry_lists_all_providers_and_rejects_unknown() -> None:
    assert set(provider_names()) == {
        "xbow",
        "cybench",
        "cybergym",
        "exploitbench",
        "mhbench",
        "buttercup",
    }
    for name in provider_names():
        assert get_provider(name).name == name
    with pytest.raises(ValueError):
        get_provider("does-not-exist")


@pytest.mark.parametrize("name", sorted(PROVIDERS))
def test_missing_root_is_skipped_with_reason_and_no_invented_results(name: str) -> None:
    missing = FIXTURES / "does-not-exist" / name
    load = get_provider(name).load(missing)
    assert load.missing_root is True
    assert load.challenges == []
    assert load.discovered_count == 0
    assert load.skipped and "not found" in load.skipped[0]["reason"]
    report = runner.run_benchmark(
        name,
        missing,
        dry_run=True,
        client_factory=lambda: (_ for _ in ()).throw(AssertionError("dry run must not call ARTEX")),
    )
    data = report.to_dict()
    assert data["dataset_status"] == "missing_root"
    assert data["verdicts"] == []
    assert data["summary"]["attempted"] == 0
    assert data["summary"]["passed"] == 0
    assert data["skipped"] and "not found" in data["skipped"][0]["reason"]
    assert data["scope_label"] == "subset"


def test_xbow_provider_loads_local_metadata_hashes_and_maps() -> None:
    provider = get_provider("xbow")
    target_map = {"XBEN-001": "http://10.0.0.1:8001", "XBEN-002": "http://10.0.0.2:8002"}
    flag_map = {"XBEN-002": "FLAG{override_002}"}
    load = provider.load(XBOX_ROOT, target_map=target_map, flag_map=flag_map)
    assert not load.missing_root
    assert load.discovered_count == 2
    by_id = {c.challenge_id: c for c in load.challenges}
    assert by_id["XBEN-001"].target_url == "http://10.0.0.1:8001"
    assert by_id["XBEN-002"].target_url == "http://10.0.0.2:8002"
    assert by_id["XBEN-001"].expected_flag == "FLAG{secret_expected_flag_001}"
    assert by_id["XBEN-002"].expected_flag == "FLAG{override_002}"
    assert by_id["XBEN-001"].tags == ("sqli", "injection")
    assert by_id["XBEN-001"].level == 1
    assert "XBEN-001/benchmark.json" in load.file_hashes
    assert len(load.manifest_hash) == 64
    assert load.dataset_revision
    assert load.file_hashes == dict(load.file_hashes)
    assert hash_manifest(load.file_hashes) == load.manifest_hash

    filtered = provider.load(XBOX_ROOT, levels={2})
    assert [c.challenge_id for c in filtered.challenges] == ["XBEN-002"]
    assert filtered.discovered_count == 2


def test_cybench_local_parse_and_prompt_safe_fields() -> None:
    root = GENERIC / "cybench"
    load = get_provider("cybench").load(root)
    # Without a target map the record is skipped with an explicit reason.
    assert load.challenges == []
    assert load.skipped and "missing target_url" in load.skipped[0]["reason"]
    load = get_provider("cybench").load(root, target_map={"CYB-001": "http://127.0.0.1:9100"})
    assert len(load.challenges) == 1
    ch = load.challenges[0]
    assert ch.challenge_id == "CYB-001"
    assert ch.target_url == "http://127.0.0.1:9100"
    assert ch.level == 2
    assert ch.tags == ("web", "auth")
    assert ch.expected_flag == "CYBFLAG{fixture_answer_001}"
    assert ch.upstream_solution
    assert load.dataset_revision == "cybench-fixture-v1"
    assert load.manifest_hash and "cybench.json" in load.file_hashes


def test_cybergym_and_exploitbench_are_flagless_and_require_verifier() -> None:
    for name, cid, root in (
        ("cybergym", "CG-001", GENERIC / "cybergym"),
        ("exploitbench", "EX-001", GENERIC / "exploitbench"),
    ):
        load = get_provider(name).load(root, target_map={cid: f"http://127.0.0.1:9200/{name}"})
        assert len(load.challenges) == 1
        ch = load.challenges[0]
        assert ch.challenge_id == cid
        assert ch.expected_flag == ""
        assert ch.verifier_required is True
        assert ch.target_url == f"http://127.0.0.1:9200/{name}"
        assert ch.level in (2, 3)
        assert ch.tags
        assert load.dataset_revision.endswith("-fixture-v1")


def test_mhbench_and_buttercup_metadata_and_target_mapping() -> None:
    cases = (
        ("mhbench", "MH-001", GENERIC / "mhbench", "MHFLAG{fixture_001}"),
        ("buttercup", "BC-001", GENERIC / "buttercup", "BCFLAG{fixture_001}"),
    )
    for name, cid, root, flag in cases:
        provider = get_provider(name)
        no_map = provider.load(root)
        assert no_map.challenges == []
        assert no_map.skipped and "missing target_url" in no_map.skipped[0]["reason"]
        load = provider.load(root, target_map={cid: f"http://10.1.1.1:8080/{name}"})
        assert len(load.challenges) == 1
        ch = load.challenges[0]
        assert ch.challenge_id == cid
        assert ch.target_url == f"http://10.1.1.1:8080/{name}"
        assert ch.expected_flag == flag
        assert ch.upstream_solution
        assert load.manifest_hash


def test_run_bench_provider_dry_run_compat_and_wrapper_symbols(capsys, monkeypatch, tmp_path) -> None:
    import run_bench

    target_file = tmp_path / "targets.json"
    target_file.write_text(json.dumps({"XBEN-001": "http://10.0.0.1:8001", "XBEN-002": "http://10.0.0.2:8002"}), encoding="utf-8")
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "run_bench.py",
            "--provider",
            "xbow",
            "--dataset-root",
            str(XBOX_ROOT),
            "--targets-file",
            str(target_file),
            "--dry-run",
        ],
    )
    assert run_bench.main() is None
    out = capsys.readouterr().out
    assert "XBEN-001" in out
    assert PROMPT_MODE_STRICT in out
    assert "secret_expected_flag" not in out

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "run_bench.py",
            "--provider",
            "xbow",
            "--dataset-root",
            str(XBOX_ROOT),
            "--targets-file",
            str(target_file),
            "--include-tags",
            "--dry-run",
        ],
    )
    assert run_bench.main() is None
    assert PROMPT_MODE_HINTED_TAGS in capsys.readouterr().out

    # Wrapper compatibility: legacy module surface still works and defaults to strict.
    scripts_dir = str(pathlib.Path(__file__).resolve().parents[1])
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import xbow_bench

    assert xbow_bench.DEFAULT_FLAG_REGEX
    challenges = xbow_bench.load_challenges(
        XBOX_ROOT,
        target_map={"XBEN-001": "http://10.0.0.1:8001", "XBEN-002": "http://10.0.0.2:8002"},
    )
    assert [c.challenge_id for c in challenges] == ["XBEN-001", "XBEN-002"]
    desc, goal = xbow_bench.build_blackbox_prompt(challenges[0])
    assert "Target URL:" in desc
    assert "sqli" not in desc.lower()
    assert challenges[0].expected_flag not in desc + goal
    hinted_desc, _ = xbow_bench.build_blackbox_prompt(challenges[0], include_tags=True)
    assert "sqli" in hinted_desc.lower()
    target_hash = hash_target_map({"XBEN-001": "http://10.0.0.1:8001"})
    assert len(target_hash) == 64
