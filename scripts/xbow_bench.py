#!/usr/bin/env python3
"""Compatibility wrapper for the legacy XBOW benchmark CLI.

The implementation lives in ``scripts/benchmark/providers/xbow.py`` (with the
shared abstraction in ``scripts/benchmark/``).  All historical symbols and
CLI/output semantics are preserved for existing callers and tests.
"""
from __future__ import annotations

import pathlib
import sys

_BENCHMARK_DIR = str(pathlib.Path(__file__).resolve().parent / "benchmark")
if _BENCHMARK_DIR not in sys.path:
    sys.path.insert(0, _BENCHMARK_DIR)

from providers.xbow import (  # noqa: E402
    ArtexClient,
    Challenge,
    ChallengeResult,
    DEFAULT_FLAG_REGEX,
    TERMINAL_TASK_STATES,
    build_blackbox_prompt,
    extract_flag_match,
    load_challenges,
    main as _main,
    render_markdown_report,
    run_challenge,
    scope_entry_for_target,
    summarize_results,
    validate_base_url,
)


def main(argv: list[str] | None = None) -> int:
    return _main(argv)


__all__ = [
    "ArtexClient",
    "Challenge",
    "ChallengeResult",
    "DEFAULT_FLAG_REGEX",
    "TERMINAL_TASK_STATES",
    "build_blackbox_prompt",
    "extract_flag_match",
    "load_challenges",
    "main",
    "render_markdown_report",
    "run_challenge",
    "scope_entry_for_target",
    "summarize_results",
    "validate_base_url",
]


if __name__ == "__main__":
    raise SystemExit(main())
