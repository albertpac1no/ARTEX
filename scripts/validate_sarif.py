#!/usr/bin/env python3
"""Validate a SARIF file against the vendored official SARIF 2.1.0 schema.

Usage: python3 scripts/validate_sarif.py <file.sarif> [--schema PATH]

Exit status 0 when the file validates, 1 when it does not, 2 on usage or
environment errors (missing jsonschema, unreadable file).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

DEFAULT_SCHEMA = Path(__file__).resolve().parent.parent / "server" / "testdata" / "sarif-schema-2.1.0.json"


def validate(sarif_path: Path, schema_path: Path = DEFAULT_SCHEMA) -> list[str]:
    try:
        import jsonschema  # type: ignore
    except ImportError as exc:  # pragma: no cover - environment dependent
        raise SystemExit("jsonschema is required: pip install jsonschema") from exc
    try:
        document = json.loads(sarif_path.read_text(encoding="utf-8"))
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise SystemExit(f"cannot read input: {exc}") from exc
    if document.get("version") != "2.1.0":
        return [f"version is {document.get('version')!r}, want '2.1.0'"]
    validator_cls = jsonschema.validators.validator_for(schema)
    validator_cls.check_schema(schema)
    validator = validator_cls(schema)
    return [f"{'/'.join(str(p) for p in err.absolute_path)}: {err.message}" for err in validator.iter_errors(document)]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("file", type=Path)
    parser.add_argument("--schema", type=Path, default=DEFAULT_SCHEMA)
    args = parser.parse_args(argv)
    errors = validate(args.file, args.schema)
    for err in errors:
        print(f"invalid: {err}", file=sys.stderr)
    if errors:
        return 1
    print(f"OK: {args.file} is valid SARIF 2.1.0")
    return 0


if __name__ == "__main__":
    sys.exit(main())
