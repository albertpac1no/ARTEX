#!/usr/bin/env python3
"""Validate imported skill provenance for ARTEX.

Usage:
    python3 scripts/check_skill_provenance.py [skills_dir]

The validator reads <skills_dir>/decepticon-provenance.yaml, checks every
manifest entry (destination containment, existence, SHA-256, license, required
metadata.artex fields, name/directory match), and rejects Decepticon-only tool
references in imported skill bodies.

It is standard-library only: PyYAML is used when installed, otherwise a small
built-in YAML subset parser handles the manifest and skill frontmatter.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path, PurePosixPath

ALLOWED_LICENSES = {
    "Apache-2.0",
    "MIT",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "CC-BY-4.0",
}

REQUIRED_ENTRY_FIELDS = (
    "source_path",
    "dest",
    "author",
    "license",
    "upstream_commit",
    "adapted",
    "sha256",
    "source_sha256",
)

REQUIRED_ARTEX_FIELDS = (
    "agents",
    "roles",
    "phases",
    "tags",
    "risk",
    "source",
    "license",
)

LIST_ARTEX_FIELDS = ("agents", "roles", "phases", "tags")

# Decepticon-only tools, paths, and deprecated terminology that must not remain
# in imported skill bodies. Provenance/source metadata in the frontmatter is
# intentionally exempt (only the body is checked).
BANNED_BODY_TOKENS = (
    "load_skill",
    "kg_query",
    "kg_add_node",
    "kg_add_edge",
    "commit_opplan",
    "record_plan_fact",
    "validate_finding",
    "plan_attack_chains",
    "plan_attack_chain",
    "metadata_endpoints",
    "/skills/",
    "decepticon.tools",
    "decepticon/",
    "decepticon-sentinel",
    "Decepticon's",
    "Decepticon workspace",
    "recon/decepticon",
    "finding-protocol",
    "skillogy",
    "aatmf_tactic",
)

_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _split_inline(value: str) -> list[str]:
    """Split a flow-style list body on commas outside quotes."""
    items = []
    current = []
    quote = None
    for ch in value:
        if quote:
            current.append(ch)
            if ch == quote:
                quote = None
        elif ch in ("'", '"'):
            quote = ch
            current.append(ch)
        elif ch == ",":
            items.append("".join(current).strip())
            current = []
        else:
            current.append(ch)
    tail = "".join(current).strip()
    if tail:
        items.append(tail)
    return items


def _parse_scalar(value: str):
    value = value.strip()
    if value == "" or value in ("null", "Null", "NULL", "~"):
        return None
    if value in ("true", "True", "TRUE"):
        return True
    if value in ("false", "False", "FALSE"):
        return False
    if value.startswith("[") and value.endswith("]"):
        inner = value[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(item) for item in _split_inline(inner)]
    if value.startswith('"') and value.endswith('"'):
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return value[1:-1]
    if value.startswith("'") and value.endswith("'"):
        return value[1:-1].replace("''", "'")
    if re.fullmatch(r"-?\d+", value):
        try:
            return int(value)
        except ValueError:
            return value
    return value


def _parse_minimal_block(tokens, index, indent):
    if index >= len(tokens):
        return {}, index
    if tokens[index][0] < indent:
        return {}, index
    if tokens[index][1].startswith("- "):
        items = []
        while (
            index < len(tokens)
            and tokens[index][0] == indent
            and tokens[index][1].startswith("- ")
        ):
            item_text = tokens[index][1][2:].strip()
            index += 1
            if not item_text:
                if index < len(tokens) and tokens[index][0] > indent:
                    item, index = _parse_minimal_block(tokens, index, tokens[index][0])
                    items.append(item)
                else:
                    items.append(None)
                continue
            # A list item that begins a mapping: "- key: value"
            key, sep, rest = item_text.partition(":")
            if sep and (rest.startswith(" ") or rest == "" or not item_text.startswith(("http://", "https://"))):
                mapping = {}
                key = key.strip()
                rest = rest.strip()
                if rest:
                    mapping[key] = _parse_scalar(rest)
                elif index < len(tokens) and tokens[index][0] > indent:
                    mapping[key], index = _parse_minimal_block(tokens, index, tokens[index][0])
                else:
                    mapping[key] = None
                while index < len(tokens) and tokens[index][0] > indent:
                    sub_indent = tokens[index][0]
                    extra, index = _parse_minimal_block(tokens, index, sub_indent)
                    if isinstance(extra, dict):
                        mapping.update(extra)
                    else:
                        break
                items.append(mapping)
            else:
                items.append(_parse_scalar(item_text))
        return items, index

    mapping = {}
    while index < len(tokens) and tokens[index][0] == indent:
        line = tokens[index][1]
        if line.startswith("- "):
            break
        key, sep, rest = line.partition(":")
        if not sep:
            raise ValueError(f"invalid YAML line: {line!r}")
        key = key.strip()
        rest = rest.strip()
        index += 1
        if rest:
            mapping[key] = _parse_scalar(rest)
        elif index < len(tokens) and tokens[index][0] > indent:
            mapping[key], index = _parse_minimal_block(tokens, index, tokens[index][0])
        elif (
            index < len(tokens)
            and tokens[index][0] == indent
            and tokens[index][1].startswith("- ")
        ):
            # YAML allows an indentless block sequence directly under a key.
            mapping[key], index = _parse_minimal_block(tokens, index, indent)
        else:
            mapping[key] = None
    return mapping, index


def _minimal_yaml_load(text: str):
    tokens = []
    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        tokens.append((indent, stripped))
    if not tokens:
        return None
    value, index = _parse_minimal_block(tokens, 0, tokens[0][0])
    if index != len(tokens):
        raise ValueError(f"unexpected YAML content at line token {index}")
    return value


def load_yaml(text: str):
    try:
        import yaml  # type: ignore
    except ImportError:
        return _minimal_yaml_load(text)
    return yaml.safe_load(text)


def split_frontmatter(text: str):
    """Return (frontmatter_dict, body). Raises ValueError on malformed YAML."""
    if not text.startswith("---"):
        raise ValueError("missing YAML frontmatter")
    lines = text.splitlines(keepends=True)
    if lines[0].strip() != "---":
        raise ValueError("missing YAML frontmatter")
    closing = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            closing = idx
            break
    if closing is None:
        raise ValueError("unterminated YAML frontmatter")
    head = "".join(lines[1:closing])
    body = "".join(lines[closing + 1:])
    data = load_yaml(head)
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ValueError("frontmatter is not a mapping")
    return data, body


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _inside(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def validate(skills_dir: Path) -> list[str]:
    errors: list[str] = []
    skills_root = skills_dir.resolve()
    repo_root = skills_root.parent
    manifest_path = skills_root / "decepticon-provenance.yaml"

    if not manifest_path.is_file():
        return [f"manifest not found: {manifest_path}"]
    try:
        manifest = load_yaml(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001 - report parse errors as validation errors
        return [f"manifest YAML parse error: {exc}"]
    if not isinstance(manifest, dict):
        return ["manifest must be a YAML mapping"]
    if not isinstance(manifest.get("skills"), list) or not manifest["skills"]:
        return ["manifest must contain a non-empty 'skills' list"]

    upstream = manifest.get("upstream")
    if isinstance(upstream, dict):
        up_license = upstream.get("license")
        if up_license is not None and up_license not in ALLOWED_LICENSES:
            errors.append(f"upstream license not allowed: {up_license!r}")

    seen_dests: set[str] = set()
    seen_names: set[str] = set()

    for idx, entry in enumerate(manifest["skills"]):
        label = f"skills[{idx}]"
        if not isinstance(entry, dict):
            errors.append(f"{label}: entry must be a mapping")
            continue
        if entry.get("name"):
            label = str(entry.get("name"))

        for field in REQUIRED_ENTRY_FIELDS:
            if field not in entry or entry[field] in (None, ""):
                errors.append(f"{label}: missing required manifest field {field!r}")

        if entry.get("adapted") is not True:
            errors.append(f"{label}: 'adapted' must be true")

        license_value = entry.get("license")
        if license_value not in ALLOWED_LICENSES:
            errors.append(f"{label}: license {license_value!r} is not in the allowed set")

        dest = entry.get("dest")
        if not isinstance(dest, str) or not dest.strip():
            errors.append(f"{label}: missing/invalid dest")
            continue
        if "\\" in dest:
            errors.append(f"{label}: dest contains backslash: {dest!r}")
        dest_posix = PurePosixPath(dest)
        if dest_posix.is_absolute() or ".." in dest_posix.parts:
            errors.append(f"{label}: path traversal in dest {dest!r}")
        if not dest_posix.parts or dest_posix.parts[0] != "skills":
            errors.append(f"{label}: dest must be under skills/: {dest!r}")
        dest_key = dest_posix.as_posix()
        if dest_key in seen_dests:
            errors.append(f"{label}: duplicate destination {dest!r}")
        seen_dests.add(dest_key)

        dest_path = (repo_root / Path(*dest_posix.parts)).resolve(strict=False)
        if not _inside(dest_path, skills_root):
            errors.append(f"{label}: dest escapes skills dir (path traversal): {dest!r}")
            continue

        name = entry.get("name")
        if isinstance(name, str) and name:
            if name in seen_names:
                errors.append(f"{label}: duplicate skill name {name!r}")
            seen_names.add(name)
            if dest_path.parent.name != name:
                errors.append(
                    f"{label}: manifest name {name!r} does not match destination directory "
                    f"{dest_path.parent.name!r}"
                )

        if not dest_path.is_file():
            errors.append(f"{label}: destination file missing: {dest}")
            continue

        expected_sha = entry.get("sha256")
        if not isinstance(expected_sha, str) or not _HEX64.match(expected_sha):
            errors.append(f"{label}: invalid sha256 value")
        else:
            actual_sha = _sha256_file(dest_path)
            if actual_sha != expected_sha:
                errors.append(
                    f"{label}: sha256 mismatch for {dest}: expected {expected_sha}, got {actual_sha}"
                )
        source_sha = entry.get("source_sha256")
        if source_sha is not None and (
            not isinstance(source_sha, str) or not _HEX64.match(source_sha)
        ):
            errors.append(f"{label}: invalid source_sha256 value")

        source_path = entry.get("source_path")
        if isinstance(source_path, str):
            if not source_path.strip() or Path(source_path).is_absolute() or ".." in PurePosixPath(source_path).parts:
                errors.append(f"{label}: invalid source_path {source_path!r}")

        try:
            text = dest_path.read_text(encoding="utf-8")
            fm, body = split_frontmatter(text)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{label}: SKILL.md frontmatter invalid: {exc}")
            continue

        fm_name = fm.get("name")
        dir_name = dest_path.parent.name
        if not isinstance(fm_name, str) or not fm_name:
            errors.append(f"{label}: missing frontmatter name")
        elif fm_name != dir_name:
            errors.append(
                f"{label}: frontmatter name {fm_name!r} does not match directory {dir_name!r}"
            )

        if not isinstance(fm.get("description"), str) or not fm.get("description", "").strip():
            errors.append(f"{label}: missing/empty frontmatter description")

        fm_license = fm.get("license")
        if fm_license not in ALLOWED_LICENSES:
            errors.append(f"{label}: frontmatter license {fm_license!r} is missing or not allowed")
        elif isinstance(license_value, str) and fm_license != license_value:
            errors.append(
                f"{label}: frontmatter license {fm_license!r} != manifest license {license_value!r}"
            )

        metadata = fm.get("metadata")
        artex = metadata.get("artex") if isinstance(metadata, dict) else None
        if not isinstance(artex, dict):
            errors.append(f"{label}: missing metadata.artex mapping")
        else:
            for field in REQUIRED_ARTEX_FIELDS:
                if field not in artex or artex[field] in (None, ""):
                    errors.append(f"{label}: missing required metadata.artex.{field}")
                    continue
                value = artex[field]
                if field in LIST_ARTEX_FIELDS:
                    if not isinstance(value, list) or not value or any(
                        not isinstance(item, str) or not item.strip() for item in value
                    ):
                        errors.append(
                            f"{label}: metadata.artex.{field} must be a non-empty list of strings"
                        )
                elif not isinstance(value, str) or not value.strip():
                    errors.append(f"{label}: metadata.artex.{field} must be a non-empty string")
            artex_license = artex.get("license")
            if artex_license is not None and artex_license not in ALLOWED_LICENSES:
                errors.append(
                    f"{label}: metadata.artex.license {artex_license!r} is not allowed"
                )
            if isinstance(artex_license, str) and isinstance(license_value, str) and artex_license != license_value:
                errors.append(
                    f"{label}: metadata.artex.license {artex_license!r} != manifest license {license_value!r}"
                )
            artex_source = artex.get("source")
            if isinstance(artex_source, str) and isinstance(source_path, str) and artex_source != source_path:
                errors.append(
                    f"{label}: metadata.artex.source {artex_source!r} != manifest source_path {source_path!r}"
                )

        for token in BANNED_BODY_TOKENS:
            if token in body:
                errors.append(
                    f"{label}: deprecated Decepticon-only reference {token!r} in SKILL.md body"
                )

    return errors


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    skills_arg = argv[0] if argv else "skills"
    if len(argv) > 1:
        print("usage: check_skill_provenance.py [skills_dir]", file=sys.stderr)
        return 2
    errors = validate(Path(skills_arg))
    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        print(f"FAILED: {len(errors)} provenance error(s)", file=sys.stderr)
        return 1
    print(f"OK: skill provenance validated in {skills_arg}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
