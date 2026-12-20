#!/usr/bin/env python3
"""Unit tests for scripts/check_skill_provenance.py (stdlib unittest)."""
from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check_skill_provenance as checker  # noqa: E402

SOURCE_SHA = "a" * 64


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _skill_text(name: str = "dc-fixture", body: str = "Body text.\n", license_line: str = "license: Apache-2.0\n") -> str:
    return (
        "---\n"
        f"name: {name}\n"
        'description: "Fixture skill for provenance validation"\n'
        f"{license_line}"
        "metadata:\n"
        "  artex:\n"
        "    agents: [worker]\n"
        "    roles: [verification]\n"
        "    phases: [verify]\n"
        "    tags: [fixture]\n"
        "    risk: low\n"
        "    source: upstream/dc-fixture/SKILL.md\n"
        "    license: Apache-2.0\n"
        "---\n\n"
        f"{body}"
    )


def _entry(name: str, dest: str, sha: str, license_value: str = "Apache-2.0") -> str:
    return (
        f"  - name: {name}\n"
        "    source_path: upstream/dc-fixture/SKILL.md\n"
        f"    dest: {dest}\n"
        "    author: Test Author\n"
        f"    license: {license_value}\n"
        "    upstream_commit: deadbeef\n"
        "    adapted: true\n"
        f"    sha256: {sha}\n"
        f"    source_sha256: {SOURCE_SHA}\n"
    )


def _manifest(entries: list[str]) -> str:
    return (
        "upstream:\n"
        "  repo: https://example.invalid/upstream\n"
        "  license: Apache-2.0\n"
        "  commit: deadbeef\n"
        "skills:\n"
        + "".join(entries)
    )


class ProvenanceCheckerTest(unittest.TestCase):
    def make_repo(self, tmp: str) -> Path:
        root = Path(tmp)
        skill_dir = root / "skills" / "dc-fixture"
        skill_dir.mkdir(parents=True)
        text = _skill_text()
        (skill_dir / "SKILL.md").write_text(text, encoding="utf-8")
        manifest = _manifest([_entry("dc-fixture", "skills/dc-fixture/SKILL.md", _sha256(text))])
        (root / "skills" / "decepticon-provenance.yaml").write_text(manifest, encoding="utf-8")
        return root

    def test_valid_fixture_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.make_repo(tmp)
            self.assertEqual(checker.validate(root / "skills"), [])
            self.assertEqual(checker.main([str(root / "skills")]), 0)

    def test_sha256_mismatch_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.make_repo(tmp)
            manifest = (root / "skills" / "decepticon-provenance.yaml").read_text(encoding="utf-8")
            manifest = manifest.replace(_sha256(_skill_text()), "b" * 64)
            (root / "skills" / "decepticon-provenance.yaml").write_text(manifest, encoding="utf-8")
            errors = checker.validate(root / "skills")
            self.assertTrue(any("sha256 mismatch" in error for error in errors), errors)

    def test_missing_license_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.make_repo(tmp)
            text = _skill_text(license_line="")
            (root / "skills" / "dc-fixture" / "SKILL.md").write_text(text, encoding="utf-8")
            manifest = _manifest([_entry("dc-fixture", "skills/dc-fixture/SKILL.md", _sha256(text))])
            (root / "skills" / "decepticon-provenance.yaml").write_text(manifest, encoding="utf-8")
            errors = checker.validate(root / "skills")
            self.assertTrue(any("license" in error for error in errors), errors)

    def test_path_traversal_dest_fails(self):
        for dest in ("../outside/SKILL.md", "skills/../outside/SKILL.md"):
            with self.subTest(dest=dest), tempfile.TemporaryDirectory() as tmp:
                root = self.make_repo(tmp)
                manifest = _manifest([_entry("dc-fixture", dest, _sha256(_skill_text()))])
                (root / "skills" / "decepticon-provenance.yaml").write_text(manifest, encoding="utf-8")
                errors = checker.validate(root / "skills")
                self.assertTrue(any("traversal" in error for error in errors), errors)

    def test_dest_outside_skills_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.make_repo(tmp)
            manifest = _manifest([_entry("dc-fixture", "other/dc-fixture/SKILL.md", _sha256(_skill_text()))])
            (root / "skills" / "decepticon-provenance.yaml").write_text(manifest, encoding="utf-8")
            errors = checker.validate(root / "skills")
            self.assertTrue(any("under skills/" in error for error in errors), errors)

    def test_duplicate_destination_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.make_repo(tmp)
            sha = _sha256(_skill_text())
            manifest = _manifest([
                _entry("dc-fixture", "skills/dc-fixture/SKILL.md", sha),
                _entry("dc-fixture", "skills/dc-fixture/SKILL.md", sha),
            ])
            (root / "skills" / "decepticon-provenance.yaml").write_text(manifest, encoding="utf-8")
            errors = checker.validate(root / "skills")
            self.assertTrue(any("duplicate destination" in error for error in errors), errors)

    def test_deprecated_decepticon_token_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.make_repo(tmp)
            text = _skill_text(body="Use load_skill to fetch another playbook.\n")
            (root / "skills" / "dc-fixture" / "SKILL.md").write_text(text, encoding="utf-8")
            manifest = _manifest([_entry("dc-fixture", "skills/dc-fixture/SKILL.md", _sha256(text))])
            (root / "skills" / "decepticon-provenance.yaml").write_text(manifest, encoding="utf-8")
            errors = checker.validate(root / "skills")
            self.assertTrue(any("deprecated" in error for error in errors), errors)

    def test_name_must_match_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.make_repo(tmp)
            text = _skill_text(name="wrong-name")
            (root / "skills" / "dc-fixture" / "SKILL.md").write_text(text, encoding="utf-8")
            manifest = _manifest([_entry("dc-fixture", "skills/dc-fixture/SKILL.md", _sha256(text))])
            (root / "skills" / "decepticon-provenance.yaml").write_text(manifest, encoding="utf-8")
            errors = checker.validate(root / "skills")
            self.assertTrue(any("does not match" in error for error in errors), errors)

    def test_cli_exits_nonzero_on_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.make_repo(tmp)
            (root / "skills" / "dc-fixture" / "SKILL.md").write_text(
                _skill_text(body="Use validate_finding here.\n"), encoding="utf-8"
            )
            script = Path(__file__).with_name("check_skill_provenance.py")
            proc = subprocess.run(
                [sys.executable, str(script), str(root / "skills")],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("deprecated", proc.stderr)

    def test_minimal_yaml_parser_can_read_fixture_manifest(self):
        manifest = _manifest([_entry("dc-fixture", "skills/dc-fixture/SKILL.md", "c" * 64)])
        parsed = checker._minimal_yaml_load(manifest)
        self.assertEqual(parsed["skills"][0]["dest"], "skills/dc-fixture/SKILL.md")
        self.assertIs(parsed["skills"][0]["adapted"], True)
        self.assertEqual(parsed["skills"][0]["sha256"], "c" * 64)


if __name__ == "__main__":
    unittest.main()
