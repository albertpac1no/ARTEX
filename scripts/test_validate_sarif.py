"""The ARTEX SARIF export must validate against the official SARIF 2.1.0 schema."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import validate_sarif  # noqa: E402
SCHEMA = ROOT / "server" / "testdata" / "sarif-schema-2.1.0.json"

try:
    import jsonschema  # noqa: F401

    HAVE_JSONSCHEMA = True
except ImportError:  # pragma: no cover
    HAVE_JSONSCHEMA = False


def _go_sample(target: Path) -> bool:
    env = dict(os.environ, ARTEX_SARIF_SAMPLE_OUT=str(target))
    proc = subprocess.run(
        ["go", "test", "./report", "-run", "TestWriteSARIFSample", "-count=1"],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=600,
    )
    return proc.returncode == 0 and target.exists()


class ValidateSarif(unittest.TestCase):
    def setUp(self):
        if not HAVE_JSONSCHEMA:
            self.skipTest("jsonschema not installed")
        self.assertTrue(SCHEMA.exists(), "vendored SARIF schema missing")
        header = json.loads(SCHEMA.read_text())["$id"]
        self.assertIn("sarif-schema-2.1.0", header)

    def test_artex_export_validates(self):
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "sample.sarif"
            if not _go_sample(sample):
                self.skipTest("go toolchain unavailable to build the sample")
            proc = subprocess.run(
                ["python3", str(ROOT / "scripts" / "validate_sarif.py"), str(sample)],
                capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            doc = json.loads(sample.read_text())
            self.assertEqual(doc["version"], "2.1.0")
            kinds = {r["kind"] for r in doc["runs"][0]["results"]}
            self.assertIn("fail", kinds)
            self.assertIn("review", kinds)

    def test_rejects_wrong_version_and_bad_document(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.sarif"
            bad.write_text(json.dumps({"version": "2.0.0", "runs": []}))
            self.assertTrue(validate_sarif.validate(bad, SCHEMA))
            bad.write_text(json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {}}}]}))
            errors = validate_sarif.validate(bad, SCHEMA)
            self.assertTrue(errors and any("name" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
