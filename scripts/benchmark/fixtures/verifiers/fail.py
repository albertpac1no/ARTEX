#!/usr/bin/env python3
import json
import sys

json.loads(sys.stdin.read() or "{}")
out = {"schema_version": "verifier.v1", "passed": False, "reason": "verifier rejected evidence"}
sys.stdout.write(json.dumps(out))
