#!/usr/bin/env python3
import json
import sys

json.loads(sys.stdin.read() or "{}")
out = {"schema_version": "verifier.v1", "passed": True, "reason": json.dumps(sys.argv[1:])}
sys.stdout.write(json.dumps(out))
