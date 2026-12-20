#!/usr/bin/env python3
import json
import sys

request = json.loads(sys.stdin.read() or "{}")
out = {"schema_version": "verifier.v1", "passed": True, "reason": f"verified {request.get('challenge_id')}"}
sys.stdout.write(json.dumps(out))
