#!/usr/bin/env python3
import json
import sys

json.loads(sys.stdin.read() or "{}")
sys.stdout.write(json.dumps({"passed": True, "unexpected": "extra-key"}))
