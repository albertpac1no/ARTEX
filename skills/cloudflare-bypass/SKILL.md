---
name: cloudflare-bypass
description: "Invoke when a target sits behind Cloudflare and responses come back as 403/503 challenges (cf-mitigated: challenge, 'Just a moment...', challenge-platform). Use the cf_fetch tool first; it handles the solver once (UA + cf_clearance cookie jar), retries once, and records traffic. Use cf-curl only inside a shell when a CLI tool needs the same fallback. Everything is opt-in via the task action policy allow_cf_bypass or the global cf_bypass_enabled setting."
---

# Cloudflare challenge bypass (solver-assisted, opt-in)

Ported from Cerberos (Copyright (C) 2025 Keygraph, Inc., AGPL-3.0-or-later).
Full operator documentation lives in `docs/cloudflare.md`.

## Tool first: `cf_fetch`

`cf_fetch` (`url`, optional `method` GET|HEAD|POST|PUT|PATCH, `headers`, `body`,
`timeout_seconds` up to 120) is the preferred path:

* Plain requests run through the task **target gate**, the **egress governor**
  (noise profile pacing, e.g. the `cf` profile: 1.5 req/s, 1 in flight per host,
  jitter, 30 s cache) and the **recording proxy** when capture is on — so the
  exchange lands in the traffic store and can back quotes / receipts.
* A normal 2xx is returned as-is with **no solver call** (`cf_bypass: false`).
* On a challenge (403/503 + `cf-mitigated: challenge`, or `Server: cloudflare`
  with challenge body markers), if bypass is allowed, the platform calls the
  configured FlareSolverr-compatible solver once, persists the solver `userAgent`
  and `cf_clearance` cookie per host, and retries the original request **once**.
  The reply reports `cf_bypass`, `solver_status`, `solver_user_agent` and a note.
* If the solver is down or returns nothing usable, the plain challenge response
  is returned with a note — never an error loop.
* Caps: **one solve per host per 5 minutes**, **at most 10 solves per task**.
  When a cap is hit the plain response comes back with a note; wait or reuse
  the persisted jar (the next `cf_fetch` to the same host already sends it).

When `cf_fetch` returns a challenge with "bypass not allowed": set the task
policy (`PUT /api/tasks/{id}/action-policy` with `"allow_cf_bypass": true`, or
the `action_policy` tool) only if the program's rules permit automated
challenge solving, otherwise solve the challenge manually in the browser and
keep the finding notes factual.

## Shell path: `cf-curl`

`cf-curl` is a drop-in `curl` wrapper installed in the panel and worker images.
Use it inside Bash when a CLI (`ffuf`, `httpx -mr`, a PoC script) needs the same
fallback:

```bash
cf-curl https://target.example/api
cf-curl -X POST -d 'a=1' https://target.example/login
cf-curl --record-tx login-form -i https://target.example/login
```

* Honours `HTTPS_PROXY`/`HTTP_PROXY`, sends `CF_USER_AGENT`, reads/writes the
  Netscape cookie jar at `CF_COOKIE_JAR` (default `/tmp/.cookies/cf_cookies.jar`).
* `CF_BYPASS_ENABLED=true` (+ `ARTEX_CF_SOLVER_URL`, default
  `http://flaresolverr:8191`) enables the 403/503 → solver refresh → single
  retry behaviour. Off by default: plain curl.
* `--record-tx <tag>` is stripped before curl; with `ARTEX_TX_LOG` set it
  appends a TSV line (time, tag, status, curl exit, url+bytes).
* No platform solve caps apply on this path — keep solves sparse too.

## Discipline

1. Prefer `cf_fetch` so traffic capture and target-gate checks apply; quote
   only responses you actually received.
2. A `cf_bypass: true` 200 is not proof of a vulnerability by itself; bind the
   proof traffic and quote from what the bypassed page actually returned.
3. Do not hammer the solver: respect the 5-minute per-host interval, and if a
   host keeps challenging after one retry, stop and report it as a blocker.
4. The solver is attached only to the internal `cf-internal` compose network;
   it is not exposed on a host port.
