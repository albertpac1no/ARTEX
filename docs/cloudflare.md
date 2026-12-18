# Cloudflare challenge bypass (`cf_fetch`, `cf-curl`, FlareSolverr overlay)

ARTEX can optionally solve Cloudflare interstitial challenges through a
FlareSolverr-compatible sidecar and retry the request once with the solver's
`userAgent` and `cf_clearance` cookie. Everything is **opt-in and off by
default**: without the overlay and without enabling bypass nothing changes.

## Enable

1. Start with the opt-in overlay (same pattern as `docker-compose.jepa.yml`):

   ```sh
   docker compose -f docker-compose.yml -f docker-compose.cf.yml up -d
   ```

   This starts `flaresolverr` (`ghcr.io/flaresolverr/flaresolverr:v3.4.6`
   pinned by index digest, no host port, only the private `cf-internal`
   bridge, noexec `/tmp` tmpfs, `cap_drop: ALL`, `no-new-privileges`, 1 GB /
   256 pids; the rootfs stays writable because FlareSolverr patches its
   bundled chromedriver in place and caches the UA under `/app/.local`) and
   gives the `artex` service
   `ARTEX_CF_SOLVER_URL=http://flaresolverr:8191`.
   The `cf-internal` bridge is **not** `internal:` because the solver must
   reach target sites; never attach `runner-net`, `egress-net`, `capture-net`
   or a task network to it.

2. Check and configure through the API (or the settings UI):

   - `GET /api/settings/cf` → `{enabled, solver_url, solver_configured, user_agent}`
   - `PUT /api/settings/cf` `{enabled, solver_url, user_agent}` — `solver_url`
     must be loopback, a private IP, or an internal/single-label name
     (`flaresolverr`, `*.internal`, `*.local`, `*.docker`,
     `host.docker.internal`); public hostnames must be listed in
     `ARTEX_CF_SOLVER_ALLOW_HOSTS`. Setting `enabled: true` requires a URL.
   - `POST /api/settings/cf/test` → probes the solver `/health` or `/`.

   Env fallbacks: `ARTEX_CF_SOLVER_URL`, `ARTEX_CF_BYPASS_ENABLED`
   (`true`/`1`), `ARTEX_CF_USER_AGENT`.

3. Per task, allow bypass in the typed action policy (opt-in and audited):

   ```sh
   PUT /api/tasks/{id}/action-policy  {"allow_cf_bypass": true}
   ```

   or talk to the `action_policy` tool inside an agent run.

## `cf_fetch` host tool

Inputs: `{url, method? (GET|HEAD|POST|PUT|PATCH), headers?, body?, timeout_seconds? (<=120)}`.

- Runs the rendered URL through the target gate (`intercept.GateRenderedURL`)
  and redirect check, the egress governor (`egress.Current()` — use the `cf`
  noise profile for human-like pacing: 1.5 req/s per host, burst 2, 1 in
  flight per host, 4 global, jitter 0.6, 30 s GET cache, 2 retries on 429/503
  with 3 s+ backoff), and the task recording proxy + CA when capture is on,
  so requests are visible to traffic evidence.
- Plain 2xx → returned as-is, `cf_bypass: false`, no solver call.
- Challenge detection: 403/503/429 with `cf-mitigated: challenge`, or
  `Server: cloudflare` plus body markers (`Just a moment`, `challenge-platform`,
  `cf-chl`, `cf_chl_opt`, ...).
- Challenge + bypass allowed (`allow_cf_bypass` policy OR `enabled` global
  setting) → one solver `POST /v1 {cmd:"request.get", url, maxTimeout:60000}`,
  persist `userAgent` + cookies per host in memory and under
  `data/cf_jars/<host>.json` (0600), retry **once** with pinned UA and
  `Cookie: cf_clearance=...`. If the retry still challenges, the result says
  so and is not retried again.
- Solver failure/timeout → the plain challenge response with a note; the
  per-host solve budget is not consumed.
- Caps: one solve per host per 5 minutes (across tasks) and 10 solves per
  task. Over the cap → plain response with a note.
- Output: `{url, method, status, headers, body (<=512 KiB, truncated flag),
  challenge, cf_bypass, solver_status, solver_user_agent, note, elapsed_ms}`.
  Non-2xx is never proof of a finding by itself.

## `cf-curl` shim

`scripts/cf-curl.sh` is installed as `/usr/local/bin/cf-curl` in the panel and
worker images. It wraps `curl`:

- honours `HTTPS_PROXY`/`HTTP_PROXY`, sends `CF_USER_AGENT`, uses the Netscape
  cookie jar `CF_COOKIE_JAR` (default `/tmp/.cookies/cf_cookies.jar`);
- `CF_BYPASS_ENABLED=true` enables the 403/503 → solver refresh → single retry
  (`ARTEX_CF_SOLVER_URL`/`FLARESOLVERR_URL`, default `http://flaresolverr:8191`);
- `--record-tx <tag>` is stripped before curl; when `ARTEX_TX_LOG` is set it
  appends a TSV line (`time  tag  status  curl_exit  url bytes=N`).

The shell path does not enforce the platform solve caps. Documented in
`skills/cloudflare-bypass/SKILL.md`.

## Tests

`server/cf_fetch_test.go` (httptest target + fake solver): plain passthrough,
challenge solve + single retry with UA/cookie, retry still blocked, solver
down degrades, bypass not allowed, per-host/task caps, scope refusal,
settings validation/API. `egress/current_test.go` asserts the `cf` profile.
