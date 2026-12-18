# Origin IP discovery (`origin_discover`)

Ported from Cerberos `apps/worker/src/services/origin-discovery.ts` and
`kb100` (Copyright (C) 2025 Keygraph, Inc., AGPL-3.0-or-later, see
`knowledge/licenses/CERBEROS-NOTICE.txt`).

When a target sits behind Cloudflare (or another reverse proxy/CDN), the
publicly resolved IP belongs to the CDN, not the application. `origin_discover`
looks for candidate origin IPs through passive sources, validates them against
the public apex fingerprint and records the result — it **never** changes the
task scope.

## Tool: `origin_discover`

Arguments:

| field | type | meaning |
|---|---|---|
| `apex` | string (required) | Apex domain in the task scope, e.g. `example.com`. Schemes/trailing dots/`*.` are normalized. |
| `validate` | bool (default `true`) | Run the fingerprint validation pass. `false` returns passive candidates only. |

Preconditions (checked before anything is queried or probed):

1. The tool is called inside a task run (`RunInfo.TaskID > 0`).
2. `apex` matches a declared `root_domain` (or exact `subdomain`) task scope row
   of the task (or its source tasks). Add it first with `add_task_scope`.
3. The task action policy has `allow_origin_probe: true`
   (`PUT /api/tasks/{id}/action-policy`, or the `action_policy` tool).
4. When the target gate is on, `https://<apex>/` passes the gate (normal
   approval flow). The validation probe connects directly to candidate IPs —
   that is the authorized origin probe covered by the policy flag.

## Passive sources

All passive-source requests go through the egress governor (noise-profile
pacing), with a 10 s per-request timeout and a 4 MiB body cap.

| source | endpoint | notes |
|---|---|---|
| `crt.sh` | `https://crt.sh/?q=%.<apex>&output=json` | CT hosts → DNS A lookups |
| `certspotter` | `https://api.certspotter.com/v1/issuances?domain=<apex>&include_subdomains=true&expand=dns_names` | CT mirror |
| `hackertarget` | `https://api.hackertarget.com/dnsquery/?q=<apex>` | DNS lookup/history (`host,ip`) |
| `viewdns` | `https://viewdns.info/iphistory/?domain=<apex>` | passive DNS history (HTML table) |
| `securitytrails` | `https://api.securitytrails.com/v1/history/<apex>/dns/a` | only when `SECURITYTRAILS_API_KEY` env is set (`APIKEY` header) |
| `shodan` | `https://api.shodan.io/dns/domain/<apex>?key=...` | only when `SHODAN_API_KEY` env is set |
| `censys` | `https://search.censys.io/api/v2/hosts/search?q=...` | only when `CENSYS_API_ID` + `CENSYS_API_SECRET` env are set (Basic auth) |

Keyed sources run only when their environment variables are configured on the
server (`/opt/artex/.env`, 0600, never committed). They are generic env vars
already read by this feature only — no UI setting.

Filtering and limits:

- Only public, non-Cloudflare **IPv4** candidates are kept. RFC1918,
  loopback, link-local, CGNAT, multicast, documentation and other reserved
  ranges are dropped, as are Cloudflare ranges (they are CDN IPs, not origins).
- Hosts per CT source are capped at 50; candidates are deduplicated by IP and
  capped at **20** (`truncated: true` when more were dropped).
- Source failures are reported per source in `errors` and do not fail the call.

## Validation pass

- Builds the public apex baseline: `GET https://<apex>/` through the egress
  governor (2xx–4xx accepted as a baseline; 5xx/network error means "no
  baseline").
- For each candidate: one `GET https://<apex>/` where URL and TLS SNI/Host are
  the apex but the dial goes to the candidate IP (TLS ≥1.2, redirects limited
  to 3, 10 s timeout, 4 MiB cap).
- `confirmed` = status 2xx/3xx AND (`<title>` matches the public baseline OR
  body length is within 10% of the baseline). The note explains match/mismatch.
- One GET per candidate (≤ 20 total). No brute force, no vhost sweep.

## Output

```json
{
  "apex": "example.com",
  "candidates": [{"ip": "203.0.113.10", "source": "viewdns", "via": "www.example.com", "confirmed": true, "validation_note": "fingerprint match: ...", "status": 200, "content_length_delta": 0, "title_match": true}],
  "confirmed_ips": ["203.0.113.10"],
  "errors": [],
  "truncated": false,
  "deliverable_md": "# Origin IP Discovery ...",
  "scope_changed": false,
  "promotion": "No scope changes were made. ...",
  "recorded_as_fact": true,
  "fact_id": 123
}
```

The result is also recorded as an `origin_candidates` fact node
(`origin: origin_discover`) in the task's exploration graph.

## Promotion (explicit, never automatic)

`origin_discover` never mutates scope. Promote only confirmed IPs yourself:

```json
// add_task_scope tool: {"kind":"ip","value":"203.0.113.10","reason":"confirmed origin IP (origin_discover)"}
// or operator API: POST /api/tasks/{id}/scope
```

After promotion, probe the origin with `Host: <apex>` (for example inside the
sandbox `curl --resolve <apex>:443:<ip> https://<apex>/`). Unconfirmed
candidates may still be origins behind another vhost (`admin.`, `dev.`,
`staging.`), but keep them out of scope until confirmed/authorized.

## Skill & tests

- Skill: `skills/origin-discovery/SKILL.md` (seeded into the skill library).
- Tests: `server/origin_discover_test.go` — parser fixtures for every source,
  fingerprint comparison, public/Cloudflare candidate filters and cap,
  preconditions (scope, action policy, target gate), no scope mutation, fact
  recording, `validate=false`.
