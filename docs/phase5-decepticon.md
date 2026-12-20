# Phase 5 — Decepticon-inspired hardening

Phase 5 ports five ideas from [Decepticon](https://github.com/BitterSecurity/Decepticon)
(Apache-2.0) into ARTEX. Everything is additive and can be rolled back: the
migrations only add columns, tables, a check-value and one builtin agent, and no
existing operator prompt, trigger or binding is rewritten.

| Area | What changed | Rollback |
|---|---|---|
| Skills | Curated `skills/dc-*` pack with `metadata.artex`; server-side role gate; summary-only search | Delete the `dc-*` directories; skills without metadata behave as before |
| Verification | Built-in `verifier` agent, structured assessments, CVSS 3.1, SARIF export | Disable the verifier trigger: the reporter's `report_finding` trigger resumes |
| RoE time windows | `authorized_windows` / `blackout_windows`, auto-pause and auto-resume | Remove the windows from the policy |
| Prompt injection | RE2 detector, special-token defanging, audit table | Ignore the table; detection never blocks a tool call |
| Plan DAG | `requires` edges, blocked codes, plan revision, fact revocation | Existing intents carry no dependencies and are unaffected |

## Skills

`skills/dc-*/SKILL.md` carry a `metadata.artex` block:

```yaml
metadata:
  artex:
    agents: [verifier]      # gate: agent key or role; absent = unrestricted
    roles: [verification]   # descriptive category
    phases: [verify]
    risk: medium
    source: <upstream path>
    license: Apache-2.0
```

A skill is offered to an agent only when it is **both** visible to that agent
(the existing per-agent visibility) **and** allowed by `agents`. Existing skills
have no block and are unchanged. A refused `Skill` call returns an error and
writes a `skill_usage` row with `allowed=false` and a `denied_reason`
(`role_not_allowed` or `not_visible`).

- `search_skills` (agent tool) and `GET /api/skills/search?q=&role=&agent=` return
  name, description and gate metadata only, never the skill body.
- `scripts/check_skill_provenance.py skills` validates the manifest
  (`skills/decepticon-provenance.yaml`); see `THIRD_PARTY_NOTICES.md`.

## Verification

1. `report_finding` wakes the **verifier** (builtin agent, key `verifier`) instead
   of the reporter.
2. The verifier reads recorded evidence only (its tool allowlist is enforced in
   code, `agent/finding_workflow.go`) and calls `submit_verification_assessment`
   with the seven-question answers, counterevidence, confidence, CVSS 3.1 vector,
   positive and negative control traffic, and the outcome
   `confirmed | refuted | inconclusive | blocked`.
3. The server applies the existing mechanical check independently: `confirmed`
   needs POE ≥ 3 and a verbatim quote in a bound proof response. A claim that
   fails it is stored as `inconclusive`; the check never refutes a claim.
4. A confirmed assessment wakes the **reporter**, once per
   `(finding_id, evidence_version)` (`finding_report_requests`). The reporter
   cannot call `report_finding` or `submit_verification_assessment`, and its
   report write no longer overrides an existing assessment.

Endpoints:

- `GET  /api/findings/{id}/assessments`
- `POST /api/findings/{id}/verifier` — re-run the verifier on the current evidence
- `GET  /api/report?task=<id>&format=sarif` — SARIF 2.1.0, `application/sarif+json`

SARIF rules: the same triage filter as the Markdown report; a verified finding is
`kind: fail`, anything else `kind: review`; `partialFingerprints["artexFinding/v1"]`
is stable across runs; evidence is metadata only (ids, versions, counts, CVSS).
The export is validated against the official schema in
`scripts/test_validate_sarif.py`.

## RoE time windows

`PUT /api/tasks/{id}/action-policy` accepts two optional lists of half-open
`[start, end)` RFC3339 windows with an explicit offset:

```json
{"authorized_windows":[{"start":"2026-12-21T09:00:00+02:00","end":"2026-12-21T17:00:00+02:00"}],
 "blackout_windows":[{"start":"2026-12-24T00:00:00Z","end":"2026-12-27T00:00:00Z"}]}
```

- Empty `authorized_windows` means unrestricted; a blackout always wins.
- Invalid windows are rejected (`invalid_policy`) — validation fails closed.
- Outside a window the scheduler pauses the task (`pause_cause=roe_time_window`)
  and resumes it at the next boundary. An operator pause is never auto-resumed.
- Target-facing tool calls are refused with `window_closed` and the next allowed
  time; internal graph and evidence tools stay available.
- A manual resume outside the window returns `409 {"code":"outside_authorized_window", "next_allowed_at": …}`.

Endpoints: `GET /api/tasks/{id}/action-policy` now includes `window_state`;
`GET /api/tasks/{id}/schedule-events` lists `auto_paused`, `auto_resumed` and
`policy_updated` events.

## Prompt-injection tagging

Every tool result and every derived data-envelope field is scanned with fixed
RE2 patterns in eight categories (`instruction_override`, `role_hijack`,
`tool_call_hijack`, `exfil_markdown`, `system_prompt_leak`, `store_injection`,
`shell_injection_hint`, `invisible_text`). A hit appends a code-owned warning to
the result (it never echoes the payload), defanges model control tokens, and
writes a `prompt_injection_events` row holding the risk, the categories, the
SHA-256 of the raw text and excerpts capped at 120 runes. Raw traffic stays in
the captured evidence. The detector is signature-based and advisory: it raises
the cost of a naive injection and records it; it does not prove absence and
never blocks a call.

Endpoint: `GET /api/tasks/{id}/injection-events`.

## Plan DAG

`add_intent` accepts `required_fact_ids`, `depends_on_intent_ids` and
`expected_plan_revision`:

- An intent whose required fact is not confirmed is created `blocked` with
  `blocked_code=dependency_unconfirmed` and reopened when the fact is confirmed.
- Dependencies are `requires` edges; cycles and chains deeper than 16 are refused.
- `expected_plan_revision` (from `GET /api/exploration/graph`) refuses a stale
  batch with `plan_revision_conflict`.
- `POST /api/tasks/{id}/facts/{fact_id}/revoke` dismisses a fact, blocks every
  intent that transitively requires it (`dependency_revoked`), stops their
  running workers, and leaves operator blocks untouched.

## Benchmark layer

`scripts/benchmark/` provides providers for XBOW, Cybench, CyberGym,
ExploitBench, MHBench and Buttercup under one runner:

```
python3 scripts/benchmark/runner.py --provider xbow --dataset-root <dir> --limit 20
```

XBOW prompts are description-only by default; `--include-tags` switches to
hinted tags and is recorded in the provenance. Results report exact
`passed/attempted` with a subset/full label. Cost is `null` with
`cost_incomplete=true` unless every model profile has prices.

## Migrations

`0048_skill_role_gating` … `0052_plan_dag_hardening`. `db/schema.sql` carries the
same structures for fresh installations.
