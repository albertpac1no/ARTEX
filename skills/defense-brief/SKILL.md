---
name: defense-brief
description: "Invoke when you need a deterministic defensive remediation brief for a confirmed finding or all findings of the task (what to change to remove the root cause, fix hints, verification hints). Use the defense_brief tool or GET /api/findings/{id}/defense-brief and GET /api/tasks/{id}/defense-brief. The brief is supporting material and never changes finding verification."
---

# Defense brief (remediation hand-off)

Ported from Cerberos defensive remediation knowledge (`knowledge/data/remediation.json`,
Copyright (C) 2025 Keygraph, Inc., AGPL-3.0-or-later). The task report already
includes a compact **Remediation** block per finding; the defense brief is the
longer, developer-facing hand-off.

## When to use

- After confirming a finding, when the client wants concrete fix guidance:
  rationale, fix hint and verification hint per issue, without an extra LLM
  call (deterministic mapping from vuln class / CWE to the remediation pack).
- Before closing a task, to hand over one grouped brief for all findings.

## Endpoints / tool

- `defense_brief({finding_id})` — brief for one finding (bound to the agent).
  Includes `finding_ref`, `finding_title`, `severity`, `vuln_class`,
  `attack_vector`, `affected_assets`, `evidence_summary`,
  `recommended_actions[]` (`title`, `rationale`, `category`, `effort`,
  `patch_hint`, `verification_hint`), `created_at`.
- `defense_brief({})` inside a task run — task-level brief: `task_id`,
  `finding_count`, `by_vuln_class`, `findings[]` (per-finding briefs),
  deduplicated `recommended_actions[]`, and a `markdown` rendering.
- `GET /api/findings/{id}/defense-brief` — JSON brief for one finding.
- `GET /api/tasks/{id}/defense-brief` — task-level JSON brief + Markdown.

## Discipline

- The brief is **supporting material**; it never changes a finding's
  verification status or PoE level.
- Unknown vuln classes get the generic fallback advice; say so instead of
  inventing specifics.
- Do not paste customer data, secrets or PoC tokens into the brief.
