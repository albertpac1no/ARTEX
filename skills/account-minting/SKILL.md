---
name: account-minting
description: "Invoke when a test plan needs one throwaway account on the target (e.g. to verify authenticated flows) and the program rules allow self-registration. Creates at most ONE live account per task, records it for the cleanup manifest, avoids paid orders, and walks through optional Capsolver (captcha) and Mail.tm (disposable inbox) HTTP MCP sidecars when registered. Never mass-registers accounts or bypasses email-verification in ways the program forbids."
---

# Account minting (one live account max)

Ported from Cerberos account-minting guidance
(Copyright (C) 2025 Keygraph, Inc., AGPL-3.0-or-later).

## Rules (hard limits)

1. **Check the program rules first.** Self-registration / creating a test
   account is only allowed when the program permits it. If login/registration
   is out of scope, do not create accounts — use the provided test credentials.
2. **One live account max per task** (unless the operator explicitly says
   otherwise). Reuse it; do not register a second account to work around rate
   limits or bans without asking.
3. **Record the account for cleanup** as soon as it exists — write a fact or
   finding artifact with `kind: "other"`, `filename: "cleanup_manifest.json"`
   containing `{platform, url, email, username, created_at, task_id, notes}`.
   The final report appendix includes this manifest so the client can delete
   the account.
4. **No paid orders / no payment methods** unless the program explicitly
   allows a test purchase. Prefer free tiers and trials. Avoid spending money.
5. **No destructive writes** (no deleting the account, changing other users'
   data, or bulk actions) unless explicitly authorized.
6. **Disposable inbox only** when an email address is needed and the program
   allows third-party inboxes. Do not use personal or client email addresses.
7. Rate-limit politely: one registration attempt, retry manually after a few
   seconds; never mass-register or fuzz the signup endpoint.

## Email verification (optional Mail.tm MCP sidecar)

When the target requires email verification and the server has a `mailtm` HTTP
MCP sidecar registered (env-gated `MAILTM_*` / `CAPSOLVER_API_KEY` in
`/opt/artex/.env`, compose overlay `docker-compose.captcha.yml`):

- The MCP server exposes `mailtm_create_account`, `mailtm_list_messages`,
  `mailtm_get_message` and `capsolver_solve` (if Capsolver is configured).
- Flow: call `mailtm_create_account` → use the returned address for the single
  signup → poll `mailtm_list_messages` (2–3 times, a few seconds apart) → read
  the verification link with `mailtm_get_message` → complete verification.
- If a captcha appears, call `capsolver_solve` with the site key + page URL
  (one solve at a time; do not loop). If the captcha is unsupported or fails,
  report it as a blocked step instead of hammering the endpoint.
- If the sidecars are not registered, check with the operator; do not attempt
  to bypass captchas/verification in ways the program forbids.

## Cleanup manifest

Store the manifest as a task note/fact or finding artifact:

```json
{
  "platform": "example.com",
  "accounts": [
    {"url": "https://example.com", "email": "a1b2c3@inbox.test",
     "username": "artex-test-a1b2", "created_at": "2026-01-01T10:00:00Z",
     "verification": "email link", "notes": "single test account per task"}
  ]
}
```

Never include the account password in reports; keep it in the task workspace
only if it must be reused during the run, and rotate/clean up per program
rules.

## Checklist

- [ ] Program rules allow registration
- [ ] Single account created; signup attempt count noted
- [ ] Cleanup manifest recorded (`kind: "other"`, `cleanup_manifest.json`)
- [ ] No paid order / payment method stored
- [ ] Account credentials not leaked into the report body
