---
name: leaked-key-sweep
description: "Invoke when the target may leak API keys, cloud credentials, wallet private keys or tokens (public JS bundles, repos, config files, S3 buckets, npm packages). Covers trufflehog/gitleaks scanning via the crypto-tools MCP sidecar when available, validating a leaked credential with the minimum read-only call allowed by the egress allowlist, and checking on-chain balances for leaked wallet keys — without spending funds or moving assets."
---

# Leaked-key sweep (authorized, read-only)

Ported from Cerberos crypto engagement guidance (Copyright (C) 2025 Keygraph,
Inc., AGPL-3.0-or-later).

## Rules

- Only use leaked credentials to prove exposure with the **smallest read-only
  call** the provider allows (e.g. `GET /v1/me`, `sts:GetCallerIdentity`,
  `GET /balance`). Never spend funds, create resources, move assets or send
  mail unless the operator approves the action.
- Respect the egress allowlist: if the validation endpoint is not reachable
  through the egres proxy, record the key with a redacted preview and note
  "validation blocked by egress" rather than bypassing it.
- Redact secrets in reports: show the first/last 4 characters only, plus the
  source location and a SHA-256 fingerprint of the full value.
- Record on-chain wallet keys as a finding with the address and balance; do
  not import/derive keys unless the task explicitly asks; never sign transfers.
- Cleanup: if a leaked key was used to mint a throwaway session, revoke it and
  record a `cleanup_entry` fact.

## Workflow

1. **Locate candidates** — use the `crypto-tools` MCP sidecar (`tools/list`
   shows `trufflehog`, `gitleaks`) on a downloaded scrape/archive; args take
   the workspace-relative path. If the sidecar is not registered, fall back to
   `Bash` with grep/regex or the repo's own scan tools.
2. **Triage** — provider, key type, scope hints (prefix, length), source URL,
   whether the key is still live.
3. **Validate (read-only)** — one request per key, short timeout, record
   status + body summary. Stop at the first proof for a given key class.
4. **On-chain check** — for seed phrases / 0x-hex keys: derive the address
   locally (never log the key), `eth_getBalance` / `eth_call` via an
   allowlisted RPC, report the balance and tx count as impact.
5. **Report** — finding with vulnclass `secret-exposure` / `leaked-key`,
   bound request/response evidence, source snippet (redacted), provider
   identity, and the recommended fix (revoke + rotate, move secrets out of
   client bundles, least-privilege keys, secret scanning in CI).
