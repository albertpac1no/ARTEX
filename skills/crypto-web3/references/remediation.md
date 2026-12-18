# Defender guidance (crypto)

Adapted from Cerberos `chimera/report/defender.ts` and `services/defense-brief.ts`
(Copyright (C) 2025 Keygraph, Inc., AGPL-3.0-or-later).

The deterministic `GET /api/findings/{id}/defense-brief` gives code/config/infra recommendations
per finding; use this guidance to refine them for a specific codebase:

- **Prefer root-cause changes**: missing access check → enforce at the function/route; unchecked external call → use SafeERC20 / check return data; oracle spot price → TWAP + chainlink + freshness; uninitialized proxy → call `initialize` in the deployment script and assert in tests; reentrancy → CEI + `nonReentrant`.
- **Add a regression test** that replays the original PoC payload on the pinned fork and asserts the attack now fails.
- **Deployment/config hygiene**: least-privilege roles, multisig + timelock for upgrades, sequencer uptime feed, slippage/deadline bounds, rate limits on RPC/API.
- **Process**: rotate leaked keys, add secret scanning to CI, remove source maps with secrets from production.
- Never suggest disabling security controls (HTTPS, CSP, auth) as a "fix".
