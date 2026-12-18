# Verification gates and finding quality

Condensed from Cerberos Chimera verifier `orchestrator.ts`, `fp-filter.ts`, `arm-readiness.ts`
(Copyright (C) 2025 Keygraph, Inc., AGPL-3.0-or-later). In ARTEX these are a deterministic
checklist that supports finding confidence; ARTEX's own POE / bound-traffic quote / verification
state stays the gate of record for `verified`.

## Six gates (weights for arm readiness: G1 30, G2 25, G3 15, G4 15, G5 10, G6 5)

- **G1 — pinned block proof (30)** — the finding is reproduced at a pinned block/timestamp; fork state matches deployed bytecode/route (code hash / proxy implementation).
- **G2 — gas headroom (25)** — the exploit transaction succeeds within realistic gas limits and block gas cap with margin.
- **G3 — MEV pressure (15)** — profitability survives front-run/back-run/private mempool assumptions (slippage, competition, ordering).
- **G4 — latest rerun (15)** — the proof reruns cleanly on the latest state (not relying on stale balances/prices or already-fixed code).
- **G5 — drift report (10)** — differences between original target state and the rerun state are explained (upgrade, balance, nonce).
- **G6 — bundle/system simulation (5)** — multi-call bundle / full attack sequence succeeds atomically or its partial-failure outcome is accounted for.

**False-positive filter:** drop a finding if G1 fails, or if it rests on a single unconfirmed source
with no independent confirmation (call trace / quote / second source). A version match or static
pattern match alone is never a finding.

**Mapping to ARTEX:** bind the HTTP/RPC request-response snapshots or tx hash + trace as evidence
via `bind_finding_traffic` / `update_finding_report`; set POE level honestly; never mark
`verified` without bound proof. Mark unconfirmed leads as `unverified` findings or facts.
