# Immunefi-style finding writeup template

Adapted from Cerberos `chimera/report/immunefi-formatter.ts` (Copyright (C) 2025 Keygraph, Inc., AGPL-3.0-or-later).

```
## <Title — root cause + impact in one line>

**Severity:** Critical / High / Medium / Low / Informational
**Assets in scope:** <contract/domain/API>
**Chain / block:** <chain, block number for proof>
**PoE level (ARTEX):** L0–L4, verification state

### Summary
<1–3 sentences: what is vulnerable, who can trigger it, what happens>

### Vulnerability detail
<function/endpoint, source lines or request handler, precondition, why the check is missing/wrong>

### Impact
<direct fund loss / unauthorized mint / takeover / data breach — quantify with amounts and units>

### Proof of concept
<pinned block; exact calls/calldata or HTTP request/response with verbatim quotes;
before/after balances or state; trace excerpts; reproducible Foundry test or curl script>

### Recommendation
<deterministic remediation: root-cause fix, code/config/SDK patch hint, verification re-test>

### References / artifacts
<traffic snapshot ids, finding id, attachment hashes, playbook CVE ids>
```

Rules: quote only verbatim captured evidence; never fabricate traffic ids/quotes; redact secrets;
state assumptions and limitations (fork vs mainnet, stale state, drift).
