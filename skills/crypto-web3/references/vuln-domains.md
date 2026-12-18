# Web3 vulnerability domains (analysis checklist)

Condensed from Cerberos Chimera `vuln-*.txt` prompts (Copyright (C) 2025 Keygraph, Inc., AGPL-3.0-or-later).
Read before contract/logic analysis. For each domain: what to check, typical bugs, evidence needed.

1. **Access control** — `onlyOwner`/role modifiers on setters/withdraw/upgrade; uninitialized proxies; public `initialize`; tx.origin auth. Evidence: unauth call trace with state change.
2. **Business logic** — deposit/withdraw/reward accounting, fee/limit bypass, order of operations. Evidence: sequence of calls + invariant broken.
3. **Oracle manipulation** — spot price from single AMM pool, TWAP window, decimals/rounding. Evidence: forked block with attacker manipulation call + profit calc.
4. **Flash loan** — atomic borrow-repay around price/governance/accounting. Evidence: fork PoC showing repayment + profit.
5. **Input validation** — zero address, array length mismatch, unvalidated calldata, decimals. Evidence: call with edge input + effect.
6. **External calls** — unchecked return values, ERC-20 non-standard returns, arbitrary call targets. Evidence: trace showing ignored failure or arbitrary target.
7. **Arithmetic** — rounding direction, precision loss, unchecked overflow (older Solidity), share inflation. Evidence: numeric PoC across fork.
8. **Reentrancy** — ERC777/721/1155 hooks, native receive, read-only reentrancy, cross-function. Evidence: trace showing nested call changing accounting.
9. **Integer over/underflow** — unchecked blocks, casts, downcasts, timestamp math. Evidence: boundary input trace.
10. **Proxy upgrade** — storage collision, unguarded `upgradeTo`, `selfdestruct`, uninitialized implementation. Evidence: takeover call trace on fork.
11. **Bridge config** — message verification, replay, validator threshold, finality assumptions, ERC-20 return handling. Evidence: forged/replayed message accepted.
12. **Oracle freshness** — stale Chainlink round, sequencer uptime, heartbeat. Evidence: stale answer accepted at fork block.
13. **Token economics** — mint/burn, rebase, fee-on-transfer, permit/allowance, reward inflation. Evidence: balance delta trace.
14. **Governance** — proposal threshold, snapshot block, flash-loan voting, timelock bypass, execution. Evidence: fork PoC passing proposal maliciously.
15. **Multisig config** — threshold, owner enumeration, signature malleability, replay, module enable. Evidence: unauthorized execution trace.
16. **L2/ZK config** — sequencer/forced inclusion, L1/L2 message replay, gas accounting, zk verifier edge cases. Evidence: message/gas PoC.
17. **Account abstraction** — EntryPoint validation, `validateUserOp` state, paymaster sponsorship abuse, signature aggregation. Evidence: userOp simulation showing unauthorized transfer.
18. **Frontend integrity** — SRI, CDN compromise, malicious WalletConnect target, extension/RPC switching, leaked keys. Evidence: captured request/JS with secret or redirect.
