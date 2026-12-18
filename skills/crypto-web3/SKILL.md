---
name: crypto-web3
description: "Invoke this skill when the target is a crypto protocol, Web3 dApp, blockchain RPC/API gateway, wallet/auth backend, DEX, bridge, staking/lending pool, NFT marketplace or token project: test JSON-RPC, GraphQL/REST indexers, smart-contract and wallet authentication flaws, signature/domain-separation and replay issues, oracle/price manipulation, frontend key leakage, access control on admin/config endpoints, and business-logic abuse in deposits/withdrawals/rewards."
---

# Crypto / Web3 Protocol Security Testing (authorized engagement)

This skill extends the REST/GraphQL/WebSocket methodology to crypto protocol targets. The standing finding quality gates apply: every finding needs bound request/response (or transaction/signature) evidence and a clear impact statement.

## Boundaries

- Read-only chain calls and small value transfers only when the engagement allows transactions; never move real user funds, never drain pools, never sign transactions on behalf of third-party keys.
- DoS / spam / gas-griefing only within the agreed budget and never on mainnet production without written scope.
- Do not exfiltrate real user PII or private keys; demonstrate exposure with the smallest possible proof.
- Rate-limit RPC polling; public RPC endpoints often throttle.

## Phase 1: surface mapping

- Recognize the stack: EVM chains (chainId, EXPLORER, contract addresses, proxy `0x...` pattern slots `0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc`), Solana (program IDs, RPC `getAccountInfo`, `getProgramAccounts`), Cosmos SDK (`/cosmos/*`, `/auth/*`, gRPC-gateway), TON/TRON/Sui/Aptos equivalents.
- Enumerate the off-chain surface too: dApp frontend JS (contract addresses, RPC URLs, WalletConnect project IDs, infura/alchemy/quicknode keys), REST APIs (`/api/...`), indexer GraphQL endpoints, WebSocket/SSE feeds, admin/metrics endpoints (`/metrics`, `/health`, `/debug`, `/config`, `/.env`, `/actuator`), subdomains (rpc., api., ws., indexer., grpc., testnet., staging.).
- Collect every contract ABI from the explorer (verified source) or bytecode; list entry points, proxies (proxy -> implementation), admin/owner roles, upgrade functions.
- Identify auth flows: SIWE (EIP-4361) nonce/domain/chainId validation, JWT from wallet signature, session cookies, Telegram/Discord bot auth, API keys.

## Phase 2: on-chain / contract logic (static + read-only calls)

- Access control: `onlyOwner`/role checks on setters, initializers not initialized on proxies, publicly callable `initialize`, missing `__gap` safety, unguarded `upgradeTo`/`setImplementation`.
- Token/accounting: arbitrary `mint`, burn/rebase logic, fee-on-transfer accounting mismatch, plugin/hook registration, permit/`ecrecover` `0x0` or signature malleability, permit front-running, `permit2` allowances.
- Signature validation: replay across chains (missing chainId), missing nonce, missing `msg.sender` binding, EIP-712 domain name/version confusion, `ecrecover` returns zero address accepted as valid, `eip1271` contract-wallet validation.
- Price/oracle: spot-price from a single AMM pool (flash-loan manipulable), stale chainlink round, missing sequencer uptime check, decimal/rounding truncation, first-depositor inflation (ERC4626 share price attack), reward calculation per-second errors.
- Callbacks/reentrancy: ERC777/ERC721/ERC1155 hooks, native-ETH receive, read-only reentrancy, cross-function reentrancy.
- Bridge/cross-chain: message verification, replay of proven messages, finality assumptions, validator set thresholds, ERC-20 return value handling.
- Delegatecall/proxy: storage collision, arbitrary delegatecall targets, self-destruct, uninitialized implementation contract (takeover).
- Common read-only probes: `eth_call` to view functions, `eth_getStorageAt` for slots, `eth_getLogs` for admin events, `eth_getTransactionCount`/nonce analysis; for Solana `getAccountInfo`/`getTokenAccountsByOwner`/`simulateTransaction`.

## Phase 3: off-chain API / RPC attack surface

- JSON-RPC endpoints: enumerate enabled namespaces (`rpc_modules`, `web3_clientVersion`, `admin_*`, `debug_*`, `trace_*`, `txpool_*`, `personal_*`, `eth_sendTransaction` on unlocked accounts); check `eth_accounts` exposure; `eth_sign`/`personal_sign` magic values; batch requests to bypass rate limits; check CORS (`Access-Control-Allow-Origin: *`) and auth.
- GraphQL indexer: introspection, aliasing/batch to bypass limits, query depth/complexity, IDOR on user/position/order entities.
- REST: authz on user/portfolio/order/withdrawal endpoints (IDOR/BOLA with second account), JWT flaws, API key scoping, SSRF in webhook/callback URLs, file upload, integer/decimal precision in amount fields, negative amounts, rounding, currency/token confusion (accepting another token as payment), idempotency-key replay on withdrawals/deposits, race conditions with parallel requests.
- Wallet auth: nonce reuse/unbounded nonce store, domain binding, session expiry, logout invalidation, account linking takeover (link wallet/email without proof).
- Frontend leakage: secrets in JS source maps/`.map`, `.env`, `config.json`, hardcoded admin keys, private keys in test fixtures/repos, npm package or GitHub org leaks.

## Phase 4: business logic / economic abuse

- Deposit/withdraw: flash-loan-funded deposits, partial-failure handling, fee bypass, withdrawal rounding, reentrancy at accounting layer.
- Rewards/staking: reward-token inflation, stake/withdraw same-block, lock bypass, boost multipliers, epoch boundary manipulation, referral/airdrop sybil or double-claim.
- Trading/DEX: slippage defaults, swap deadline, route manipulation, fee-on-transfer token accounting, LP share inflation, order cancellation/partial fill flaws.
- Subscriptions/entitlements (crypto apps): paid-tier activation without payment, trial abuse, plan downgrade refund bug, coupon/voucher reuse, webhook signature bypass.

## Phase 4.5: ARTEX crypto tools (use them)

- `crypto_gate_check` — six-gate verifier (G1 pinned PoC, G2 latest rerun, G3 storage drift, G4 eth_callBundle, G5 MEV pressure, G6 gas headroom). Writes `deliverables/arm_readiness.json` and (with `finding_id`) attaches a `gate_report` artifact. Verdicts are supporting evidence only; mainnet-arm authorization comes from the task's `action_policy` and stays shadow-only unless `allow_onchain_broadcast` + `customer_authorization_signed` + `max_tx_value_usd` are all set.
- `replay.sh` — `GET /api/findings/{id}/replay.sh` generates a curl reproduction script from bound traffic (secrets redacted by default, destructive steps omitted).
- `crypto-tools` MCP sidecar (when registered) — `slither`, `aderyn`, `mythril`, `halmos`, `solana_fender`, `cosmwasm_check`, `trufflehog`, `gitleaks`, `forge_build`, `forge_test`, `anvil_fork` with workspace-relative paths; see `docs/crypto-tools.md`.
- `cleanup_manifest` — record created accounts/resources (`action: "record"`) and verify teardown (`action: "verify"`); the manifest is appended to the report.
- `GET /api/report?task=<id>&format=immunefi&funds_at_risk_usd=<n>` — Immunefi v2.3 submission bundle; `defense_brief` tool and `/defense-brief` endpoints give the defender fix per finding.
- Leaked-key sweeps: see the `leaked-key-sweep` skill (read-only validation only).

## Phase 5: evidence & reporting

- Every finding: exact request/response (or tx hash + decoded call + call trace), the attacker capability it needs, the loss/impact, replication steps against a local fork (anvil/foundry or `eth_call` simulation) where possible, and remediation.
- For on-chain findings quote source lines / function signatures and link the explorer address.
- Severity: prioritize direct fund loss / unauthorized mint / takeover as high+; information leaks and hardening as low unless exploitable.

## Reference library

Read the relevant reference before analysis (data ported/condensed from Cerberos, Copyright (C) 2025 Keygraph, Inc., AGPL-3.0-or-later):

- `references/vuln-domains.md` — 18 vulnerability domains (what to check, typical bugs, evidence needed)
- `references/exploit-playbooks.md` — 7 fork-based exploit procedures (shadow-safe, never broadcast by default)
- `references/verifier-gates.md` — six verification gates (G1–G6), false-positive filter, ARTEX evidence mapping
- `references/recon-checklist.md` — passive/source/bytecode/frontend/RPC/leaked-key recon steps
- `references/immunefi-report-template.md` — Immunefi-style writeup template
- `references/remediation.md` — defender guidance (pairs with `GET /api/findings/{id}/defense-brief`)
