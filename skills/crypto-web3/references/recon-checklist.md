# Crypto recon checklist

Condensed from Cerberos Chimera `pre-recon-onchain.txt`, `recon.txt`, recon scripts and
`kb100` (Copyright (C) 2025 Keygraph, Inc., AGPL-3.0-or-later).

1. **Scope & assets** — list in-scope domains, dApp URLs, contract addresses, chain IDs, RPC endpoints, programs (Solana), wallets; confirm scope/constraints/action_policy first.
2. **Passive discovery** — explorer API for verified source/ABI, proxy implementation slots, logs for admin/upgrade events; GitHub org/repos, npm packages, source maps, `.env` exposure, leaked API keys (trufflehog/gitleaks style scans on in-scope public repos).
3. **Bytecode vs source** — compare deployed bytecode hash with compiled source from explorer when available; note unverified contracts.
4. **Frontend** — download JS bundles and source maps; grep for RPC URLs, contract addresses, WalletConnect project IDs, API keys, private keys in fixtures.
5. **RPC surface** — `rpc_modules`, `web3_clientVersion`, `eth_accounts`, `txpool_*`, `debug_*`, `trace_*`, `admin_*`; rate/limit behavior; batch/aliasing.
6. **Auth flows** — SIWE nonce/domain/chainId/session, JWT issuance/expiry/logout, wallet linking, session cookies.
7. **Indexer/API** — GraphQL introspection and entity authz; REST authz on user/portfolio/order/withdraw.
8. **Leaked keys** — enumerate commits/history for test keys; verify only read-only balance/nonce existence unless authorized; record cleanup notes.

Record every observed item in the graph as a fact with verbatim evidence; keep third-party intel labeled as `third_party_intel`.
