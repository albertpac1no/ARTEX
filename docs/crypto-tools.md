# crypto-tools MCP sidecar (Cerberos port, Phase 3)

`tools/crypto-mcp/server.py` is a small, stdlib-only MCP Streamable-HTTP server
that exposes crypto/web3 analysis binaries to ARTEX agents. It is optional and
ships as an overlay, never as part of the main image.

## Tools

| Tool | Binary | Args source |
|---|---|---|
| `slither` | `slither` | `--no-color --json - <workspace-path>` |
| `aderyn` | `aderyn` | `<workspace-project>` |
| `mythril` | `myth` | `analyze <workspace-path> --solc-json mythril.json` |
| `halmos` | `halmos` | `[--match-test <t>]` in `<workspace-project>` |
| `solana_fender` | `solana-fender` | `<workspace-project>` |
| `cosmwasm_check` | `cosmwasm-check` | `<workspace-project>` |
| `trufflehog` | `trufflehog` | `filesystem --no-update --json <workspace-path>` |
| `gitleaks` | `gitleaks` | `detect --no-banner --source <workspace-path>` |
| `forge_build` | `forge` | `build` in `<workspace-project>` |
| `forge_test` | `forge` | `test -vvvv [--match-test T] [--fork-url U] [--fork-block-number N]` |
| `anvil_fork` | `anvil` | starts an ephemeral local fork on `127.0.0.1:<port>` |

Every tool takes a workspace-relative `path` or `project`. The path is resolved
with symlinks and must stay inside `CRYPTO_MCP_ROOT` (`/workspace`, mounted
read-only from `data/tasks`); traversal (`..`), absolute paths and symlinks that
escape the root are rejected. Commands run with a fixed argv (never a shell),
a per-call timeout (120 s default, 300 s for forge/mythril/halmos), a 256 KB
output cap per stream and a global concurrency cap (4). A missing binary
returns `{"installed": false, ...}` instead of failing the call.

## Enable

```bash
# build + start the sidecar next to the main service (no host port)
docker compose -f docker-compose.crypto.yml up -d --build

# register it once in ARTEX (Settings → MCP or REST)
curl -sX POST http://127.0.0.1:8787/api/mcp -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"name":"crypto-tools","transport":"http","url":"http://crypto-tools:8791/mcp","enabled":true}'
```

Visibility is intended for tasks that carry the `crypto-web3` skill or the
`crypto_tools: true` task flag; the sidecar itself has no host port and joins
only the internal `crypto-internal` bridge plus the compose default network
(so `artex` can reach `http://crypto-tools:8791/mcp`). The container runs as
uid `65532`, rootfs read-only, `cap_drop: ALL`, `no-new-privileges`, 2 GB /
2 CPU / 256 pids.

## Build notes

`Dockerfile.crypto-mcp` pins the base image by digest and installs slither,
foundry (`forge`/`cast`/`anvil`), gitleaks and trufflehog (best effort; missing
analyzers such as aderyn/mythril/halmos report `installed: false`). Configure
versions with `--build-arg FOUNDRY_VERSION=...` etc.

## Tests

```bash
python3 -m unittest tools/crypto-mcp/test_server.py
```

Unit tests use fake binaries in a temporary `PATH` and cover `tools/list`,
initialize/notifications, fixed argv (shell metacharacters stay literal),
path-confinement + symlink escape, timeout, output cap, anvil fork startup and
the HTTP JSON-RPC roundtrip (including 202 for notifications and `/health`).

## chimera-signer sidecar (optional, shadow/mainnet arm)

`tools/crypto-signer/server.py` is the UNIX-socket signer client
`cryptogate.SignerClient` talks to. It holds the raw key on a tmpfs (or reads
it from `CHIMERA_SIGNER_KEY_FILE`), enforces the operator per-tx value cap
(`CHIMERA_SIGNER_MAX_VALUE_WEI`, default `0` = zero-value proofs only) both
client- and server-side, and shells out to a pinned `cast mktx` with a fixed
argv.

```bash
docker compose -f docker-compose.crypto.yml --profile signer up -d --build
# or run directly (tests only, no network):
python3 -m unittest tools/crypto-signer/test_server.py
```

The signer has no host port; mount a shared `signer-run` volume into `artex`
at `/run/chimera-signer` if the worker should call it. Until the task's
`action_policy` sets `allow_onchain_broadcast`, `customer_authorization_signed`
and a `max_tx_value_usd`, the arm stays shadow/read-only.
