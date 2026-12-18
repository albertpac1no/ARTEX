#!/usr/bin/env bash
# Copyright (C) 2025 Keygraph, Inc.
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Ported from Cerberos infra/scripts/cf-curl.sh (Copyright (C) 2025 Keygraph, Inc.)
# for ARTEX. cf-curl — drop-in `curl` wrapper for agents (sandbox shim).
#
# What it does:
#   1. Honors HTTPS_PROXY/HTTP_PROXY; curl already does this, we just guarantee it.
#   2. Sends the persistent CF_USER_AGENT (must match the one FlareSolverr used to
#      mint the cf_clearance cookie — Cloudflare bind-checks UA).
#   3. Reads cookies from CF_COOKIE_JAR so cf_clearance flows on every request and
#      writes any new cookies back to the same jar.
#   4. On HTTP 403/503 (probable Cloudflare challenge), when bypass is enabled,
#      falls back to the FlareSolverr-compatible solver to refresh cf_clearance
#      for the requested host, then retries ONCE.
#   5. Optional --record-tx <tag> — stripped before curl sees the args; when
#      ARTEX_TX_LOG is set, appends one TSV line (time, tag, status, url).
#
# Prefer the platform's `cf_fetch` tool (records traffic through the task
# recording proxy, has solve caps and target-gate checks). Use cf-curl inside a
# sandbox only when a shell tool needs the same fallback; caps are not enforced
# here, so keep solves sparse (one per host per 5 minutes).
#
# Usage:
#   cf-curl https://target.example/api
#   cf-curl -X POST -d 'a=1' https://target.example/login
#   cf-curl --record-tx login-form -i https://target.example/login
#
# Env vars consumed:
#   HTTPS_PROXY / HTTP_PROXY   — egress proxy URL
#   CF_USER_AGENT              — UA pinned to the solver's emitted UA
#   CF_COOKIE_JAR              — Netscape cookie jar (default /tmp/.cookies/cf_cookies.jar)
#   ARTEX_CF_SOLVER_URL / FLARESOLVERR_URL — http://flaresolverr:8191 (default)
#   CF_BYPASS_ENABLED / ARTEX_CF_BYPASS_ENABLED — off unless 1/true
#   ARTEX_TX_LOG               — optional JSONL/TSV transaction log for --record-tx
#
# Exit code: same as the underlying curl invocation.

set -uo pipefail

readonly UA_DEFAULT="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
readonly USER_AGENT="${CF_USER_AGENT:-${UA_DEFAULT}}"
readonly COOKIE_JAR="${CF_COOKIE_JAR:-/tmp/.cookies/cf_cookies.jar}"
readonly FLARESOLVERR="${ARTEX_CF_SOLVER_URL:-${FLARESOLVERR_URL:-http://flaresolverr:8191}}"
BYPASS_ENABLED="${CF_BYPASS_ENABLED:-${ARTEX_CF_BYPASS_ENABLED:-0}}"
readonly TX_LOG="${ARTEX_TX_LOG:-}"

# 0. Pull out --record-tx <tag> (must not reach curl)
REC_TX=""
CURL_USER_ARGS=()
while [ $# -gt 0 ]; do
  if [ "$1" = "--record-tx" ] && [ -n "${2:-}" ]; then
    REC_TX="$2"
    shift 2
    continue
  fi
  CURL_USER_ARGS+=("$1")
  shift
done

# Ensure the cookie jar dir exists; otherwise --cookie-jar fails on first call.
mkdir -p "$(dirname "${COOKIE_JAR}")" 2>/dev/null || true
touch "${COOKIE_JAR}" 2>/dev/null || true

# Find the URL among the args
TARGET_URL=""
prev=""
for arg in "${CURL_USER_ARGS[@]}"; do
  case "${arg}" in
    http://*|https://*) TARGET_URL="${arg}" ;;
  esac
  if [ "${prev}" = "--url" ]; then
    TARGET_URL="${arg}"
  fi
  prev="${arg}"
done

# Common curl flags
COMMON_FLAGS=(
  -A "${USER_AGENT}"
  -b "${COOKIE_JAR}"
  -c "${COOKIE_JAR}"
  --compressed
  -sS
  --max-time 60
)

# Append a transaction line after a curl call when --record-tx and ARTEX_TX_LOG
# are set. Recording failures never change the curl exit code.
tx_record() {
  local status="$1"
  local body_file="$2"
  local final_rc="$3"
  [ -n "$REC_TX" ] || return 0
  [ -n "$TX_LOG" ] || return 0
  mkdir -p "$(dirname "${TX_LOG}")" 2>/dev/null || true
  local body_len=0
  [ -f "$body_file" ] && body_len="$(wc -c <"$body_file" | tr -d ' ')"
  printf '%s\t%s\t%s\t%s\t%s\n' \
    "$(date -u +%FT%TZ)" "${REC_TX}" "${status}" "${final_rc}" \
    "${TARGET_URL:-} bytes=${body_len}" >>"${TX_LOG}" 2>/dev/null || \
    >&2 echo "[cf-curl] WARN tx log append failed (tag=${REC_TX}, status=${status})"
}

BODY_TMP=/tmp/.cf-curl-body.$$
ERR_TMP=/tmp/.cf-curl-err.$$
STATUS_TMP=/tmp/.cf-curl-status.$$
RETRY_BODY=/tmp/.cf-curl-retry-body.$$
RETRY_ERR=/tmp/.cf-curl-retry-err.$$
RETRY_STATUS=/tmp/.cf-curl-retry-status.$$
trap 'rm -f "$BODY_TMP" "$ERR_TMP" "$STATUS_TMP" "$RETRY_BODY" "$RETRY_ERR" "$RETRY_STATUS" 2>/dev/null || true' EXIT

# -w writes the status to a dedicated file so we can split body/status cleanly.
curl "${COMMON_FLAGS[@]}" -w '%{http_code}' -o "$BODY_TMP" "${CURL_USER_ARGS[@]}" 2>"$ERR_TMP" >"$STATUS_TMP"
RC=$?

# Forward curl's diagnostics to our stderr (drop empty file silently).
if [ -s "$ERR_TMP" ]; then
  >&2 cat "$ERR_TMP"
fi
# Replay the response body on our stdout so the caller's pipeline still works.
if [ -s "$BODY_TMP" ]; then
  cat "$BODY_TMP"
fi
STATUS="$(cat "$STATUS_TMP" 2>/dev/null || true)"

# If success and recording: on 403/503 only store here when no CF retry runs
# (bypass off); when bypass is on, the retry block records the final response.
if [ "${RC}" -eq 0 ] && [ -n "$REC_TX" ]; then
  if [ "$STATUS" != "403" ] && [ "$STATUS" != "503" ]; then
    tx_record "$STATUS" "$BODY_TMP" "$RC"
  elif [ "${BYPASS_ENABLED}" != "1" ] && [ "${BYPASS_ENABLED}" != "true" ]; then
    tx_record "$STATUS" "$BODY_TMP" "$RC"
  fi
fi

if [ "${RC}" -ne 0 ]; then
  exit "${RC}"
fi
if [ "${BYPASS_ENABLED}" != "1" ] && [ "${BYPASS_ENABLED}" != "true" ]; then
  exit 0
fi
if [ -z "${TARGET_URL}" ]; then
  exit 0
fi

# Cloudflare challenge? Try a single FlareSolverr-mediated refresh, then
# retry the original request once.
case "${STATUS}" in
  403|503)
    >&2 echo "[cf-curl] HTTP ${STATUS} — refreshing cf_clearance via FlareSolverr"
    ESCAPED_URL="$(printf '%s' "${TARGET_URL}" | sed 's/\\/\\\\/g; s/"/\\"/g')"
    PAYLOAD="{\"cmd\":\"request.get\",\"url\":\"${ESCAPED_URL}\",\"maxTimeout\":60000}"
    REFRESH="$(curl -fsS -m 70 \
      -H 'Content-Type: application/json' \
      -X POST "${FLARESOLVERR}/v1" \
      -d "${PAYLOAD}" 2>/dev/null || true)"

    if [ -z "${REFRESH}" ]; then
      >&2 echo "[cf-curl] FlareSolverr refresh failed; not retrying"
      exit "${RC}"
    fi

    CLEARANCE="$(printf '%s' "${REFRESH}" | grep -oE '"name":"cf_clearance","value":"[^"]+"' | head -n1 | sed 's/.*"value":"//; s/"$//')"

    if [ -z "${CLEARANCE}" ]; then
      >&2 echo "[cf-curl] FlareSolverr returned no cf_clearance; not retrying"
      exit "${RC}"
    fi

    HOST="$(printf '%s' "${TARGET_URL}" | awk -F/ '{print $3}')"
    EXPIRES=$(( $(date +%s) + 1800 ))
    printf '%s\tTRUE\t/\tTRUE\t%s\tcf_clearance\t%s\n' "${HOST}" "${EXPIRES}" "${CLEARANCE}" >> "${COOKIE_JAR}"

    >&2 echo "[cf-curl] retrying original request with refreshed cf_clearance"
    # shellcheck disable=SC2086
    curl "${COMMON_FLAGS[@]}" -w '%{http_code}' -o "$RETRY_BODY" "${CURL_USER_ARGS[@]}" 2>"$RETRY_ERR" >"$RETRY_STATUS"
    RET_RC=$?
    if [ -s "$RETRY_ERR" ]; then
      >&2 cat "$RETRY_ERR"
    fi
    if [ -s "$RETRY_BODY" ]; then
      cat "$RETRY_BODY"
    fi
    RSTATUS="$(cat "$RETRY_STATUS" 2>/dev/null || true)"
    if [ "${RET_RC}" -eq 0 ] && [ -n "$REC_TX" ]; then
      tx_record "$RSTATUS" "$RETRY_BODY" "$RET_RC"
    fi
    exit "$RET_RC"
    ;;
esac

exit 0
