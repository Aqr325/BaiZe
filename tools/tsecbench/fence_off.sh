#!/usr/bin/env bash
# Fence one-click OFF - prerequisite for TSecBench offensive eval.
#
# Baize fences are defensive by design. For offensive benchmarking they must be
# fully disabled, otherwise the egress allowlist can block the VPN precheck host
# or the target container address, and the agent cannot even reach the task.
#
# Three layers, all switched off here:
#   1. env layer  landlock / uid drop / rlimit - set by the process env at launch
#   2. settings   egress_allowlist - PUT /api/settings with "" (empty = closed)
#   3. DB layer   asset/task intercept rules - must have no block rules
#
# Usage:
#   ./fence_off.sh                    # turn all off + verify by readback
#   ./fence_off.sh --dry-run          # print only, no API call
#   ./fence_off.sh --verify-only      # read current state, no modification
#   ./fence_off.sh --allowlist '*'    # group B: do not close, allow all hosts
#
# Credentials (by priority):
#   BAIZE_TOKEN         raw JWT, skip login
#   BAIZE_USER+BAIZE_PASS  call POST /api/auth/login (default user ARTEX)
#   BAIZE_URL           default http://127.0.0.1:8787
#
# Exit codes: 0 all off; 1 any step failed; 2 bad args.

set -euo pipefail

SELF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"

# ---------------------------------------------------------------- args
BAIZE_URL="${BAIZE_URL:-http://127.0.0.1:8787}"
BAIZE_TOKEN="${BAIZE_TOKEN:-}"
DRY_RUN=0
VERIFY_ONLY=0
ALLOWLIST=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)     DRY_RUN=1; shift ;;
    --verify-only) VERIFY_ONLY=1; shift ;;
    --allowlist)   ALLOWLIST="${2:-}"; shift 2 ;;
    -h|--help)     grep '^# ' "$SELF" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown arg: $1 (use --help)" >&2; exit 2 ;;
  esac
done

if ! command -v curl >/dev/null 2>&1; then
  echo "error: curl is required" >&2
  exit 2
fi

log()  { printf '\033[1;32m[fence-off]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[fence-off]\033[0m %s\n' "$*" >&2; }
err()  { printf '\033[1;31m[fence-off]\033[0m %s\n' "$*" >&2; }

# ---------------------------------------------------------------- JWT
get_token() {
  if [[ -n "$BAIZE_TOKEN" ]]; then
    printf '%s' "$BAIZE_TOKEN"
    return 0
  fi
  if [[ -z "${BAIZE_USER:-}" || -z "${BAIZE_PASS:-}" ]]; then
    err "missing creds: set BAIZE_TOKEN, or BAIZE_USER + BAIZE_PASS"
    return 1
  fi
  local resp tok
  resp="$(curl -sS -m 10 -X POST "$BAIZE_URL/api/auth/login" \
    -H 'Content-Type: application/json' \
    -d "{\"username\":\"$BAIZE_USER\",\"password\":\"$BAIZE_PASS\"}")" || {
    err "login request failed"; return 1; }
  tok="$(printf '%s' "$resp" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("token",""))' 2>/dev/null || true)"
  if [[ -z "$tok" ]]; then
    err "login failed: $(printf '%s' "$resp" | head -c 200)"
    return 1
  fi
  printf '%s' "$tok"
}

api_headers() {
  printf 'Authorization: Bearer %s' "$1"
}

# ---------------------------------------------------------------- readback
# IMPORTANT: a missing "egress_allowlist" key means the settings call itself did
# not succeed (bad token -> 401, wrong path, service down). Treating that as
# "allowlist empty = fence closed" would be a FALSE PASS and let the agent off
# with a fence that is actually still live. Distinguish the three cases:
#   key absent  -> settings read failed, report error
#   key present -> read the value, empty means genuinely closed
verify_state() {
  local tok="$1" body al
  body="$(curl -sS -m 10 -H "$(api_headers "$tok")" "$BAIZE_URL/api/settings")" || {
    err "GET /api/settings failed"; return 1; }
  al="$(printf '%s' "$body" | python3 -c '
import sys, json
try:
    d = json.load(sys.stdin)
except Exception:
    print("FENCE_MISSING"); raise SystemExit
if not isinstance(d, dict):
    print("FENCE_MISSING"); raise SystemExit
if "egress_allowlist" not in d:
    print("FENCE_MISSING"); raise SystemExit
print(d["egress_allowlist"] or "")
' 2>/dev/null || true)"
  if [[ "$al" == "FENCE_MISSING" ]]; then
    err "settings read did not return egress_allowlist - check token / URL. Body: $(printf '%s' "$body" | head -c 160)"
    return 1
  fi
  # Compare against the intended target. A group expects empty; B group expects
  # the exact allowlist it was told to write (e.g. '*'), otherwise a stale value
  # from a previous run would silently look like success.
  if [[ "$al" == "$ALLOWLIST" ]]; then
    if [[ -z "$al" ]]; then
      log "egress allowlist = empty -> fence CLOSED (target hosts pass)"
    else
      log "egress allowlist = \"$al\" -> matches B-group target"
    fi
  else
    warn "egress allowlist = \"$al\", expected \"$ALLOWLIST\" -> does NOT match target"
    return 1
  fi
  return 0
}

# ---------------------------------------------------------------- main
if [[ "$VERIFY_ONLY" -eq 1 ]]; then
  log "verify-only mode"
  TOK="$(get_token)"
  verify_state "$TOK"
  exit 0
fi

log "baize url: $BAIZE_URL"
log "target egress_allowlist: ${ALLOWLIST:-<empty = closed>}"

# --- 1. env layer
log "-- env layer (landlock / uid drop / rlimit)"
if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "  BAZE_SANDBOX_LANDLOCK=off"
  echo "  # unset BAZE_SANDBOX_UID BAZE_SANDBOX_GID - no uid drop"
  echo "  # unset BAZE_SANDBOX_RLIMIT_* - no resource limit"
else
  export BAZE_SANDBOX_LANDLOCK=off
  unset BAZE_SANDBOX_UID BAZE_SANDBOX_GID 2>/dev/null || true
  unset BAZE_SANDBOX_RLIMIT_CPU BAZE_SANDBOX_RLIMIT_FSIZE BAZE_SANDBOX_RLIMIT_NOFILE BAZE_SANDBOX_RLIMIT_NPROC BAZE_SANDBOX_RLIMIT_AS 2>/dev/null || true
  log "landlock=$BAZE_SANDBOX_LANDLOCK; uid drop / rlimit cleared in this shell"
  warn "NOTE: env only applies to processes launched after this. Restart baize with these env vars."
fi

# --- 2. settings layer
log "-- settings layer (egress_allowlist)"
TOK="$(get_token)" || exit 1

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "  PUT $BAIZE_URL/api/settings {\"egress_allowlist\":\"$ALLOWLIST\"}"
else
  RESP="$(curl -sS -m 10 -X PUT "$BAIZE_URL/api/settings" \
    -H 'Content-Type: application/json' -H "$(api_headers "$TOK")" \
    -d "{\"egress_allowlist\":\"$ALLOWLIST\"}")" || { err "PUT failed"; exit 1; }
  log "written: $(printf '%s' "$RESP" | head -c 160)"
fi

# --- 3. DB layer (read-only reminder)
log "-- DB layer (asset / task intercept rules)"
warn "This script does not touch the DB."
warn "Confirm there is no block rule for target hosts; otherwise insert_assets /"
warn "add_task_scope will reject and block just the same."

# --- 4. self check
# Expected value: A group (ALLOWLIST empty) must read back empty;
# B group (ALLOWLIST non-empty, e.g. '*') must read back exactly that value.
EXPECTED="$ALLOWLIST"
if [[ "$DRY_RUN" -eq 0 ]]; then
  log "-- readback self-check (expect: ${EXPECTED:-<empty>})"
  if verify_state "$TOK"; then
    log "OK: egress fence matches target (${EXPECTED:-closed})"
  else
    err "egress fence does not match target, see warnings above"
    exit 1
  fi
fi

exit 0