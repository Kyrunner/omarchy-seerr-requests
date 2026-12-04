#!/usr/bin/env bash
# Seerr pending-request queue -> one compact JSON line on stdout.
#
# The ONLY thing in this plugin that talks to Seerr. Kept as a script, not QML,
# so it can be run and diffed over SSH — the widget itself can only be checked by
# eye on the owner's screen.
#
#   backend.sh                    poll; print state, update seen-set, no toasts
#   backend.sh --notify           same, and notify-send anything newly pending
#   backend.sh approve <id> <endpoint> <origin_id> <request_hash>  approve one request
#   backend.sh decline <id> <endpoint> <origin_id> <request_hash>  decline one request
#
#   {"ok":true,"pending":2,"requests":[{...}],"endpoint":"lan","origin_id":"..."}
#   {"ok":false,"error":"not configured","pending":0,"requests":[]}   and a non-zero exit
#
# Config: ~/.config/omarchy-seerr/config.json
#   {"url":"https://seerr.lan.example.com","api_key":"...","web_base":"https://seerr.example.com",
#    "public_url":"https://seerr.example.com"}
set -uo pipefail

CFG="${OMARCHY_SEERR_CONFIG:-$HOME/.config/omarchy-seerr/config.json}"
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

fail() { printf '{"ok":false,"error":"%s","pending":0,"requests":[]}\n' "$1"; exit 1; }

[ -e "$CFG" ] || fail "not configured"
[ -f "$CFG" ] && [ -r "$CFG" ] || fail "bad config"

# web_base is the address for BROWSER links; url stays the API endpoint. Separating
# them keeps polling on the fast LAN path instead of crossing the public edge, while
# a click still opens somewhere reachable away from home. Falls back to url when unset.
#
# public_url is the API address tried only when url is unreachable, so the widget
# keeps working away from home. It defaults to web_base: the public web UI is the
# same Seerr, and it serves the API too. Set it to "" to never leave the LAN.
#
# One field per line, and read one at a time. A space-separated `read -r A B C`
# collapses runs of whitespace, so an empty middle field silently shifts the rest
# along: a config missing `api_key` used to put web_base in its place, pass the
# non-empty guard, and report "auth failed" — sending the reader after a
# credential problem that did not exist. Values are validated as strings with no
# control/newline bytes so line-delimiting is unambiguous and header injection is
# impossible.
FIELDS=$(python3 - "$CFG" <<'PY'
import json, os, stat, sys

MAX_CFG_BYTES = 64 * 1024

fd = None
try:
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(sys.argv[1], flags)
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_CFG_BYTES:
        sys.exit(1)
    f = os.fdopen(fd, "r", encoding="utf-8")
    fd = None
    with f:
        raw = f.read(MAX_CFG_BYTES + 1)
    if len(raw.encode("utf-8")) > MAX_CFG_BYTES:
        sys.exit(1)
    c = json.loads(raw)
except Exception:
    if fd is not None:
        try:
            os.close(fd)
        except OSError:
            pass
    sys.exit(1)

if not isinstance(c, dict):
    sys.exit(1)


def read_field(key, required=False, allow_edge_newline=False):
    if key not in c or c[key] is None:
        if required:
            sys.exit(1)
        return ""
    val = c[key]
    if not isinstance(val, str):
        sys.exit(1)
    if "\x00" in val or "\r" in val:
        sys.exit(1)
    if allow_edge_newline:
        # Stripped because an API key pasted from a web UI often carries a
        # trailing newline or space; embedded newlines remain forbidden.
        val = val.strip()
        if "\n" in val:
            sys.exit(1)
        return val
    if "\n" in val:
        sys.exit(1)
    return val.strip().rstrip("/")


url = read_field("url", required=True)
api_key = read_field("api_key", required=True, allow_edge_newline=True)
web_base = read_field("web_base") or url
if "public_url" in c:
    public_url = read_field("public_url")
else:
    public_url = web_base
if public_url == url:
    public_url = ""   # the same address twice is not a fallback

if not url or not api_key:
    sys.exit(1)

print(url)
print(api_key)
print(web_base)
print(public_url)
PY
) || fail "bad config"

{ IFS= read -r URL; IFS= read -r API_KEY; IFS= read -r WEB_BASE; IFS= read -r PUBLIC_URL; } <<<"$FIELDS"

# Guarded individually, so a missing field is reported as the config error it is.
[ -n "${URL:-}" ] || fail "bad config"
[ -n "${API_KEY:-}" ] || fail "bad config"

# ---- dispatch ----------------------------------------------------------------
# Polling and the approve/decline POSTs all go through poll.py. Every action
# requires the explicit endpoint (`lan`/`public`), 32-hex origin digest, and
# 32-hex request state fingerprint returned by a poll (bare request IDs or
# stale/mutated requests are refused) and never fails over to another origin.
# Credentials travel in the environment, never in argv.
# Wrapped in GNU `timeout` (18s, kill after 2s) as an outer process backstop
# above poll.py's 14s poll / 12s action deadlines and below QML's 20s watchdogs.
run_py() {
  if command -v timeout >/dev/null 2>&1; then
    local child_pid="" rc=0
    trap 'if [ -n "$child_pid" ]; then kill -TERM "$child_pid" 2>/dev/null || true; fi; printf "{\"ok\":false,\"error\":\"timed out\",\"pending\":0,\"requests\":[]}\n"; exit 143' TERM
    SEERR_URL="$URL" SEERR_PUBLIC_URL="$PUBLIC_URL" SEERR_API_KEY="$API_KEY" \
      SEERR_WEB_BASE="$WEB_BASE" SEERR_NOTIFY="${NOTIFY:-0}" \
      SEERR_MANAGED_TIMEOUT=1 \
      timeout --foreground -k 2 18 python3 "$DIR/poll.py" "$@" &
    child_pid=$!
    wait "$child_pid" || rc=$?
    trap - TERM
    if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
      printf '{"ok":false,"error":"timed out","pending":0,"requests":[]}\n'
    fi
    exit "$rc"
  else
    SEERR_URL="$URL" SEERR_PUBLIC_URL="$PUBLIC_URL" SEERR_API_KEY="$API_KEY" \
      SEERR_WEB_BASE="$WEB_BASE" SEERR_NOTIFY="${NOTIFY:-0}" \
      exec python3 "$DIR/poll.py" "$@"
  fi
}

case "${1:-poll}" in
  approve|decline)
    cmd="$1"
    shift
    run_py "$cmd" "$@"
    ;;
  poll)
    [ "$#" -le 1 ] || fail "unknown command"
    run_py
    ;;
  --notify)
    [ "$#" -eq 1 ] || fail "unknown command"
    NOTIFY=1 run_py
    ;;
  *) fail "unknown command" ;;
esac
