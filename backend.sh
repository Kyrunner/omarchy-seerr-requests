#!/usr/bin/env bash
# Seerr pending-request queue -> one compact JSON line on stdout.
#
# The ONLY thing in this plugin that talks to Seerr. Kept as a script, not QML,
# so it can be run and diffed over SSH — the widget itself can only be checked by
# eye on the owner's screen.
#
#   backend.sh                              poll; print state, update seen-set, no toasts
#   backend.sh --stage-notify <sess> <ep>   poll and stage newly pending notifications if opted in
#   backend.sh dispatch-notify <tok> <sess> <ep>  deliver staged notifications over session D-Bus if still opted in
#   backend.sh cancel-notify <sess> <ep>    invalidate any staged notification delivery for opt-out
#   backend.sh fetch-posters                fetch & validate bounded local poster thumbnails for pending queue
#   backend.sh --notify                     one-shot CLI poll + immediate session D-Bus notification
#
#   {"ok":true,"pending":2,"requests":[{...}],"endpoint":"lan"}
#   {"ok":false,"error":"not configured","pending":0,"requests":[]}   and a non-zero exit
#
# Config: ~/.config/omarchy-seerr/config.json
#   {"url":"https://seerr.lan.example.com","api_key":"...","web_base":"https://seerr.example.com",
#    "public_url":"https://seerr.example.com"}
set -uo pipefail

CFG="${OMARCHY_SEERR_CONFIG:-$HOME/.config/omarchy-seerr/config.json}"
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NOTIFY=0
STAGE_NOTIFY=0
NOTIFY_SESSION=""
NOTIFY_EPOCH=""

fail() { printf '{"ok":false,"error":"%s","pending":0,"requests":[]}\n' "$1"; exit 1; }

# Wrapped in GNU `timeout` (18s, kill after 2s) as an outer process backstop
# above poll.py's 14s poll / 10s notify deadlines and below QML's 20s watchdogs.
_exec_py() {
  if command -v timeout >/dev/null 2>&1; then
    local child_pid="" rc=0
    trap 'if [ -n "$child_pid" ]; then kill -TERM "$child_pid" 2>/dev/null || true; fi; printf "{\"ok\":false,\"error\":\"timed out\",\"pending\":0,\"requests\":[]}\n"; exit 143' TERM
    SEERR_MANAGED_TIMEOUT=1 timeout --foreground -k 2 18 python3 "$DIR/poll.py" "$@" &
    child_pid=$!
    wait "$child_pid" || rc=$?
    trap - TERM
    if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
      printf '{"ok":false,"error":"timed out","pending":0,"requests":[]}\n'
    fi
    exit "$rc"
  else
    exec python3 "$DIR/poll.py" "$@"
  fi
}

# Handle local notification lifecycle and poster cache subcommands BEFORE reading
# config.json so they never access SEERR_API_KEY or Seerr network config.
case "${1:-poll}" in
  cancel-notify)
    [ "$#" -eq 3 ] || fail "unknown command"
    unset SEERR_API_KEY SEERR_URL SEERR_PUBLIC_URL SEERR_WEB_BASE SEERR_NOTIFY SEERR_STAGE_NOTIFY SEERR_NOTIFY_SESSION SEERR_NOTIFY_EPOCH
    _exec_py cancel-notify "$2" "$3"
    ;;
  dispatch-notify)
    [ "$#" -eq 4 ] || fail "unknown command"
    unset SEERR_API_KEY SEERR_URL SEERR_PUBLIC_URL SEERR_WEB_BASE SEERR_NOTIFY SEERR_STAGE_NOTIFY SEERR_NOTIFY_SESSION SEERR_NOTIFY_EPOCH
    _exec_py dispatch-notify "$2" "$3" "$4"
    ;;
  fetch-posters)
    [ "$#" -eq 1 ] || fail "unknown command"
    unset SEERR_API_KEY SEERR_URL SEERR_PUBLIC_URL SEERR_WEB_BASE SEERR_NOTIFY SEERR_STAGE_NOTIFY SEERR_NOTIFY_SESSION SEERR_NOTIFY_EPOCH
    _exec_py fetch-posters
    ;;
esac

# web_base is the address for BROWSER links only; url stays the API endpoint.
# Separating them keeps polling on the fast LAN path instead of crossing the
# public edge, while a click still opens somewhere reachable away from home.
# Falls back to url when unset, and never receives API requests or api_key.
#
# public_url is an optional, explicit API fallback tried only when url is
# unreachable, so the widget keeps working away from home. It is disabled by
# default (never inferred from web_base): set it explicitly to enable failover.
#
# One field per line, and read one at a time. A space-separated `read -r A B C`
# collapses runs of whitespace, so an empty middle field silently shifts the rest
# along: a config missing `api_key` used to put web_base in its place, pass the
# non-empty guard, and report "auth failed" — sending the reader after a
# credential problem that did not exist. The file is opened once and validated
# via fstat on the open descriptor (regular file, owned by the effective user,
# private 0600/0400 mode, bounded size) before reading any bytes. Values are
# validated as strings with no control/newline bytes so line-delimiting is
# unambiguous and header injection is impossible.
CFG_RC=0
FIELDS=$(python3 - "$CFG" <<'PY'
import json, os, stat, sys

MAX_CFG_BYTES = 64 * 1024

fd = None
try:
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(sys.argv[1], flags)
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        sys.exit(1)
    if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) not in (0o600, 0o400):
        sys.exit(3)
    if st.st_size > MAX_CFG_BYTES:
        sys.exit(1)
    f = os.fdopen(fd, "r", encoding="utf-8")
    fd = None
    with f:
        raw = f.read(MAX_CFG_BYTES + 1)
    if len(raw.encode("utf-8")) > MAX_CFG_BYTES:
        sys.exit(1)
    c = json.loads(raw)
except FileNotFoundError:
    sys.exit(2)
except Exception:
    sys.exit(1)
finally:
    if fd is not None:
        try:
            os.close(fd)
        except OSError:
            pass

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
# Require an explicit public_url before sending the administrator API key to a
# fallback origin; web_base is strictly for browser links and never becomes an
# API target.
public_url = read_field("public_url")
if public_url == url:
    public_url = ""   # the same address twice is not a fallback

if not url or not api_key:
    sys.exit(1)

print(url)
print(api_key)
print(web_base)
print(public_url)
PY
) || CFG_RC=$?
case "$CFG_RC" in
  0) ;;
  2) fail "not configured" ;;
  3) fail "unsafe config permissions" ;;
  *) fail "bad config" ;;
esac

{ IFS= read -r URL; IFS= read -r API_KEY; IFS= read -r WEB_BASE; IFS= read -r PUBLIC_URL; } <<<"$FIELDS"

# Guarded individually, so a missing field is reported as the config error it is.
[ -n "${URL:-}" ] || fail "bad config"
[ -n "${API_KEY:-}" ] || fail "bad config"

# ---- dispatch ----------------------------------------------------------------
# Polling goes strictly read-only (GET-only) through poll.py; approving and
# declining requests happens in Seerr's web UI. Any write or unknown command
# is refused pre-network. Credentials travel in the environment, never in argv.
run_py() {
  export SEERR_URL="$URL"
  export SEERR_PUBLIC_URL="$PUBLIC_URL"
  export SEERR_API_KEY="$API_KEY"
  export SEERR_WEB_BASE="$WEB_BASE"
  export SEERR_NOTIFY="${NOTIFY:-0}"
  export SEERR_STAGE_NOTIFY="${STAGE_NOTIFY:-0}"
  export SEERR_NOTIFY_SESSION="${NOTIFY_SESSION:-}"
  export SEERR_NOTIFY_EPOCH="${NOTIFY_EPOCH:-}"
  _exec_py "$@"
}

case "${1:-poll}" in
  poll)
    [ "$#" -le 1 ] || fail "unknown command"
    run_py
    ;;
  --stage-notify)
    [ "$#" -eq 3 ] || fail "unknown command"
    STAGE_NOTIFY=1 NOTIFY_SESSION="$2" NOTIFY_EPOCH="$3" run_py
    ;;
  --notify)
    [ "$#" -eq 1 ] || fail "unknown command"
    NOTIFY=1 run_py
    ;;
  *) fail "unknown command" ;;
esac
