#!/usr/bin/env bash
# Item-cap and whole-poll deadline enforcement for poll.py, backend.sh and SeerrService.qml.
#
#   bash poll-limits.test.sh
#
# Runs against local stub verified-HTTPS servers with synthetic items only (no real Seerr,
# credentials, or media metadata). Proves:
#   1. A server ignoring `take=50` and returning 80 items triggers at most 50
#      detail lookups, at most 50 emitted UI items (`truncated: true`), and at
#      most 5 desktop notifications (collapsing overflow into one summary toast).
#   2. Even when /request/count under-reports `pending`, >50 items in /request
#      are still sliced before processing and reported as truncated.
#   3. Slow detail lookups stop once the whole-poll deadline expires, falling
#      back to "TMDB <id>" for remaining uncached items instead of blocking.
#   4. A slowloris/trickle response on /request/count is aborted by the whole-poll
#      deadline rather than stretching socket reads indefinitely.
#   5. A hung notify-send is bounded by the remaining poll deadline and aborted
#      after the first timeout instead of stalling the worker.
#   6. SeerrService.qml enforces the same UI item cap + poll watchdog timer,
#      Panel.qml routes reviews to Seerr, and backend.sh/poll.py are strictly read-only.
set -u

PLUGIN="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=127.0.0.1" \
  -addext "subjectAltName=IP:127.0.0.1" -keyout "$WORK/key.pem" -out "$WORK/cert.pem" >/dev/null 2>&1
export SSL_CERT_FILE="$WORK/cert.pem"
export TEST_CERT="$WORK/cert.pem"
export TEST_KEY="$WORK/key.pem"

PASS=0
FAIL=0
check() {  # check <description> <expected> <actual>
  if [ "$2" = "$3" ]; then
    PASS=$((PASS + 1)); printf '  ok    %s\n' "$1"
  else
    FAIL=$((FAIL + 1)); printf '  FAIL  %s\n        want %s\n        got  %s\n' "$1" "$2" "$3"
  fi
}

echo "oversized page size enforced before processing (end-to-end via backend.sh):"

mkdir -p "$WORK/bin" "$WORK/state1/omarchy-seerr"
cat >"$WORK/bin/notify-send" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$NOTIFY_LOG"
# Deliberately write to stdout to verify poll.py redirects notify-send output
# and never lets a notification helper corrupt stdout JSON.
echo "NOISE_ON_STDOUT"
SH
chmod +x "$WORK/bin/notify-send"

# Seed seen.json as an empty list so every item returned is treated as newly pending.
printf '[]\n' > "$WORK/state1/omarchy-seerr/seen.json"
chmod 0700 "$WORK/state1" "$WORK/state1/omarchy-seerr"

# Run a single python driver for the end-to-end oversized page tests so port
# allocation (port 0) never collides with anything on the host.
E2E_OUT=$(python3 - "$PLUGIN" "$WORK" <<'PY'
import http.server, json, os, ssl, subprocess, sys, threading

plugin, work = sys.argv[1], sys.argv[2]
detail_hits = []
count_value = [80]
list_size = [80]


def send_json(handler, obj):
    body = json.dumps(obj).encode("utf-8")
    handler.send_response(200)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


class BigPageHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/api/v1/request/count":
            send_json(self, {"pending": count_value[0]})
        elif self.path.startswith("/api/v1/request?"):
            items = [
                {
                    "id": i,
                    "type": "movie",
                    "createdAt": "2026-01-01T00:00:00.000Z",
                    "media": {"tmdbId": i, "mediaType": "movie"},
                    "requestedBy": {"displayName": "requester"},
                }
                for i in range(1, list_size[0] + 1)
            ]
            send_json(self, {"results": items})
        elif self.path.startswith("/api/v1/movie/"):
            detail_hits.append(self.path)
            tid = self.path.rsplit("/", 1)[-1]
            send_json(self, {"title": "Item %s" % tid, "releaseDate": "2026-01-01"})
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, *args):
        pass


srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), BigPageHandler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(os.environ["TEST_CERT"], os.environ["TEST_KEY"])
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()

cfg_path = os.path.join(work, "cfg1.json")
with open(cfg_path, "w") as f:
    json.dump({"url": "https://127.0.0.1:%d" % port, "api_key": "test-key", "public_url": ""}, f)

notify_log = os.path.join(work, "notify1.log")
env = os.environ.copy()
env["OMARCHY_SEERR_CONFIG"] = cfg_path
env["XDG_STATE_HOME"] = os.path.join(work, "state1")
env["PATH"] = os.path.join(work, "bin") + ":" + env.get("PATH", "")
env["NOTIFY_LOG"] = notify_log

res = subprocess.run(
    [os.path.join(plugin, "backend.sh"), "--notify"],
    env=env,
    capture_output=True,
    text=True,
    timeout=15,
)
assert res.returncode == 0, "rc=%d stderr=%s stdout=%s" % (res.returncode, res.stderr, res.stdout)
payload = json.loads(res.stdout)
notifs = open(notify_log).read().splitlines() if os.path.exists(notify_log) else []

report = {
    "ok": payload["ok"],
    "items": len(payload["requests"]),
    "truncated": payload["truncated"],
    "pending": payload["pending"],
    "detail_hits": len(detail_hits),
    "notif_count": len(notifs),
    "summary_present": any("46 more requests need approval" in line for line in notifs),
}

# Case 2: /count lies (says 10), but /request returns 60 items.
detail_hits.clear()
count_value[0] = 10
list_size[0] = 60
state2 = os.path.join(work, "state2")
os.makedirs(state2, mode=0o700, exist_ok=True)
env["XDG_STATE_HOME"] = state2
res2 = subprocess.run(
    [os.path.join(plugin, "backend.sh"), "poll"],
    env=env,
    capture_output=True,
    text=True,
    timeout=15,
)
assert res2.returncode == 0, "rc2=%d stderr=%s" % (res2.returncode, res2.stderr)
payload2 = json.loads(res2.stdout)
report["underreport_items"] = len(payload2["requests"])
report["underreport_truncated"] = payload2["truncated"]
report["underreport_pending"] = payload2["pending"]
report["underreport_detail_hits"] = len(detail_hits)

srv.shutdown()
print(json.dumps(report))
PY
)

get_field() {
  python3 -c 'import json,sys; print(json.loads(sys.argv[1])[sys.argv[2]])' "$E2E_OUT" "$1"
}

check "poll succeeds on oversized page" "True" "$(get_field ok)"
check "emitted requests capped at MAX_ITEMS (50)" "50" "$(get_field items)"
check "oversized page marked truncated" "True" "$(get_field truncated)"
check "detail lookups capped at 50 before processing" "50" "$(get_field detail_hits)"
check "notifications capped at 5 per poll" "5" "$(get_field notif_count)"
check "overflow collapsed into summary toast" "True" "$(get_field summary_present)"
check "under-reported /count still caps items at 50" "50" "$(get_field underreport_items)"
check "under-reported /count still marks truncated" "True" "$(get_field underreport_truncated)"
check "under-reported /count raises pending to observed length" "60" "$(get_field underreport_pending)"
check "under-reported /count caps detail lookups at 50" "50" "$(get_field underreport_detail_hits)"

echo "whole-poll deadline enforcement:"

DEADLINE_OUT=$(python3 -B - "$PLUGIN" "$WORK" <<'PY'
import contextlib, http.server, io, json, os, ssl, sys, threading, time

plugin, work = sys.argv[1], sys.argv[2]
sys.argv = ["poll.py"]
sys.path.insert(0, plugin)


def send_json(handler, obj):
    body = json.dumps(obj).encode("utf-8")
    handler.send_response(200)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


# ---- Test A: slow detail lookups stop when the poll deadline expires ----
slow_detail_hits = []


class SlowDetailHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/api/v1/request/count":
            send_json(self, {"pending": 10})
        elif self.path.startswith("/api/v1/request?"):
            items = [
                {
                    "id": i,
                    "type": "movie",
                    "createdAt": "2026-01-01T00:00:00.000Z",
                    "media": {"tmdbId": i, "mediaType": "movie"},
                    "requestedBy": {"displayName": "requester"},
                }
                for i in range(1, 11)
            ]
            send_json(self, {"results": items})
        elif self.path.startswith("/api/v1/movie/"):
            slow_detail_hits.append(self.path)
            time.sleep(0.35)
            tid = self.path.rsplit("/", 1)[-1]
            try:
                send_json(self, {"title": "Item %s" % tid, "releaseDate": "2026-01-01"})
            except OSError:
                pass
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, *args):
        pass


srv_slow = http.server.ThreadingHTTPServer(("127.0.0.1", 0), SlowDetailHandler)
tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls_ctx.load_cert_chain(os.environ["TEST_CERT"], os.environ["TEST_KEY"])
srv_slow.socket = tls_ctx.wrap_socket(srv_slow.socket, server_side=True)
slow_port = srv_slow.server_address[1]
threading.Thread(target=srv_slow.serve_forever, daemon=True).start()

import poll

state_a = os.path.join(work, "state_a")
os.makedirs(state_a, mode=0o700, exist_ok=True)
poll.STATE_DIR = os.path.join(state_a, "omarchy-seerr")
poll.SEEN_FILE = os.path.join(poll.STATE_DIR, "seen.json")
poll.TITLES_FILE = os.path.join(poll.STATE_DIR, "titles.json")
poll.ENDPOINT_FILE = os.path.join(poll.STATE_DIR, "endpoint.json")
poll.URL = "https://127.0.0.1:%d" % slow_port
poll.PUBLIC_URL = ""
poll.API_KEY = "test-key"
poll.WEB_BASE = poll.URL
poll.NOTIFY = False
poll._chosen = None
poll.POLL_DEADLINE_SEC = 0.9

buf = io.StringIO()
t0 = time.monotonic()
with contextlib.redirect_stdout(buf):
    poll.main()
elapsed_slow = time.monotonic() - t0
srv_slow.shutdown()

res_slow = json.loads(buf.getvalue())
resolved_titles = [r["title"] for r in res_slow["requests"] if r["title"].startswith("Item ")]
fallback_titles = [r["title"] for r in res_slow["requests"] if r["title"].startswith("TMDB ")]

# ---- Test B: trickle / slowloris response aborted by whole-poll deadline ----
class TrickleHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'{"pending": 0, "pad": "' + b"a" * 200 + b'"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        for idx in range(len(body)):
            try:
                self.wfile.write(body[idx : idx + 1])
                self.wfile.flush()
            except OSError:
                return
            time.sleep(0.08)

    def log_message(self, *args):
        pass


srv_trickle = http.server.ThreadingHTTPServer(("127.0.0.1", 0), TrickleHandler)
srv_trickle.socket = tls_ctx.wrap_socket(srv_trickle.socket, server_side=True)
trickle_port = srv_trickle.server_address[1]
threading.Thread(target=srv_trickle.serve_forever, daemon=True).start()

poll.URL = "https://127.0.0.1:%d" % trickle_port
poll.WEB_BASE = poll.URL
poll._chosen = None
poll.POLL_DEADLINE_SEC = 0.6

buf2 = io.StringIO()
t0 = time.monotonic()
exit_code = 0
try:
    with contextlib.redirect_stdout(buf2):
        poll.main()
except SystemExit as e:
    exit_code = e.code
elapsed_trickle = time.monotonic() - t0
srv_trickle.shutdown()

res_trickle = json.loads(buf2.getvalue())

# ---- Test C: hung notify-send bounded by remaining whole-poll deadline ----
hang_bin = os.path.join(work, "hang_bin")
os.makedirs(hang_bin, exist_ok=True)
hang_log = os.path.join(work, "hang_notify.log")
hang_script = os.path.join(hang_bin, "notify-send")
with open(hang_script, "w") as f:
    f.write("#!/usr/bin/env bash\necho hit >> %s\nsleep 10\n" % hang_log)
os.chmod(hang_script, 0o755)

old_path = os.environ.get("PATH", "")
os.environ["PATH"] = hang_bin + ":" + old_path
poll.NOTIFY_TIMEOUT = 5.0
poll._start_deadline(0.6)
t0 = time.monotonic()
poll.notify([
    {"requested_by": "requester", "title": "Item 1", "year": "2026", "seasons": ""},
    {"requested_by": "requester", "title": "Item 2", "year": "2026", "seasons": ""},
    {"requested_by": "requester", "title": "Item 3", "year": "2026", "seasons": ""},
])
elapsed_notify = time.monotonic() - t0
os.environ["PATH"] = old_path
hang_hits = len(open(hang_log).read().splitlines()) if os.path.exists(hang_log) else 0

print(json.dumps({
    "slow_ok": res_slow["ok"],
    "slow_count": len(res_slow["requests"]),
    "slow_bounded_time": elapsed_slow < 1.8,
    "slow_skipped_rest": len(slow_detail_hits) < 10,
    "slow_partial_progress": len(resolved_titles) >= 1 and len(fallback_titles) >= 1,
    "trickle_exit": exit_code,
    "trickle_ok": res_trickle["ok"],
    "trickle_error": res_trickle["error"],
    "trickle_bounded_time": elapsed_trickle < 1.5,
    "notify_bounded_time": elapsed_notify < 1.5,
    "notify_stopped_on_timeout": hang_hits == 1,
}))
PY
)

get_d() {
  python3 -c 'import json,sys; print(json.loads(sys.argv[1])[sys.argv[2]])' "$DEADLINE_OUT" "$1"
}

check "slow detail poll still returns ok" "True" "$(get_d slow_ok)"
check "slow detail poll returns all 10 items" "10" "$(get_d slow_count)"
check "slow detail poll finishes within deadline" "True" "$(get_d slow_bounded_time)"
check "slow detail poll stops making detail lookups after deadline" "True" "$(get_d slow_skipped_rest)"
check "slow detail poll resolves early items and falls back for rest" "True" "$(get_d slow_partial_progress)"
check "trickle response exits non-zero" "1" "$(get_d trickle_exit)"
check "trickle response reports ok=false" "False" "$(get_d trickle_ok)"
check "trickle response reports poll timed out" "poll timed out" "$(get_d trickle_error)"
check "trickle response aborted within deadline" "True" "$(get_d trickle_bounded_time)"
check "hung notify-send bounded by remaining poll deadline" "True" "$(get_d notify_bounded_time)"
check "hung notify-send aborts remaining toasts after first timeout" "True" "$(get_d notify_stopped_on_timeout)"

echo "QML worker watchdog and read-only UI contract:"
check "SeerrService.qml defines maxItems" "present" "$(grep -q 'readonly property int maxItems: 50' "$PLUGIN/SeerrService.qml" && echo present || echo missing)"
check "SeerrService.qml slices requests to maxItems" "present" "$(grep -q 'items.slice(0, svc.maxItems)' "$PLUGIN/SeerrService.qml" && echo present || echo missing)"
check "SeerrService.qml sanitizes items defensively" "present" "$(grep -q 'svc.sanitizeItems(' "$PLUGIN/SeerrService.qml" && echo present || echo missing)"
check "SeerrService.qml defines pollWatchdog timer" "present" "$(grep -q 'id: pollWatchdog' "$PLUGIN/SeerrService.qml" && echo present || echo missing)"
check "SeerrService.qml stops poll on watchdog timeout" "present" "$(grep -q 'poll.running = false' "$PLUGIN/SeerrService.qml" && echo present || echo missing)"
check "SeerrService.qml restarts pollWatchdog in refresh()" "present" "$(grep -q 'pollWatchdog.restart()' "$PLUGIN/SeerrService.qml" && echo present || echo missing)"
check "SeerrService.qml queues refresh when poll already running" "present" "$(grep -q 'svc.refreshQueued = true' "$PLUGIN/SeerrService.qml" && echo present || echo missing)"
check "SeerrService.qml has onExited fallback on poll process" "1" "$(grep -c 'onExited:' "$PLUGIN/SeerrService.qml")"
check "SeerrService.qml removes actionWatchdog" "absent" "$(grep -q 'actionWatchdog' "$PLUGIN/SeerrService.qml" && echo present || echo absent)"
check "SeerrService.qml removes act()/approve()/decline()" "absent" "$(grep -qE 'function (act|approve|decline)\(' "$PLUGIN/SeerrService.qml" && echo present || echo absent)"
check "Panel.qml removes seerr.approve/seerr.decline" "absent" "$(grep -qE 'seerr\.(approve|decline)' "$PLUGIN/Panel.qml" && echo present || echo absent)"
check "Panel.qml offers Review in Seerr button" "present" "$(grep -q 'tooltipText: "Review in Seerr"' "$PLUGIN/Panel.qml" && echo present || echo missing)"
check "poll.py removes POST and act()" "absent" "$(grep -qE 'method="POST"|def act\(' "$PLUGIN/poll.py" && echo present || echo absent)"
check "Panel.qml guards openUrlExternally to https" "present" "$(grep -q 'if (/\^https:\\/\\//i\.test(modelData\.web_url))' "$PLUGIN/Panel.qml" && echo present || echo missing)"
check "Panel.qml bounds poster decode height" "present" "$(grep -q 'sourceSize.height: Style.space(138)' "$PLUGIN/Panel.qml" && echo present || echo missing)"
check "Panel.qml gates Repeater model on root.opened" "present" "$(grep -q 'model: root.opened ? seerr.requests : \[\]' "$PLUGIN/Panel.qml" && echo present || echo missing)"
check "Panel.qml gates poster Loader on opened and opt-in showPosters" "present" "$(grep -q 'active: root.opened && root.showPosters && row.validPoster' "$PLUGIN/Panel.qml" && echo present || echo missing)"
check "Panel.qml defaults showPosters to false" "present" "$(grep -q '? !!root.settings.showPosters : false' "$PLUGIN/Panel.qml" && echo present || echo missing)"
check "Panel.qml clamps title and meta line count" "2" "$(grep -c 'maximumLineCount: 3' "$PLUGIN/Panel.qml")"
check "backend.sh wraps poll.py in timeout --foreground -k 2 18" "present" "$(grep -q 'timeout --foreground -k 2 18 python3 "\$DIR/poll.py"' "$PLUGIN/backend.sh" && echo present || echo missing)"
check "backend.sh falls back to exec python3 when timeout absent" "present" "$(grep -q 'exec python3 "\$DIR/poll.py"' "$PLUGIN/backend.sh" && echo present || echo missing)"

echo
if [ "$FAIL" -eq 0 ]; then
  echo "poll limits: all $PASS assertions passed"
else
  echo "poll limits: $FAIL of $((PASS + FAIL)) failed"
fi
[ "$FAIL" -eq 0 ]
