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
#   5. A hung desktop notification daemon is bounded by the remaining poll
#      deadline and aborted after the first timeout instead of stalling the worker.
#   6. Notifications travel via direct D-Bus IPC (never spawning notify-send).
#   7. SeerrService.qml enforces the same UI item cap + poll watchdog timer,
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
# Tripwire notify-send: must never be invoked now that poll.py uses direct D-Bus IPC.
cat >"$WORK/bin/notify-send" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$NOTIFY_TRIPWIRE_LOG"
exit 99
SH
chmod +x "$WORK/bin/notify-send"

# Seed seen.json as an empty list so every item returned is treated as newly pending.
printf '[]\n' > "$WORK/state1/omarchy-seerr/seen.json"
chmod 0700 "$WORK/state1" "$WORK/state1/omarchy-seerr"

# Run a single python driver for the end-to-end oversized page tests so port
# allocation (port 0) never collides with anything on the host.
E2E_OUT=$(python3 - "$PLUGIN" "$WORK" <<'PY'
import http.server, json, os, socket, ssl, struct, subprocess, sys, threading

plugin, work = sys.argv[1], sys.argv[2]
detail_hits = []
count_value = [80]
list_size = [80]
dbus_notifs = []


def _align(buf, n):
    rem = len(buf) % n
    if rem:
        buf.extend(b"\x00" * (n - rem))


def _pack_string(buf, s):
    data = s.encode("utf-8")
    _align(buf, 4)
    buf.extend(struct.pack("<I", len(data)))
    buf.extend(data)
    buf.append(0)


def _dbus_reply(serial, reply_serial, body=b"", sig=""):
    fields = bytearray()
    fields.extend(bytes([5, 1, ord("u"), 0]) + struct.pack("<I", reply_serial))
    if sig:
        _align(fields, 8)
        fields.extend(bytes([8, 1, ord("g"), 0, len(sig)]) + sig.encode("ascii") + b"\x00")
    hdr = bytearray(struct.pack("<BBBBIII", ord("l"), 2, 0, 1, len(body), serial, len(fields)))
    hdr.extend(fields)
    _align(hdr, 8)
    hdr.extend(body)
    return bytes(hdr)


def _decode_notify_summary_body(raw):
    pos = 0

    def read_u32():
        nonlocal pos
        pos = (pos + 3) & ~3
        v = struct.unpack_from("<I", raw, pos)[0]
        pos += 4
        return v

    def read_str():
        nonlocal pos
        n = read_u32()
        s = raw[pos : pos + n].decode("utf-8")
        pos += n + 1
        return s

    _app = read_str()
    _rep = read_u32()
    _icon = read_str()
    summary = read_str()
    body = read_str()
    return summary, body


def _start_stub_dbus(sock_path):
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock_path)
    srv.listen(5)
    srv.settimeout(5.0)

    def recv_exact(conn, n):
        out = bytearray()
        while len(out) < n:
            c = conn.recv(n - len(out))
            if not c:
                raise EOFError()
            out.extend(c)
        return bytes(out)

    def read_line(conn):
        out = bytearray()
        while len(out) < 4096:
            b = conn.recv(1)
            if not b:
                raise EOFError()
            out.extend(b)
            if out.endswith(b"\r\n"):
                return bytes(out[:-2])
        raise ValueError()

    def serve():
        try:
            conn, _ = srv.accept()
        except OSError:
            return
        conn.settimeout(5.0)
        with conn:
            try:
                assert recv_exact(conn, 1) == b"\x00"
                assert read_line(conn).startswith(b"AUTH EXTERNAL ")
                conn.sendall(b"OK 0123456789abcdef0123456789abcdef\r\n")
                assert read_line(conn) == b"BEGIN"
                seq = 1
                while True:
                    hdr = recv_exact(conn, 16)
                    body_len, serial, flen = struct.unpack("<III", hdr[4:16])
                    pad = (-flen) % 8
                    fields = recv_exact(conn, flen)
                    if pad:
                        recv_exact(conn, pad)
                    body = recv_exact(conn, body_len) if body_len else b""
                    if b"Hello\x00" in fields:
                        hb = bytearray()
                        _pack_string(hb, ":1.1")
                        conn.sendall(_dbus_reply(seq, serial, bytes(hb), "s"))
                        seq += 1
                    elif b"Notify\x00" in fields:
                        dbus_notifs.append(_decode_notify_summary_body(body))
                        conn.sendall(_dbus_reply(seq, serial, struct.pack("<I", seq), "u"))
                        seq += 1
            except (EOFError, OSError):
                pass

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    return srv, t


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
os.chmod(cfg_path, 0o600)

dbus_sock = os.path.join(work, "dbus1.sock")
dbus_srv, dbus_t = _start_stub_dbus(dbus_sock)

tripwire_log = os.path.join(work, "notify_tripwire.log")
env = os.environ.copy()
env["OMARCHY_SEERR_CONFIG"] = cfg_path
env["XDG_STATE_HOME"] = os.path.join(work, "state1")
env["PATH"] = os.path.join(work, "bin") + ":" + env.get("PATH", "")
env["NOTIFY_TRIPWIRE_LOG"] = tripwire_log
env["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=" + dbus_sock

res = subprocess.run(
    [os.path.join(plugin, "backend.sh"), "--notify"],
    env=env,
    capture_output=True,
    text=True,
    timeout=15,
)
dbus_t.join(timeout=2)
dbus_srv.close()
assert res.returncode == 0, "rc=%d stderr=%s stdout=%s" % (res.returncode, res.stderr, res.stdout)
payload = json.loads(res.stdout)

report = {
    "ok": payload["ok"],
    "items": len(payload["requests"]),
    "truncated": payload["truncated"],
    "pending": payload["pending"],
    "detail_hits": len(detail_hits),
    "notif_count": len(dbus_notifs),
    "summary_present": any("46 more requests need approval" in body for _s, body in dbus_notifs),
    "notify_send_unused": not os.path.exists(tripwire_log),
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
check "notify-send subprocess never invoked" "True" "$(get_field notify_send_unused)"
check "under-reported /count still caps items at 50" "50" "$(get_field underreport_items)"
check "under-reported /count still marks truncated" "True" "$(get_field underreport_truncated)"
check "under-reported /count raises pending to observed length" "60" "$(get_field underreport_pending)"
check "under-reported /count caps detail lookups at 50" "50" "$(get_field underreport_detail_hits)"

echo "whole-poll deadline enforcement:"

DEADLINE_OUT=$(python3 -B - "$PLUGIN" "$WORK" <<'PY'
import contextlib, http.server, io, json, os, socket, ssl, struct, sys, threading, time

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
poll.PENDING_POSTERS_FILE = os.path.join(poll.STATE_DIR, "pending_posters.json")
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

# ---- Test C: hung D-Bus notification daemon bounded by remaining poll deadline
hang_sock = os.path.join(work, "hang_dbus.sock")
hang_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
hang_srv.bind(hang_sock)
hang_srv.listen(5)
hang_srv.settimeout(3.0)
hang_hits = [0]
stop_hang = threading.Event()


def _hang_dbus():
    def recv_exact(conn, n):
        out = bytearray()
        while len(out) < n:
            c = conn.recv(n - len(out))
            if not c:
                raise EOFError()
            out.extend(c)
        return bytes(out)

    def read_line(conn):
        out = bytearray()
        while len(out) < 4096:
            b = conn.recv(1)
            if not b:
                raise EOFError()
            out.extend(b)
            if out.endswith(b"\r\n"):
                return bytes(out[:-2])
        raise ValueError()

    try:
        conn, _ = hang_srv.accept()
    except OSError:
        return
    conn.settimeout(3.0)
    with conn:
        try:
            assert recv_exact(conn, 1) == b"\x00"
            assert read_line(conn).startswith(b"AUTH EXTERNAL ")
            conn.sendall(b"OK 0123456789abcdef0123456789abcdef\r\n")
            assert read_line(conn) == b"BEGIN"
            while True:
                hdr = recv_exact(conn, 16)
                body_len, serial, flen = struct.unpack("<III", hdr[4:16])
                pad = (-flen) % 8
                fields = recv_exact(conn, flen)
                if pad:
                    recv_exact(conn, pad)
                if body_len:
                    recv_exact(conn, body_len)
                if b"Hello\x00" in fields:
                    hb = bytearray()
                    poll._dbus_pack_string(hb, ":1.1")
                    rf = bytearray()
                    poll._dbus_pack_header_field(rf, 5, "u", serial)
                    poll._dbus_pack_header_field(rf, 8, "g", "s")
                    rh = bytearray(struct.pack("<BBBBIII", ord("l"), 2, 0, 1, len(hb), 1, len(rf)))
                    rh.extend(rf)
                    poll._dbus_align(rh, 8)
                    rh.extend(hb)
                    conn.sendall(bytes(rh))
                elif b"Notify\x00" in fields:
                    hang_hits[0] += 1
                    # Stall without replying until test finishes.
                    stop_hang.wait(timeout=5.0)
                    return
        except (EOFError, OSError):
            pass


hang_thread = threading.Thread(target=_hang_dbus, daemon=True)
hang_thread.start()

old_dbus = os.environ.get("DBUS_SESSION_BUS_ADDRESS")
os.environ["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=" + hang_sock
poll.NOTIFY_TIMEOUT = 5.0
poll._start_deadline(0.6)
t0 = time.monotonic()
poll.notify([
    {"requested_by": "requester", "title": "Item 1", "year": "2026", "seasons": ""},
    {"requested_by": "requester", "title": "Item 2", "year": "2026", "seasons": ""},
    {"requested_by": "requester", "title": "Item 3", "year": "2026", "seasons": ""},
])
elapsed_notify = time.monotonic() - t0
poll._disarm_alarm()
stop_hang.set()
hang_thread.join(timeout=2)
hang_srv.close()
if old_dbus is None:
    os.environ.pop("DBUS_SESSION_BUS_ADDRESS", None)
else:
    os.environ["DBUS_SESSION_BUS_ADDRESS"] = old_dbus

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
    "notify_stopped_on_timeout": hang_hits[0] == 1,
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
check "hung D-Bus notification daemon bounded by remaining poll deadline" "True" "$(get_d notify_bounded_time)"
check "hung D-Bus notification daemon aborts remaining toasts after first timeout" "True" "$(get_d notify_stopped_on_timeout)"

echo "QML worker watchdog and read-only UI contract:"
check "SeerrService.qml defines maxItems" "present" "$(grep -q 'readonly property int maxItems: 50' "$PLUGIN/SeerrService.qml" && echo present || echo missing)"
check "SeerrService.qml slices requests to maxItems" "present" "$(grep -q 'items.slice(0, svc.maxItems)' "$PLUGIN/SeerrService.qml" && echo present || echo missing)"
check "SeerrService.qml sanitizes items defensively" "present" "$(grep -q 'svc.sanitizeItems(' "$PLUGIN/SeerrService.qml" && echo present || echo missing)"
check "SeerrService.qml defines pollWatchdog timer" "present" "$(grep -q 'id: pollWatchdog' "$PLUGIN/SeerrService.qml" && echo present || echo missing)"
check "SeerrService.qml stops poll on watchdog timeout" "present" "$(grep -q 'poll.running = false' "$PLUGIN/SeerrService.qml" && echo present || echo missing)"
check "SeerrService.qml restarts pollWatchdog in refresh()" "present" "$(grep -q 'pollWatchdog.restart()' "$PLUGIN/SeerrService.qml" && echo present || echo missing)"
check "SeerrService.qml queues refresh when poll already running" "present" "$(grep -q 'svc.refreshQueued = true' "$PLUGIN/SeerrService.qml" && echo present || echo missing)"
check "SeerrService.qml has onExited fallback on poll process" "1" "$(grep -c 'onExited:' "$PLUGIN/SeerrService.qml")"
check "SeerrService.qml never invokes poll with --notify" "absent" "$(grep -q '"--notify"' "$PLUGIN/SeerrService.qml" && echo present || echo absent)"
check "SeerrService.qml stages notifications via --stage-notify" "present" "$(grep -q '"--stage-notify"' "$PLUGIN/SeerrService.qml" && echo present || echo missing)"
check "SeerrService.qml dispatches via dispatch-notify" "present" "$(grep -q '"dispatch-notify"' "$PLUGIN/SeerrService.qml" && echo present || echo missing)"
check "SeerrService.qml cancels via cancel-notify on opt-out" "present" "$(grep -q '"cancel-notify"' "$PLUGIN/SeerrService.qml" && echo present || echo missing)"
check "SeerrService.qml defines onNotifyOnNewChanged" "present" "$(grep -q 'onNotifyOnNewChanged' "$PLUGIN/SeerrService.qml" && echo present || echo missing)"
check "SeerrService.qml removes actionWatchdog" "absent" "$(grep -q 'actionWatchdog' "$PLUGIN/SeerrService.qml" && echo present || echo absent)"
check "SeerrService.qml removes act()/approve()/decline()" "absent" "$(grep -qE 'function (act|approve|decline)\(' "$PLUGIN/SeerrService.qml" && echo present || echo absent)"
check "Panel.qml removes seerr.approve/seerr.decline" "absent" "$(grep -qE 'seerr\.(approve|decline)' "$PLUGIN/Panel.qml" && echo present || echo absent)"
check "Panel.qml offers Review in Seerr button" "present" "$(grep -q 'tooltipText: "Review in Seerr"' "$PLUGIN/Panel.qml" && echo present || echo missing)"
check "poll.py removes POST and act()" "absent" "$(grep -qE 'method="POST"|def act\(' "$PLUGIN/poll.py" && echo present || echo absent)"
check "poll.py removes notify-send and subprocess" "absent" "$(grep -qE 'notify-send|^[[:space:]]*(import|from)[[:space:]]+subprocess\b' "$PLUGIN/poll.py" && echo present || echo absent)"
check "Panel.qml guards openUrlExternally to https" "present" "$(grep -q 'if (/\^https:\\/\\//i\.test(modelData\.web_url))' "$PLUGIN/Panel.qml" && echo present || echo missing)"
check "Panel.qml bounds poster decode height" "present" "$(grep -q 'sourceSize.height: Style.space(138)' "$PLUGIN/Panel.qml" && echo present || echo missing)"
check "Panel.qml gates Repeater model on root.opened" "present" "$(grep -q 'model: root.opened ? seerr.requests : \[\]' "$PLUGIN/Panel.qml" && echo present || echo missing)"
check "Panel.qml gates poster Loader on opened, opt-in showPosters, and local cache file" "present" "$(grep -q 'active: root.opened && root.showPosters && row.validPosterFile' "$PLUGIN/Panel.qml" && echo present || echo missing)"
check "Panel.qml never loads remote poster URLs directly in QML Image" "absent" "$(grep -q 'modelData\.poster.*:' "$PLUGIN/Panel.qml" && echo present || echo absent)"
check "Panel.qml defaults showPosters to false" "present" "$(grep -q '? !!root.settings.showPosters : false' "$PLUGIN/Panel.qml" && echo present || echo missing)"
check "SeerrService.qml fetches posters out-of-process via fetch-posters" "present" "$(grep -q '"fetch-posters"' "$PLUGIN/SeerrService.qml" && echo present || echo missing)"
check "SeerrService.qml defines posterWatchdog timer" "present" "$(grep -q 'id: posterWatchdog' "$PLUGIN/SeerrService.qml" && echo present || echo missing)"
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
