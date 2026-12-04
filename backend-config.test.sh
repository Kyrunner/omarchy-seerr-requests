#!/usr/bin/env bash
# Config parsing and credential handling for backend.sh.
#
#   bash backend-config.test.sh
#
# Runs against a stub Seerr on localhost, so it needs no real server and no
# credentials. The stub records the X-Api-Key it was sent, which is the only way
# to prove the key reaching the wire is the key in the config file -- the bug
# this suite exists for sent a *different field's value* as the key and got a
# plausible-looking "auth failed" back.
set -u

PLUGIN="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK="$(mktemp -d)"
trap 'kill ${STUB_PID:-} 2>/dev/null; rm -rf "$WORK"' EXIT
export XDG_STATE_HOME="$WORK/state"   # keep the poll's seen-set out of the real one

PORT="${SEERR_TEST_PORT:-8791}"
GOOD_KEY="realkey-abcdef0123456789"
export STUB_KEY="$GOOD_KEY" STUB_LOG="$WORK/seen-key.txt" STUB_PORT="$PORT"

# One plain stub, three TLS stubs (trusted, untrusted rogue, and trusted-but-wrong-host),
# and three hostile plain stubs: a redirector, the host it redirects to, and a server
# that answers with more bytes than any real reply.
# The trusted TLS cert is self-signed for 127.0.0.1 and bundled into SSL_CERT_FILE
# along with a cert for other.example (testing hostname verification separately from
# CA trust). The rogue TLS cert is omitted from SSL_CERT_FILE to test CA rejection.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=127.0.0.1" \
  -addext "subjectAltName=IP:127.0.0.1" -keyout "$WORK/key.pem" -out "$WORK/cert.pem" >/dev/null 2>&1
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=127.0.0.1" \
  -addext "subjectAltName=IP:127.0.0.1" -keyout "$WORK/rogue-key.pem" -out "$WORK/rogue-cert.pem" >/dev/null 2>&1
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=other.example" \
  -addext "subjectAltName=DNS:other.example" -keyout "$WORK/wronghost-key.pem" -out "$WORK/wronghost-cert.pem" >/dev/null 2>&1
cat "$WORK/cert.pem" "$WORK/wronghost-cert.pem" > "$WORK/bundle.pem"
export SSL_CERT_FILE="$WORK/bundle.pem"
export STUB_CERT="$WORK/cert.pem" STUB_CERTKEY="$WORK/key.pem"
export ROGUE_CERT="$WORK/rogue-cert.pem" ROGUE_CERTKEY="$WORK/rogue-key.pem"
export WRONGHOST_CERT="$WORK/wronghost-cert.pem" WRONGHOST_CERTKEY="$WORK/wronghost-key.pem"
TLS_PORT=$((PORT + 10)); REDIR_PORT=$((PORT + 11)); CATCH_PORT=$((PORT + 12)); BIG_PORT=$((PORT + 13))
ROGUE_TLS_PORT=$((PORT + 14)); WRONGHOST_TLS_PORT=$((PORT + 15))
export TLS_PORT REDIR_PORT CATCH_PORT BIG_PORT ROGUE_TLS_PORT WRONGHOST_TLS_PORT
export CATCH_LOG="$WORK/caught-key.txt" ROGUE_LOG="$WORK/rogue-key.txt"

python3 - <<'PY' &
import http.server, json, os, ssl, threading
KEY = os.environ["STUB_KEY"]; LOG = os.environ["STUB_LOG"]; CATCH_LOG = os.environ["CATCH_LOG"]; ROGUE_LOG = os.environ["ROGUE_LOG"]


def reply(h, code, body):
    h.send_response(code)
    h.send_header("Content-Type", "application/json")
    h.send_header("Content-Length", str(len(body)))
    h.end_headers()
    h.wfile.write(body)


REQ7 = {
    "id": 7,
    "status": 1,
    "type": "movie",
    "is4k": False,
    "media": {"tmdbId": 100, "mediaType": "movie"},
    "requestedBy": {"id": 1, "displayName": "user"},
    "seasons": [],
    "updatedAt": "2026-08-09T13:38:48.000Z",
}


class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        got = self.headers.get("X-Api-Key", "")
        with open(LOG, "w") as f:
            f.write(got)
        if got != KEY:
            return reply(self, 401, json.dumps({}).encode())
        if self.path == "/api/v1/request/7":
            return reply(self, 200, json.dumps(REQ7).encode())
        reply(self, 200, json.dumps({"pending": 0}).encode())

    def do_POST(self):
        got = self.headers.get("X-Api-Key", "")
        with open(LOG, "w") as f:
            f.write(got)
        ok = got == KEY and self.path.startswith("/api/v1/request/")
        status = 3 if self.path.endswith("/decline") else 2
        reply(self, 200 if ok else 401, json.dumps({"id": 7, "status": status}).encode())

    def log_message(self, *a):
        pass


class Redirect(H):
    def _go(self):
        self.send_response(302)
        self.send_header("Location", "http://127.0.0.1:%s%s" % (os.environ["CATCH_PORT"], self.path))
        self.send_header("Content-Length", "0")
        self.end_headers()
    do_GET = do_POST = _go


class Catch(H):
    def _got(self):
        with open(CATCH_LOG, "w") as f:
            f.write(self.headers.get("X-Api-Key", ""))
        reply(self, 200, json.dumps({"pending": 0, "id": 7, "status": 2}).encode())
    do_GET = do_POST = _got


class Big(H):
    def do_GET(self):
        try:
            reply(self, 200, b'{"pending": 0, "pad": "' + b"x" * (5 * 1024 * 1024) + b'"}')
        except (BrokenPipeError, ConnectionResetError):
            pass


class RogueTLS(H):
    def _got(self):
        with open(ROGUE_LOG, "w") as f:
            f.write(self.headers.get("X-Api-Key", ""))
        reply(self, 200, json.dumps({"pending": 0, "id": 7, "status": 2}).encode())
    do_GET = do_POST = _got


def serve(port, handler, cert=None, key=None):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", int(port)), handler)
    if cert and key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()


serve(os.environ["STUB_PORT"], H)
serve(os.environ["TLS_PORT"], H, os.environ["STUB_CERT"], os.environ["STUB_CERTKEY"])
serve(os.environ["ROGUE_TLS_PORT"], RogueTLS, os.environ["ROGUE_CERT"], os.environ["ROGUE_CERTKEY"])
serve(os.environ["WRONGHOST_TLS_PORT"], RogueTLS, os.environ["WRONGHOST_CERT"], os.environ["WRONGHOST_CERTKEY"])
serve(os.environ["REDIR_PORT"], Redirect)
serve(os.environ["CATCH_PORT"], Catch)
serve(os.environ["BIG_PORT"], Big)
threading.Event().wait()
PY
STUB_PID=$!

for p in "$PORT" "$TLS_PORT" "$ROGUE_TLS_PORT" "$WRONGHOST_TLS_PORT" "$REDIR_PORT" "$CATCH_PORT" "$BIG_PORT"; do
  for _ in $(seq 30); do
    (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null && break
    read -r -t 0.1 < /dev/zero 2>/dev/null || true
  done
done

pass=0
fail=0

run() { # name, expected-substring, config-json ("" means no config file at all), [backend args...]
  local name="$1" want="$2" cfg="$3" out
  shift 3
  rm -f "$WORK/seen-key.txt"
  if [ -z "$cfg" ]; then rm -f "$WORK/config.json"; else printf '%s' "$cfg" >"$WORK/config.json"; fi
  out=$(OMARCHY_SEERR_CONFIG="$WORK/config.json" "$PLUGIN/backend.sh" "$@" 2>&1)
  if [[ "$out" == *"$want"* ]]; then
    pass=$((pass + 1)); printf '  ok    %s\n' "$name"
  else
    fail=$((fail + 1)); printf '  FAIL  %s\n        want %s\n        got  %s\n' "$name" "$want" "$out"
  fi
}

U="http://127.0.0.1:$PORT"
UT="https://127.0.0.1:$TLS_PORT"    # verified HTTPS endpoint
UT_ROGUE="https://127.0.0.1:$ROGUE_TLS_PORT"
UT_WRONGHOST="https://127.0.0.1:$WRONGHOST_TLS_PORT"
UR="http://127.0.0.1:$REDIR_PORT"
UB="http://127.0.0.1:$BIG_PORT"

echo "config errors are reported as config errors:"
run "missing file"           '"error":"not configured"' ""
run "unparseable JSON"       '"error":"bad config"'     '{"url": '
run "not a JSON object"      '"error":"bad config"'     '["url","key"]'
# The regression. An absent api_key once collapsed the field split and put
# web_base in the key's place, which the server rejected as "auth failed".
run "api_key absent"         '"error":"bad config"'     "{\"url\":\"$U\",\"web_base\":\"https://web.example\"}"
run "api_key empty"          '"error":"bad config"'     "{\"url\":\"$U\",\"api_key\":\"\",\"web_base\":\"https://web.example\"}"
run "api_key null"           '"error":"bad config"'     "{\"url\":\"$U\",\"api_key\":null,\"web_base\":\"https://web.example\"}"
run "url absent"             '"error":"bad config"'     "{\"api_key\":\"$GOOD_KEY\"}"
run "url empty"              '"error":"bad config"'     "{\"url\":\"\",\"api_key\":\"$GOOD_KEY\"}"
run "url with newline"       '"error":"bad config"'     "{\"url\":\"$U\\ninjected\",\"api_key\":\"$GOOD_KEY\"}"
run "api_key with newline"   '"error":"bad config"'     "{\"url\":\"$U\",\"api_key\":\"foo\\nbar\"}"
run "api_key with CR"        '"error":"bad config"'     "{\"url\":\"$U\",\"api_key\":\"foo\\rbar\"}"
run "api_key with NUL"       '"error":"bad config"'     "{\"url\":\"$U\",\"api_key\":\"foo\\u0000bar\"}"
run "non-string api_key"     '"error":"bad config"'     "{\"url\":\"$U\",\"api_key\":12345}"
run "non-string web_base"    '"error":"bad config"'     "{\"url\":\"$U\",\"api_key\":\"$GOOD_KEY\",\"web_base\":true}"
run "non-string public_url"  '"error":"bad config"'     "{\"url\":\"$U\",\"api_key\":\"$GOOD_KEY\",\"public_url\":[\"x\"]}"

# FIFO and directory config paths must be rejected immediately without blocking.
mkfifo "$WORK/cfg.fifo"
out_fifo=$(OMARCHY_SEERR_CONFIG="$WORK/cfg.fifo" "$PLUGIN/backend.sh" 2>&1)
if [[ "$out_fifo" == *'"error":"bad config"'* ]]; then
  pass=$((pass + 1)); echo "  ok    FIFO config path rejected without blocking"
else
  fail=$((fail + 1)); echo "  FAIL  FIFO config path: got $out_fifo"
fi
mkdir -p "$WORK/cfg.dir"
out_dir=$(OMARCHY_SEERR_CONFIG="$WORK/cfg.dir" "$PLUGIN/backend.sh" 2>&1)
if [[ "$out_dir" == *'"error":"bad config"'* ]]; then
  pass=$((pass + 1)); echo "  ok    directory config path rejected"
else
  fail=$((fail + 1)); echo "  FAIL  directory config path: got $out_dir"
fi

echo "credentials:"
run "a wrong key is still an auth failure" '"error": "auth failed"' "{\"url\":\"$U\",\"api_key\":\"nope\"}"
run "valid config polls"     '"ok": true' "{\"url\":\"$U\",\"api_key\":\"$GOOD_KEY\",\"web_base\":\"https://web.example\"}"
if [ "$(cat "$WORK/seen-key.txt" 2>/dev/null)" = "$GOOD_KEY" ]; then
  pass=$((pass + 1)); echo "  ok    the key on the wire is the key in the file"
else
  fail=$((fail + 1)); echo "  FAIL  sent '$(cat "$WORK/seen-key.txt" 2>/dev/null)' instead of the configured key"
fi
run "key pasted with stray whitespace" '"ok": true' "{\"url\":\"$U\",\"api_key\":\"  $GOOD_KEY \\n\"}"
run "web_base absent falls back to url" '"ok": true' "{\"url\":\"$U\",\"api_key\":\"$GOOD_KEY\"}"
run "trailing slash on url"  '"ok": true' "{\"url\":\"$U/\",\"api_key\":\"$GOOD_KEY\"}"

# Nothing listens on port 1, so the LAN address fails fast and deterministically.
DEAD="http://127.0.0.1:1"
ENDPOINT="$WORK/state/omarchy-seerr/endpoint.json"

origin_id() {
  python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.argv[1].encode()).hexdigest()[:32])' "$1"
}
REQ7_HASH=$(PYTHONPATH="$PLUGIN" python3 -B - <<'PY'
import poll
print(poll.request_fingerprint({
    "id": 7,
    "status": 1,
    "type": "movie",
    "is4k": False,
    "media": {"tmdbId": 100, "mediaType": "movie"},
    "requestedBy": {"id": 1, "displayName": "user"},
    "seasons": [],
    "updatedAt": "2026-08-09T13:38:48.000Z",
}))
PY
)
DEAD_ORIGIN=$(origin_id "$DEAD")
PUB_ORIGIN=$(origin_id "$UT")
UR_ORIGIN=$(origin_id "$UR")
PRIV_ORIGIN=$(origin_id "http://10.0.0.10:5055")
ROGUE_ORIGIN=$(origin_id "$UT_ROGUE")

echo "endpoint fallback:"
rm -f "$ENDPOINT"
run "LAN dead, public_url answers" '"endpoint": "public"' "{\"url\":\"$DEAD\",\"api_key\":\"$GOOD_KEY\",\"public_url\":\"$UT\"}"
if grep -q '"which": *"public"' "$ENDPOINT" 2>/dev/null; then
  pass=$((pass + 1)); echo "  ok    the public choice is remembered for the next poll"
else
  fail=$((fail + 1)); echo "  FAIL  endpoint.json does not record the public choice: $(cat "$ENDPOINT" 2>/dev/null)"
fi
run "bare approve request id is refused even with sticky public state" '"error":"missing endpoint origin"' "{\"url\":\"$DEAD\",\"api_key\":\"$GOOD_KEY\",\"public_url\":\"$UT\"}" approve 7
if [ ! -e "$WORK/seen-key.txt" ]; then
  pass=$((pass + 1)); echo "  ok    bare approve id never touched the network"
else
  fail=$((fail + 1)); echo "  FAIL  bare approve id sent a request to the server"
fi
run "approve with endpoint only (no origin_id) is refused pre-network" '"error":"missing endpoint origin"' "{\"url\":\"$DEAD\",\"api_key\":\"$GOOD_KEY\",\"public_url\":\"$UT\"}" approve 7 public
if [ ! -e "$WORK/seen-key.txt" ]; then
  pass=$((pass + 1)); echo "  ok    endpoint-only approve never touched the network"
else
  fail=$((fail + 1)); echo "  FAIL  endpoint-only approve sent a request to the server"
fi
run "approve without request_hash is refused pre-network" '"error":"missing request fingerprint"' "{\"url\":\"$DEAD\",\"api_key\":\"$GOOD_KEY\",\"public_url\":\"$UT\"}" approve 7 public "$PUB_ORIGIN"
if [ ! -e "$WORK/seen-key.txt" ]; then
  pass=$((pass + 1)); echo "  ok    approve without request_hash never touched the network"
else
  fail=$((fail + 1)); echo "  FAIL  approve without request_hash sent a request to the server"
fi
rm -f "$ENDPOINT"
run "pinned LAN action never fails over from dead LAN to public_url" '"error":"unreachable"' "{\"url\":\"$DEAD\",\"api_key\":\"$GOOD_KEY\",\"public_url\":\"$UT\"}" approve 7 lan "$DEAD_ORIGIN" "$REQ7_HASH"
if [ ! -e "$WORK/seen-key.txt" ]; then
  pass=$((pass + 1)); echo "  ok    public_url never received a failed-over POST"
else
  fail=$((fail + 1)); echo "  FAIL  public_url unexpectedly received a POST after LAN failure"
fi
run "pinned action targets public directly with matching origin_id and request_hash" '"ok":true,"id":7,"action":"approve"' "{\"url\":\"$DEAD\",\"api_key\":\"$GOOD_KEY\",\"public_url\":\"$UT\"}" approve 7 public "$PUB_ORIGIN" "$REQ7_HASH"
run "pinned action rejects mismatched origin_id pre-network" '"error":"endpoint changed"' "{\"url\":\"$DEAD\",\"api_key\":\"$GOOD_KEY\",\"public_url\":\"$UT\"}" approve 7 public "00000000000000000000000000000000" "$REQ7_HASH"
if [ ! -e "$WORK/seen-key.txt" ]; then
  pass=$((pass + 1)); echo "  ok    mismatched origin_id never touched the network"
else
  fail=$((fail + 1)); echo "  FAIL  mismatched origin_id sent a request to the server"
fi
rm -f "$ENDPOINT"
run "public_url defaults to web_base" '"endpoint": "public"' "{\"url\":\"$DEAD\",\"api_key\":\"$GOOD_KEY\",\"web_base\":\"$UT\"}"
rm -f "$ENDPOINT"
run "LAN alive is reported as lan"  '"endpoint": "lan"' "{\"url\":\"$U\",\"api_key\":\"$GOOD_KEY\",\"public_url\":\"$DEAD\"}"
run "no public_url: LAN dead is still unreachable" '"error": "unreachable"' "{\"url\":\"$DEAD\",\"api_key\":\"$GOOD_KEY\"}"
# A wrong key must never fail over: retrying bad credentials against a public
# edge is how you get banned by your own rate limiter.
run "a wrong key does not fail over" '"error": "auth failed"' "{\"url\":\"$U\",\"api_key\":\"nope\",\"public_url\":\"$DEAD\"}"

# Marketplace review (2026-09-11): the key must never follow a redirect, never
# travel to a public address over plain HTTP, and a reply is capped in size
# before it is parsed.
echo "public address safety:"
rm -f "$ENDPOINT"
run "an http:// public_url is refused" '"error": "public_url must be https"' "{\"url\":\"$DEAD\",\"api_key\":\"$GOOD_KEY\",\"public_url\":\"$U\"}"
if [ ! -e "$WORK/seen-key.txt" ]; then
  pass=$((pass + 1)); echo "  ok    the key was never sent to the plain-HTTP public address"
else
  fail=$((fail + 1)); echo "  FAIL  the key reached a plain-HTTP public address"
fi
rm -f "$ENDPOINT" "$CATCH_LOG"
run "a redirect is refused, not followed" '"error": "http 302"' "{\"url\":\"$UR\",\"api_key\":\"$GOOD_KEY\"}"
run "an action refuses a redirect too" '"error":"http 302"' "{\"url\":\"$UR\",\"api_key\":\"$GOOD_KEY\"}" approve 7 lan "$UR_ORIGIN" "$REQ7_HASH"
if [ ! -e "$CATCH_LOG" ]; then
  pass=$((pass + 1)); echo "  ok    the redirect target never received the key"
else
  fail=$((fail + 1)); echo "  FAIL  the redirect target received the key: '$(cat "$CATCH_LOG")'"
fi
rm -f "$ENDPOINT"
run "an oversized response is refused" '"error": "response too large"' "{\"url\":\"$UB\",\"api_key\":\"$GOOD_KEY\"}"

echo "non-loopback verified-HTTPS and loopback-only HTTP safety:"
rm -f "$ENDPOINT"
LOOPBACK_ERR='"error": "url must be https unless it is a loopback address"'
LOOPBACK_ACT_ERR='"error":"url must be https unless it is a loopback address"'
run "an RFC 1918 10/8 literal IP over http:// is refused" "$LOOPBACK_ERR" "{\"url\":\"http://10.0.0.10:5055\",\"api_key\":\"$GOOD_KEY\"}"
run "an RFC 1918 172.16/12 literal IP over http:// is refused" "$LOOPBACK_ERR" "{\"url\":\"http://172.16.0.10:5055\",\"api_key\":\"$GOOD_KEY\"}"
run "an RFC 1918 192.168/16 literal IP over http:// is refused" "$LOOPBACK_ERR" "{\"url\":\"http://192.168.50.10:5055\",\"api_key\":\"$GOOD_KEY\"}"
run "a CGNAT 100.64/10 literal IP over http:// is refused" "$LOOPBACK_ERR" "{\"url\":\"http://100.64.0.10:5055\",\"api_key\":\"$GOOD_KEY\"}"
run "a link-local literal IP over http:// is refused" "$LOOPBACK_ERR" "{\"url\":\"http://169.254.1.10:5055\",\"api_key\":\"$GOOD_KEY\"}"
run "an IPv6 ULA literal IP over http:// is refused" "$LOOPBACK_ERR" "{\"url\":\"http://[fc00::1]:5055\",\"api_key\":\"$GOOD_KEY\"}"
run "an IPv6 link-local literal IP over http:// is refused" "$LOOPBACK_ERR" "{\"url\":\"http://[fe80::1]:5055\",\"api_key\":\"$GOOD_KEY\"}"
run "a public literal IP in url over http:// is refused" "$LOOPBACK_ERR" "{\"url\":\"http://203.0.113.10:5055\",\"api_key\":\"$GOOD_KEY\"}"
run "an action refuses a private literal IP over http://" "$LOOPBACK_ACT_ERR" "{\"url\":\"http://10.0.0.10:5055\",\"api_key\":\"$GOOD_KEY\"}" approve 7 lan "$PRIV_ORIGIN" "$REQ7_HASH"
run "a non-http scheme in url is refused" "$LOOPBACK_ERR" "{\"url\":\"file:///etc/passwd\",\"api_key\":\"$GOOD_KEY\"}"
run "url with userinfo is refused" '"error": "url must not contain credentials"' "{\"url\":\"https://user:pass@127.0.0.1:$TLS_PORT\",\"api_key\":\"$GOOD_KEY\"}"
run "url with query is refused" '"error": "url must not contain query or fragment"' "{\"url\":\"https://127.0.0.1:$TLS_PORT?a=1\",\"api_key\":\"$GOOD_KEY\"}"
run "url with fragment is refused" '"error": "url must not contain query or fragment"' "{\"url\":\"https://127.0.0.1:$TLS_PORT#frag\",\"api_key\":\"$GOOD_KEY\"}"
run "url with invalid port is refused" '"error": "invalid url"' "{\"url\":\"https://127.0.0.1:99999\",\"api_key\":\"$GOOD_KEY\"}"
run "plain-HTTP private url is refused even when public_url is set" "$LOOPBACK_ERR" "{\"url\":\"http://10.0.0.10:5055\",\"api_key\":\"$GOOD_KEY\",\"public_url\":\"$UT\"}"
# Expired sticky public choice triggering automatic LAN re-probe must still refuse
# a plain-HTTP private LAN URL before touching the network.
mkdir -p "$(dirname "$ENDPOINT")"
printf '{"which":"public","since":0}\n' > "$ENDPOINT"
run "LAN re-probe refuses plain-HTTP private url" "$LOOPBACK_ERR" "{\"url\":\"http://10.0.0.10:5055\",\"api_key\":\"$GOOD_KEY\",\"public_url\":\"$UT\"}"

echo "verified HTTPS enforcement:"
rm -f "$ENDPOINT" "$ROGUE_LOG"
run "a verified https:// url is accepted" '"ok": true' "{\"url\":\"$UT\",\"api_key\":\"$GOOD_KEY\"}"
run "an untrusted TLS cert is rejected" '"error": "tls verify failed"' "{\"url\":\"$UT_ROGUE\",\"api_key\":\"$GOOD_KEY\"}"
run "an action rejects an untrusted TLS cert" '"error":"tls verify failed"' "{\"url\":\"$UT_ROGUE\",\"api_key\":\"$GOOD_KEY\"}" approve 7 lan "$ROGUE_ORIGIN" "$REQ7_HASH"
run "a trusted cert with mismatched hostname is rejected" '"error": "tls verify failed"' "{\"url\":\"$UT_WRONGHOST\",\"api_key\":\"$GOOD_KEY\"}"
if [ ! -e "$ROGUE_LOG" ]; then
  pass=$((pass + 1)); echo "  ok    the key was never sent over unverified or mismatched TLS"
else
  fail=$((fail + 1)); echo "  FAIL  the key reached an unverified TLS peer: '$(cat "$ROGUE_LOG")'"
fi

# Automatic LAN re-probing when away from home: a rogue device answering HTTPS on
# the LAN address fails TLS verification before X-Api-Key is sent, and falls back
# cleanly to the verified public_url.
rm -f "$ROGUE_LOG"
mkdir -p "$(dirname "$ENDPOINT")"
printf '{"which":"public","since":0}\n' > "$ENDPOINT"
run "LAN HTTPS re-probe rejects rogue cert and falls back to public_url" '"endpoint": "public"' "{\"url\":\"$UT_ROGUE\",\"api_key\":\"$GOOD_KEY\",\"public_url\":\"$UT\"}"
if [ ! -e "$ROGUE_LOG" ]; then
  pass=$((pass + 1)); echo "  ok    LAN re-probe never sent the key to the rogue HTTPS peer"
else
  fail=$((fail + 1)); echo "  FAIL  LAN re-probe leaked the key to a rogue HTTPS peer"
fi

echo "proxy refusal:"
if SEERR_API_KEY="$GOOD_KEY" SSL_CERT_FILE="$SSL_CERT_FILE" python3 -B - "$PLUGIN" "$TLS_PORT" "$PORT" "$GOOD_KEY" "$WORK" <<'PY'
import json, os, socket, subprocess, sys, threading, urllib.request
sys.path.insert(0, sys.argv[1])
tls_port, plain_port, key, work = int(sys.argv[2]), int(sys.argv[3]), sys.argv[4], sys.argv[5]
import poll

proxy_hits = []
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 0))
proxy_port = srv.getsockname()[1]
srv.listen(5)

def accept_loop():
    srv.settimeout(0.5)
    while not stop.is_set():
        try:
            conn, _ = srv.accept()
            proxy_hits.append(conn.recv(1024))
            conn.close()
        except socket.timeout:
            pass
        except OSError:
            break

stop = threading.Event()
t = threading.Thread(target=accept_loop, daemon=True)
t.start()

cfg = os.path.join(work, "proxy-cfg.json")
with open(cfg, "w") as f:
    json.dump({"url": "https://127.0.0.1:%d" % tls_port, "api_key": key, "public_url": ""}, f)

env = os.environ.copy()
env["OMARCHY_SEERR_CONFIG"] = cfg
env["XDG_STATE_HOME"] = os.path.join(work, "proxy-state")
env["HTTPS_PROXY"] = "http://127.0.0.1:%d" % proxy_port
env["HTTP_PROXY"] = "http://127.0.0.1:%d" % proxy_port
env["https_proxy"] = "http://127.0.0.1:%d" % proxy_port
env["http_proxy"] = "http://127.0.0.1:%d" % proxy_port

res = subprocess.run([os.path.join(sys.argv[1], "backend.sh")], env=env, capture_output=True, text=True, timeout=10)
stop.set()
srv.close()
assert res.returncode == 0, "rc=%d out=%s err=%s" % (res.returncode, res.stdout, res.stderr)
payload = json.loads(res.stdout)
assert payload["ok"] is True
assert not proxy_hits, "HTTPS_PROXY received traffic: %r" % (proxy_hits,)

# Explicit proxy on Request is also refused in both HTTP and HTTPS handlers.
for scheme, p, handler in (
    ("http", plain_port, poll._LoopbackHTTPHandler()),
    ("https", tls_port, poll._VerifiedHTTPSHandler()),
):
    req = urllib.request.Request("%s://127.0.0.1:%d/api/v1/request/count" % (scheme, p))
    req.set_proxy("127.0.0.1:%d" % proxy_port, scheme)
    try:
        if scheme == "http":
            handler.http_open(req)
        else:
            handler.https_open(req)
        raise AssertionError("expected EndpointRefused for proxied %s request" % scheme)
    except poll.EndpointRefused:
        pass
PY
then
  pass=$((pass + 1)); echo "  ok    HTTPS_PROXY/HTTP_PROXY ignored and proxied requests refused"
else
  fail=$((fail + 1)); echo "  FAIL  proxy refusal check failed"
fi

if SEERR_API_KEY="$GOOD_KEY" python3 - "$PLUGIN" "$PORT" "$GOOD_KEY" "$WORK/seen-key.txt" <<'PY'
import os, socket, sys
sys.path.insert(0, sys.argv[1])
port = int(sys.argv[2])
key = sys.argv[3]
seen_log = sys.argv[4]
import poll

orig = socket.getaddrinfo

def expect_refused(fake_infos, label):
    if os.path.exists(seen_log):
        os.unlink(seen_log)
    socket.getaddrinfo = lambda h, p, *a, **kw: fake_infos
    try:
        try:
            poll._call("lan", "http://box.local:%d" % port, "/api/v1/request/count", "GET", 2.0)
            raise AssertionError("%s: expected EndpointRefused" % label)
        except poll.EndpointRefused:
            pass
        assert not os.path.exists(seen_log), "%s: key was sent!" % label
    finally:
        socket.getaddrinfo = orig

expect_refused([(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", port))], "RFC 1918 10/8 DNS")
expect_refused([(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("172.16.0.5", port))], "RFC 1918 172.16/12 DNS")
expect_refused([(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.50.5", port))], "RFC 1918 192.168/16 DNS")
expect_refused([(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("100.64.0.5", port))], "CGNAT DNS")
expect_refused([(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.1.5", port))], "link-local DNS")
expect_refused([(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fc00::1", port, 0, 0))], "IPv6 ULA DNS")
expect_refused([(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fe80::1", port, 0, 0))], "IPv6 link-local DNS")
expect_refused([(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.5", port))], "public DNS")
expect_refused([
    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port)),
    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", port)),
], "mixed loopback+private DNS")
expect_refused([(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::ffff:10.0.0.5", port, 0, 0))], "ipv4-mapped private")
expect_refused([(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::ffff:8.8.8.8", port, 0, 0))], "ipv4-mapped public")
expect_refused([(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("0.0.0.0", port))], "unspecified 0.0.0.0")

if os.path.exists(seen_log):
    os.unlink(seen_log)
socket.getaddrinfo = lambda h, p, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]
try:
    res = poll._call("lan", "http://box.local:%d" % port, "/api/v1/request/count", "GET", 2.0)
    assert res == {"pending": 0}
    assert open(seen_log).read() == key
finally:
    socket.getaddrinfo = orig
PY
then
  pass=$((pass + 1)); echo "  ok    connection-level DNS loopback-only boundary enforced"
else
  fail=$((fail + 1)); echo "  FAIL  connection-level DNS loopback-only boundary check failed"
fi

echo
if [ "$fail" -eq 0 ]; then
  echo "backend config: all $pass assertions passed"
else
  echo "backend config: $fail of $((pass + fail)) failed"
fi
[ "$fail" -eq 0 ]
