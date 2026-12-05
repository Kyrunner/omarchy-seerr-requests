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

# One plain-HTTP trap stub (must never receive a request or API key), three TLS
# stubs (trusted, untrusted rogue, and trusted-but-wrong-host), and three hostile
# TLS stubs: a redirector, the host it redirects to, and a server that answers
# with more bytes than any real reply.
# The trusted TLS cert is self-signed for 127.0.0.1/localhost and bundled into
# SSL_CERT_FILE along with a cert for other.example (testing hostname verification
# separately from CA trust). The rogue TLS cert is omitted from SSL_CERT_FILE to
# test CA rejection.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=127.0.0.1" \
  -addext "subjectAltName=IP:127.0.0.1,DNS:localhost" -keyout "$WORK/key.pem" -out "$WORK/cert.pem" >/dev/null 2>&1
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=127.0.0.1" \
  -addext "subjectAltName=IP:127.0.0.1,DNS:localhost" -keyout "$WORK/rogue-key.pem" -out "$WORK/rogue-cert.pem" >/dev/null 2>&1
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
export CATCH_LOG="$WORK/caught-key.txt" ROGUE_LOG="$WORK/rogue-key.txt" PLAIN_LOG="$WORK/plain-key.txt"

python3 - <<'PY' &
import http.server, json, os, ssl, threading
KEY = os.environ["STUB_KEY"]; LOG = os.environ["STUB_LOG"]; CATCH_LOG = os.environ["CATCH_LOG"]; ROGUE_LOG = os.environ["ROGUE_LOG"]; PLAIN_LOG = os.environ["PLAIN_LOG"]


def reply(h, code, body):
    h.send_response(code)
    h.send_header("Content-Type", "application/json")
    h.send_header("Content-Length", str(len(body)))
    h.end_headers()
    h.wfile.write(body)


class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        got = self.headers.get("X-Api-Key", "")
        with open(LOG, "w") as f:
            f.write(got)
        if got != KEY:
            return reply(self, 401, json.dumps({}).encode())
        reply(self, 200, json.dumps({"pending": 0}).encode())

    def do_POST(self):
        with open(LOG, "w") as f:
            f.write(self.headers.get("X-Api-Key", ""))
        reply(self, 405, json.dumps({"error": "unexpected POST"}).encode())

    def log_message(self, *a):
        pass


class PlainTrap(H):
    def _got(self):
        with open(PLAIN_LOG, "w") as f:
            f.write(self.headers.get("X-Api-Key", ""))
        reply(self, 200, json.dumps({"pending": 0}).encode())
    do_GET = do_POST = _got


class Redirect(H):
    def _go(self):
        self.send_response(302)
        self.send_header("Location", "https://127.0.0.1:%s%s" % (os.environ["CATCH_PORT"], self.path))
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
        except OSError:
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


serve(os.environ["STUB_PORT"], PlainTrap)
serve(os.environ["TLS_PORT"], H, os.environ["STUB_CERT"], os.environ["STUB_CERTKEY"])
serve(os.environ["ROGUE_TLS_PORT"], RogueTLS, os.environ["ROGUE_CERT"], os.environ["ROGUE_CERTKEY"])
serve(os.environ["WRONGHOST_TLS_PORT"], RogueTLS, os.environ["WRONGHOST_CERT"], os.environ["WRONGHOST_CERTKEY"])
serve(os.environ["REDIR_PORT"], Redirect, os.environ["STUB_CERT"], os.environ["STUB_CERTKEY"])
serve(os.environ["CATCH_PORT"], Catch, os.environ["STUB_CERT"], os.environ["STUB_CERTKEY"])
serve(os.environ["BIG_PORT"], Big, os.environ["STUB_CERT"], os.environ["STUB_CERTKEY"])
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
  if [ -z "$cfg" ]; then
    rm -f "$WORK/config.json"
  else
    printf '%s' "$cfg" >"$WORK/config.json"
    chmod 0600 "$WORK/config.json"
  fi
  out=$(OMARCHY_SEERR_CONFIG="$WORK/config.json" "$PLUGIN/backend.sh" "$@" 2>&1)
  if [[ "$out" == *"$want"* ]]; then
    pass=$((pass + 1)); printf '  ok    %s\n' "$name"
  else
    fail=$((fail + 1)); printf '  FAIL  %s\n        want %s\n        got  %s\n' "$name" "$want" "$out"
  fi
}

U="https://127.0.0.1:$TLS_PORT"
U_HTTP="http://127.0.0.1:$PORT"
UT="https://127.0.0.1:$TLS_PORT"    # verified HTTPS endpoint
UT_ROGUE="https://127.0.0.1:$ROGUE_TLS_PORT"
UT_WRONGHOST="https://127.0.0.1:$WRONGHOST_TLS_PORT"
UR="https://127.0.0.1:$REDIR_PORT"
UB="https://127.0.0.1:$BIG_PORT"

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

echo "config file ownership and permissions:"
VALID_CFG="{\"url\":\"$U\",\"api_key\":\"$GOOD_KEY\",\"web_base\":\"https://web.example\"}"
for bad_mode in 0644 0640 0604 0660 0620 0602 0601 0700 0444 0440 1600 2600; do
  rm -f "$WORK/seen-key.txt" "$WORK/perm-cfg.json"
  printf '%s' "$VALID_CFG" >"$WORK/perm-cfg.json"
  chmod "$bad_mode" "$WORK/perm-cfg.json"
  out_perm=$(OMARCHY_SEERR_CONFIG="$WORK/perm-cfg.json" "$PLUGIN/backend.sh" 2>&1)
  rc_perm=$?
  if [ "$rc_perm" -ne 0 ] && [[ "$out_perm" == *'"error":"unsafe config permissions"'* ]] && [ ! -e "$WORK/seen-key.txt" ]; then
    pass=$((pass + 1)); printf '  ok    mode %s config rejected pre-network\n' "$bad_mode"
  else
    fail=$((fail + 1)); printf '  FAIL  mode %s config (rc=%s, seen=%s): got %s\n' "$bad_mode" "$rc_perm" "$([ -e "$WORK/seen-key.txt" ] && echo yes || echo no)" "$out_perm"
  fi
done

# Mode 0400 (read-only owner-only) is strictly private and accepted.
rm -f "$WORK/seen-key.txt" "$WORK/ro-cfg.json"
printf '%s' "$VALID_CFG" >"$WORK/ro-cfg.json"
chmod 0400 "$WORK/ro-cfg.json"
out_ro=$(OMARCHY_SEERR_CONFIG="$WORK/ro-cfg.json" "$PLUGIN/backend.sh" 2>&1)
rc_ro=$?
chmod 0600 "$WORK/ro-cfg.json"
if [ "$rc_ro" -eq 0 ] && [[ "$out_ro" == *'"ok": true'* ]] && [ "$(cat "$WORK/seen-key.txt" 2>/dev/null)" = "$GOOD_KEY" ]; then
  pass=$((pass + 1)); echo "  ok    mode 0400 owner-only config accepted"
else
  fail=$((fail + 1)); echo "  FAIL  mode 0400 config (rc=$rc_ro): got $out_ro"
fi

# Symlink pointing to a broadly readable target is rejected on the opened fd;
# symlink pointing to a private 0600 user-owned file is accepted.
rm -f "$WORK/seen-key.txt" "$WORK/link-target.json" "$WORK/link-cfg.json"
printf '%s' "$VALID_CFG" >"$WORK/link-target.json"
chmod 0644 "$WORK/link-target.json"
ln -s "$WORK/link-target.json" "$WORK/link-cfg.json"
out_link_bad=$(OMARCHY_SEERR_CONFIG="$WORK/link-cfg.json" "$PLUGIN/backend.sh" 2>&1)
rc_link_bad=$?
if [ "$rc_link_bad" -ne 0 ] && [[ "$out_link_bad" == *'"error":"unsafe config permissions"'* ]] && [ ! -e "$WORK/seen-key.txt" ]; then
  pass=$((pass + 1)); echo "  ok    symlink to mode 0644 config rejected pre-network"
else
  fail=$((fail + 1)); echo "  FAIL  symlink to 0644 (rc=$rc_link_bad): got $out_link_bad"
fi
chmod 0600 "$WORK/link-target.json"
out_link_ok=$(OMARCHY_SEERR_CONFIG="$WORK/link-cfg.json" "$PLUGIN/backend.sh" 2>&1)
rc_link_ok=$?
if [ "$rc_link_ok" -eq 0 ] && [[ "$out_link_ok" == *'"ok": true'* ]]; then
  pass=$((pass + 1)); echo "  ok    symlink to mode 0600 owner-only config accepted"
else
  fail=$((fail + 1)); echo "  FAIL  symlink to 0600 (rc=$rc_link_ok): got $out_link_ok"
fi

# Wrong owner is rejected even when mode is strictly 0600 (via sitecustomize
# shifting os.geteuid on the opened-fd fstat check).
mkdir -p "$WORK/site_uid"
cat >"$WORK/site_uid/sitecustomize.py" <<'PY'
import os
_real_geteuid = os.geteuid
os.geteuid = lambda: _real_geteuid() + 1
PY
rm -f "$WORK/seen-key.txt"
out_uid=$(PYTHONPATH="$WORK/site_uid" OMARCHY_SEERR_CONFIG="$WORK/link-target.json" "$PLUGIN/backend.sh" 2>&1)
rc_uid=$?
if [ "$rc_uid" -ne 0 ] && [[ "$out_uid" == *'"error":"unsafe config permissions"'* ]] && [ ! -e "$WORK/seen-key.txt" ]; then
  pass=$((pass + 1)); echo "  ok    non-owner config rejected even with mode 0600"
else
  fail=$((fail + 1)); echo "  FAIL  non-owner 0600 config (rc=$rc_uid): got $out_uid"
fi

if [ "$(id -u)" -ne 0 ] && [ -r /etc/hosts ]; then
  out_etc=$(OMARCHY_SEERR_CONFIG="/etc/hosts" "$PLUGIN/backend.sh" 2>&1)
  rc_etc=$?
  if [ "$rc_etc" -ne 0 ] && [[ "$out_etc" == *'"error":"unsafe config permissions"'* ]]; then
    pass=$((pass + 1)); echo "  ok    root-owned readable file rejected as unsafe config permissions"
  else
    fail=$((fail + 1)); echo "  FAIL  root-owned file (rc=$rc_etc): got $out_etc"
  fi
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
DEAD="https://127.0.0.1:1"
ENDPOINT="$WORK/state/omarchy-seerr/endpoint.json"

echo "read-only command enforcement:"
run "approve subcommand is refused pre-network" '"error":"unknown command"' "{\"url\":\"$U\",\"api_key\":\"$GOOD_KEY\"}" approve 7
if [ ! -e "$WORK/seen-key.txt" ]; then
  pass=$((pass + 1)); echo "  ok    approve never touched the network"
else
  fail=$((fail + 1)); echo "  FAIL  approve sent a request to the server"
fi
run "decline subcommand is refused pre-network" '"error":"unknown command"' "{\"url\":\"$U\",\"api_key\":\"$GOOD_KEY\"}" decline 7
if [ ! -e "$WORK/seen-key.txt" ]; then
  pass=$((pass + 1)); echo "  ok    decline never touched the network"
else
  fail=$((fail + 1)); echo "  FAIL  decline sent a request to the server"
fi
run "malformed cancel-notify arg count is refused pre-network" '"error":"unknown command"' "{\"url\":\"$U\",\"api_key\":\"$GOOD_KEY\"}" cancel-notify onlyone
run "malformed cancel-notify session is refused pre-network" '"error": "invalid notify cancel"' "{\"url\":\"$U\",\"api_key\":\"$GOOD_KEY\"}" cancel-notify bad!sess 1
run "malformed dispatch-notify token is refused pre-network" '"error": "invalid notify dispatch"' "{\"url\":\"$U\",\"api_key\":\"$GOOD_KEY\"}" dispatch-notify shorttok 0123456789abcdef0123456789abcdef 0
run "malformed dispatch-notify epoch is refused pre-network" '"error": "invalid notify dispatch"' "{\"url\":\"$U\",\"api_key\":\"$GOOD_KEY\"}" dispatch-notify 0123456789abcdef0123456789abcdef 0123456789abcdef0123456789abcdef nope
run "malformed fetch-posters arg count is refused pre-network" '"error":"unknown command"' "{\"url\":\"$U\",\"api_key\":\"$GOOD_KEY\"}" fetch-posters extra
if [ ! -e "$WORK/seen-key.txt" ]; then
  pass=$((pass + 1)); echo "  ok    malformed notification/poster subcommands never touched the network"
else
  fail=$((fail + 1)); echo "  FAIL  malformed notification/poster subcommands sent a request to the server"
fi
# fetch-posters must work without config.json (never reads SEERR_API_KEY).
out_fp=$(XDG_STATE_HOME="$WORK/fp-empty-state" OMARCHY_SEERR_CONFIG="$WORK/no-such-config.json" bash "$PLUGIN/backend.sh" fetch-posters 2>&1)
if [[ "$out_fp" == *'"ok": true'* ]] && [[ "$out_fp" == *'"posters": {}'* ]]; then
  pass=$((pass + 1)); echo "  ok    fetch-posters runs without config.json or api_key"
else
  fail=$((fail + 1)); echo "  FAIL  fetch-posters without config.json: $out_fp"
fi

echo "endpoint fallback:"
rm -f "$ENDPOINT"
run "LAN dead, public_url answers" '"endpoint": "public"' "{\"url\":\"$DEAD\",\"api_key\":\"$GOOD_KEY\",\"public_url\":\"$UT\"}"
if grep -q '"which": *"public"' "$ENDPOINT" 2>/dev/null; then
  pass=$((pass + 1)); echo "  ok    the public choice is remembered for the next poll"
else
  fail=$((fail + 1)); echo "  FAIL  endpoint.json does not record the public choice: $(cat "$ENDPOINT" 2>/dev/null)"
fi
rm -f "$ENDPOINT"
run "public_url unset: web_base is never used as API fallback" '"error": "unreachable"' "{\"url\":\"$DEAD\",\"api_key\":\"$GOOD_KEY\",\"web_base\":\"$UT\"}"
if [ ! -e "$WORK/seen-key.txt" ]; then
  pass=$((pass + 1)); echo "  ok    unset public_url never sends the key to web_base"
else
  fail=$((fail + 1)); echo "  FAIL  unset public_url leaked the key to web_base: '$(cat "$WORK/seen-key.txt")'"
fi
rm -f "$ENDPOINT"
run "public_url null: web_base is never used as API fallback" '"error": "unreachable"' "{\"url\":\"$DEAD\",\"api_key\":\"$GOOD_KEY\",\"web_base\":\"$UT\",\"public_url\":null}"
if [ ! -e "$WORK/seen-key.txt" ]; then
  pass=$((pass + 1)); echo "  ok    null public_url never sends the key to web_base"
else
  fail=$((fail + 1)); echo "  FAIL  null public_url leaked the key to web_base: '$(cat "$WORK/seen-key.txt")'"
fi
rm -f "$ENDPOINT"
run "public_url empty: web_base is never used as API fallback" '"error": "unreachable"' "{\"url\":\"$DEAD\",\"api_key\":\"$GOOD_KEY\",\"web_base\":\"$UT\",\"public_url\":\"\"}"
if [ ! -e "$WORK/seen-key.txt" ]; then
  pass=$((pass + 1)); echo "  ok    empty public_url never sends the key to web_base"
else
  fail=$((fail + 1)); echo "  FAIL  empty public_url leaked the key to web_base: '$(cat "$WORK/seen-key.txt")'"
fi
mkdir -p "$(dirname "$ENDPOINT")"
printf '{"which":"public","since":%s}\n' "$(date +%s)" > "$ENDPOINT"
run "stale sticky public state does not fall back to web_base when public_url is unset" '"error": "unreachable"' "{\"url\":\"$DEAD\",\"api_key\":\"$GOOD_KEY\",\"web_base\":\"$UT\"}"
if [ ! -e "$WORK/seen-key.txt" ]; then
  pass=$((pass + 1)); echo "  ok    sticky public state never sends the key to web_base when public_url is unset"
else
  fail=$((fail + 1)); echo "  FAIL  sticky public state leaked the key to web_base: '$(cat "$WORK/seen-key.txt")'"
fi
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
rm -f "$ENDPOINT" "$PLAIN_LOG"
run "an http:// public_url is refused" '"error": "public_url must be https"' "{\"url\":\"$DEAD\",\"api_key\":\"$GOOD_KEY\",\"public_url\":\"$U_HTTP\"}"
if [ ! -e "$PLAIN_LOG" ]; then
  pass=$((pass + 1)); echo "  ok    the key was never sent to the plain-HTTP public address"
else
  fail=$((fail + 1)); echo "  FAIL  the key reached a plain-HTTP public address"
fi
rm -f "$ENDPOINT" "$CATCH_LOG"
run "a redirect is refused, not followed" '"error": "http 302"' "{\"url\":\"$UR\",\"api_key\":\"$GOOD_KEY\"}"
if [ ! -e "$CATCH_LOG" ]; then
  pass=$((pass + 1)); echo "  ok    the redirect target never received the key"
else
  fail=$((fail + 1)); echo "  FAIL  the redirect target received the key: '$(cat "$CATCH_LOG")'"
fi
rm -f "$ENDPOINT"
run "an oversized response is refused" '"error": "response too large"' "{\"url\":\"$UB\",\"api_key\":\"$GOOD_KEY\"}"

echo "verified-HTTPS-only enforcement (plain HTTP refused including loopback):"
rm -f "$ENDPOINT" "$PLAIN_LOG"
HTTPS_ERR='"error": "url must be https"'
run "loopback 127.0.0.1 over http:// is refused" "$HTTPS_ERR" "{\"url\":\"$U_HTTP\",\"api_key\":\"$GOOD_KEY\"}"
run "loopback localhost over http:// is refused" "$HTTPS_ERR" "{\"url\":\"http://localhost:$PORT\",\"api_key\":\"$GOOD_KEY\"}"
run "loopback 127.0.0.2 over http:// is refused" "$HTTPS_ERR" "{\"url\":\"http://127.0.0.2:$PORT\",\"api_key\":\"$GOOD_KEY\"}"
run "loopback IPv6 ::1 over http:// is refused" "$HTTPS_ERR" "{\"url\":\"http://[::1]:$PORT\",\"api_key\":\"$GOOD_KEY\"}"
if [ ! -e "$PLAIN_LOG" ]; then
  pass=$((pass + 1)); echo "  ok    the key was never sent to any plain-HTTP loopback listener"
else
  fail=$((fail + 1)); echo "  FAIL  the key reached the plain-HTTP loopback listener: '$(cat "$PLAIN_LOG")'"
fi
run "an RFC 1918 10/8 literal IP over http:// is refused" "$HTTPS_ERR" "{\"url\":\"http://10.0.0.10:5055\",\"api_key\":\"$GOOD_KEY\"}"
run "an RFC 1918 172.16/12 literal IP over http:// is refused" "$HTTPS_ERR" "{\"url\":\"http://172.16.0.10:5055\",\"api_key\":\"$GOOD_KEY\"}"
run "an RFC 1918 192.168/16 literal IP over http:// is refused" "$HTTPS_ERR" "{\"url\":\"http://192.168.50.10:5055\",\"api_key\":\"$GOOD_KEY\"}"
run "a CGNAT 100.64/10 literal IP over http:// is refused" "$HTTPS_ERR" "{\"url\":\"http://100.64.0.10:5055\",\"api_key\":\"$GOOD_KEY\"}"
run "a link-local literal IP over http:// is refused" "$HTTPS_ERR" "{\"url\":\"http://169.254.1.10:5055\",\"api_key\":\"$GOOD_KEY\"}"
run "an IPv6 ULA literal IP over http:// is refused" "$HTTPS_ERR" "{\"url\":\"http://[fc00::1]:5055\",\"api_key\":\"$GOOD_KEY\"}"
run "an IPv6 link-local literal IP over http:// is refused" "$HTTPS_ERR" "{\"url\":\"http://[fe80::1]:5055\",\"api_key\":\"$GOOD_KEY\"}"
run "a public literal IP in url over http:// is refused" "$HTTPS_ERR" "{\"url\":\"http://203.0.113.10:5055\",\"api_key\":\"$GOOD_KEY\"}"
run "a non-http scheme in url is refused" "$HTTPS_ERR" "{\"url\":\"file:///etc/passwd\",\"api_key\":\"$GOOD_KEY\"}"
run "url with userinfo is refused" '"error": "url must not contain credentials"' "{\"url\":\"https://user:pass@127.0.0.1:$TLS_PORT\",\"api_key\":\"$GOOD_KEY\"}"
run "url with query is refused" '"error": "url must not contain query or fragment"' "{\"url\":\"https://127.0.0.1:$TLS_PORT?a=1\",\"api_key\":\"$GOOD_KEY\"}"
run "url with fragment is refused" '"error": "url must not contain query or fragment"' "{\"url\":\"https://127.0.0.1:$TLS_PORT#frag\",\"api_key\":\"$GOOD_KEY\"}"
run "url with invalid port is refused" '"error": "invalid url"' "{\"url\":\"https://127.0.0.1:99999\",\"api_key\":\"$GOOD_KEY\"}"
run "plain-HTTP loopback url is refused even when public_url is set" "$HTTPS_ERR" "{\"url\":\"$U_HTTP\",\"api_key\":\"$GOOD_KEY\",\"public_url\":\"$UT\"}"
# Expired sticky public choice triggering automatic LAN re-probe must still refuse
# a plain-HTTP URL (including loopback) before touching the network.
mkdir -p "$(dirname "$ENDPOINT")"
printf '{"which":"public","since":0}\n' > "$ENDPOINT"
run "LAN re-probe refuses plain-HTTP loopback url" "$HTTPS_ERR" "{\"url\":\"$U_HTTP\",\"api_key\":\"$GOOD_KEY\",\"public_url\":\"$UT\"}"
if [ ! -e "$PLAIN_LOG" ]; then
  pass=$((pass + 1)); echo "  ok    LAN re-probe never sent the key over plain-HTTP loopback"
else
  fail=$((fail + 1)); echo "  FAIL  LAN re-probe leaked the key over plain-HTTP loopback"
fi

echo "verified HTTPS enforcement:"
rm -f "$ENDPOINT" "$ROGUE_LOG" "$PLAIN_LOG"
run "a verified https:// url is accepted" '"ok": true' "{\"url\":\"$UT\",\"api_key\":\"$GOOD_KEY\"}"
run "an https:// url against a plain-HTTP listener fails TLS verification" '"error": "tls verify failed"' "{\"url\":\"https://127.0.0.1:$PORT\",\"api_key\":\"$GOOD_KEY\"}"
run "an untrusted TLS cert is rejected" '"error": "tls verify failed"' "{\"url\":\"$UT_ROGUE\",\"api_key\":\"$GOOD_KEY\"}"
run "a trusted cert with mismatched hostname is rejected" '"error": "tls verify failed"' "{\"url\":\"$UT_WRONGHOST\",\"api_key\":\"$GOOD_KEY\"}"
if [ ! -e "$ROGUE_LOG" ] && [ ! -e "$PLAIN_LOG" ]; then
  pass=$((pass + 1)); echo "  ok    the key was never sent over unverified, mismatched, or plain-HTTP peer"
else
  fail=$((fail + 1)); echo "  FAIL  the key reached an unverified peer"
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
os.chmod(cfg, 0o600)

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

# Explicit proxy on HTTPS Request is refused, and plain HTTP is unconditionally refused.
req_https = urllib.request.Request("https://127.0.0.1:%d/api/v1/request/count" % tls_port)
req_https.set_proxy("127.0.0.1:%d" % proxy_port, "https")
try:
    poll._VerifiedHTTPSHandler().https_open(req_https)
    raise AssertionError("expected EndpointRefused for proxied https request")
except poll.EndpointRefused:
    pass

req_http = urllib.request.Request("http://127.0.0.1:%d/api/v1/request/count" % plain_port)
try:
    poll._RejectHTTPHandler().http_open(req_http)
    raise AssertionError("expected EndpointRefused for plain http request")
except poll.EndpointRefused:
    pass
PY
then
  pass=$((pass + 1)); echo "  ok    HTTPS_PROXY/HTTP_PROXY ignored and proxied/plain-HTTP requests refused"
else
  fail=$((fail + 1)); echo "  FAIL  proxy refusal check failed"
fi

if SEERR_API_KEY="$GOOD_KEY" python3 -B - "$PLUGIN" "$PORT" "$GOOD_KEY" "$PLAIN_LOG" <<'PY'
import os, socket, sys, urllib.error, urllib.request
sys.path.insert(0, sys.argv[1])
port = int(sys.argv[2])
key = sys.argv[3]
plain_log = sys.argv[4]
import poll

orig = socket.getaddrinfo

def expect_refused(url, fake_infos, label):
    if os.path.exists(plain_log):
        os.unlink(plain_log)
    socket.getaddrinfo = lambda h, p, *a, **kw: fake_infos
    try:
        try:
            poll._call("lan", url, "/api/v1/request/count", 2.0)
            raise AssertionError("%s: expected EndpointRefused" % label)
        except poll.EndpointRefused:
            pass
        assert not os.path.exists(plain_log), "%s: key was sent!" % label
    finally:
        socket.getaddrinfo = orig

expect_refused("http://127.0.0.1:%d" % port, [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))], "loopback 127.0.0.1")
expect_refused("http://localhost:%d" % port, [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))], "loopback localhost")
expect_refused("http://box.local:%d" % port, [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))], "DNS resolving to loopback")
expect_refused("http://box.local:%d" % port, [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", port))], "RFC 1918 10/8 DNS")
expect_refused("http://box.local:%d" % port, [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.5", port))], "public DNS")

# Direct _OPENER calls to http:// and non-https schemes are also refused pre-wire.
if os.path.exists(plain_log):
    os.unlink(plain_log)
try:
    poll._OPENER.open(
        urllib.request.Request("http://127.0.0.1:%d/api/v1/request/count" % port, headers={"X-Api-Key": key}),
        timeout=2.0,
    )
    raise AssertionError("expected EndpointRefused from _OPENER on http://")
except poll.EndpointRefused:
    pass
assert not os.path.exists(plain_log), "_OPENER sent key over plain http://"

for bad_scheme in ("file:///etc/passwd", "ftp://127.0.0.1:%d/x" % port, "data:text/plain,hi"):
    try:
        poll._OPENER.open(urllib.request.Request(bad_scheme), timeout=2.0)
        raise AssertionError("expected URLError from _OPENER on %s" % bad_scheme)
    except urllib.error.URLError:
        pass
PY
then
  pass=$((pass + 1)); echo "  ok    https-only opener and pre-network refusal enforced for all http/non-https URLs"
else
  fail=$((fail + 1)); echo "  FAIL  https-only opener check failed"
fi

echo
if [ "$fail" -eq 0 ]; then
  echo "backend config: all $pass assertions passed"
else
  echo "backend config: $fail of $((pass + fail)) failed"
fi
[ "$fail" -eq 0 ]
