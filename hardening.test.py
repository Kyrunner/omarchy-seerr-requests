#!/usr/bin/env python3
"""Comprehensive hardening regression suite for omarchy-seerr-requests.

Run with:
    python3 -B hardening.test.py

Uses only local ephemeral loopback sockets, synthetic payloads, and temporary
directories (zero real servers, credentials, or media metadata).
"""

import contextlib
import http.server
import io
import json
import os
import re
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest

PLUGIN_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, PLUGIN_DIR)
import poll  # noqa: E402


def _send_json(handler, status, obj):
    body = json.dumps(obj).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def _start_raw_tcp_server(on_conn):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    srv.listen(8)
    stop = threading.Event()

    def loop():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=on_conn, args=(conn, stop), daemon=True).start()

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    return srv, port, stop


class HardeningTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state_home = os.path.join(self.tmp.name, "state")
        os.makedirs(self.state_home, mode=0o700, exist_ok=True)
        self._saved = {
            "STATE_DIR": poll.STATE_DIR,
            "SEEN_FILE": poll.SEEN_FILE,
            "TITLES_FILE": poll.TITLES_FILE,
            "ENDPOINT_FILE": poll.ENDPOINT_FILE,
            "URL": poll.URL,
            "PUBLIC_URL": poll.PUBLIC_URL,
            "API_KEY": poll.API_KEY,
            "WEB_BASE": poll.WEB_BASE,
            "NOTIFY": poll.NOTIFY,
            "POLL_DEADLINE_SEC": poll.POLL_DEADLINE_SEC,
            "ACTION_DEADLINE_SEC": poll.ACTION_DEADLINE_SEC,
            "LAN_TIMEOUT": poll.LAN_TIMEOUT,
            "PUBLIC_TIMEOUT": poll.PUBLIC_TIMEOUT,
            "_chosen": poll._chosen,
            "_LAST_ENDPOINT": poll._LAST_ENDPOINT,
            "_LAST_ORIGIN_ID": poll._LAST_ORIGIN_ID,
            "argv": list(sys.argv),
        }
        self._set_state_dir(os.path.join(self.state_home, "omarchy-seerr"))
        poll.PUBLIC_URL = ""
        poll.API_KEY = "test-api-key"
        poll.NOTIFY = False
        poll._chosen = None
        poll._LAST_ENDPOINT = None
        poll._LAST_ORIGIN_ID = None
        poll._start_deadline(None)

    def tearDown(self):
        poll._start_deadline(None)
        for k, v in self._saved.items():
            if k == "argv":
                sys.argv = v
            else:
                setattr(poll, k, v)
        self.tmp.cleanup()

    def _set_state_dir(self, state_dir):
        poll.STATE_DIR = state_dir
        poll.SEEN_FILE = os.path.join(state_dir, "seen.json")
        poll.TITLES_FILE = os.path.join(state_dir, "titles.json")
        poll.ENDPOINT_FILE = os.path.join(state_dir, "endpoint.json")

    def _mkdir700(self, *parts):
        cur = self.tmp.name
        for p in parts:
            cur = os.path.join(cur, p)
            os.makedirs(cur, mode=0o700, exist_ok=True)
            os.chmod(cur, 0o700)
        return cur

    def _run_act(self, verb, req_id, endpoint=None, origin_id=None, request_hash=None):
        buf = io.StringIO()
        code = 0
        try:
            with contextlib.redirect_stdout(buf):
                poll.act(
                    verb,
                    req_id,
                    endpoint=endpoint,
                    origin_id=origin_id,
                    request_hash=request_hash,
                )
        except SystemExit as e:
            code = e.code
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))
        return code, json.loads(buf.getvalue())

    def _run_main(self, argv=None):
        sys.argv = ["poll.py"] + (argv or [])
        buf = io.StringIO()
        code = 0
        try:
            with contextlib.redirect_stdout(buf):
                poll.main()
        except SystemExit as e:
            code = e.code
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))
        return code, json.loads(buf.getvalue())

    # ---- 1. Whole-request & whole-worker outer deadlines ---------------------

    def test_action_slow_headers_deadline(self):
        def slow_headers(conn, stop):
            try:
                conn.settimeout(1.0)
                try:
                    conn.recv(4096)
                except OSError:
                    pass
                conn.sendall(b"HTTP/1.1 200 OK\r\n")
                for i in range(40):
                    if stop.is_set():
                        return
                    conn.sendall(("X-Pad-%d: aaaa\r\n" % i).encode("ascii"))
                    time.sleep(0.08)
                conn.sendall(b"Content-Length: 8\r\n\r\n{\"id\":7}")
            except OSError:
                pass
            finally:
                conn.close()

        srv, port, stop = _start_raw_tcp_server(slow_headers)
        try:
            poll.URL = "http://127.0.0.1:%d" % port
            poll.WEB_BASE = poll.URL
            poll.ACTION_DEADLINE_SEC = 0.5
            poll.LAN_TIMEOUT = 5.0
            t0 = time.monotonic()
            code, res = self._run_act(
                "approve", "7", endpoint="lan", origin_id=poll._origin_id(poll.URL), request_hash="1" * 32
            )
            elapsed = time.monotonic() - t0
            self.assertEqual(code, 1)
            self.assertFalse(res["ok"])
            self.assertEqual(res["error"], "timed out")
            self.assertLess(elapsed, 1.5)
        finally:
            stop.set()
            srv.close()

    def test_action_slow_body_deadline(self):
        def slow_body(conn, stop):
            try:
                conn.settimeout(1.0)
                try:
                    conn.recv(4096)
                except OSError:
                    pass
                body = b'{"id":7,"status":2,"pad":"' + b"x" * 200 + b'"}'
                header = (
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    "Content-Length: %d\r\n\r\n" % len(body)
                ).encode("ascii")
                conn.sendall(header)
                for idx in range(len(body)):
                    if stop.is_set():
                        return
                    conn.sendall(body[idx : idx + 1])
                    time.sleep(0.08)
            except OSError:
                pass
            finally:
                conn.close()

        srv, port, stop = _start_raw_tcp_server(slow_body)
        try:
            poll.URL = "http://127.0.0.1:%d" % port
            poll.WEB_BASE = poll.URL
            poll.ACTION_DEADLINE_SEC = 0.5
            poll.LAN_TIMEOUT = 5.0
            t0 = time.monotonic()
            code, res = self._run_act(
                "approve", "7", endpoint="lan", origin_id=poll._origin_id(poll.URL), request_hash="1" * 32
            )
            elapsed = time.monotonic() - t0
            self.assertEqual(code, 1)
            self.assertFalse(res["ok"])
            self.assertEqual(res["error"], "timed out")
            self.assertLess(elapsed, 1.5)
        finally:
            stop.set()
            srv.close()

    def test_action_and_poll_blocked_dns_deadline(self):
        orig = socket.getaddrinfo

        def hung_dns(host, port, *args, **kwargs):
            time.sleep(4.0)
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", int(port)))]

        socket.getaddrinfo = hung_dns
        try:
            poll.URL = "https://slow-dns.invalid:8443"
            poll.WEB_BASE = poll.URL
            poll.ACTION_DEADLINE_SEC = 0.45
            poll.POLL_DEADLINE_SEC = 0.45
            poll.LAN_TIMEOUT = 5.0

            t0 = time.monotonic()
            code_act, res_act = self._run_act(
                "decline", "11", endpoint="lan", origin_id=poll._origin_id(poll.URL), request_hash="1" * 32
            )
            elapsed_act = time.monotonic() - t0
            self.assertEqual(code_act, 1)
            self.assertEqual(res_act["error"], "timed out")
            self.assertLess(elapsed_act, 1.4)

            poll._chosen = None
            t0 = time.monotonic()
            code_poll, res_poll = self._run_main()
            elapsed_poll = time.monotonic() - t0
            self.assertEqual(code_poll, 1)
            self.assertEqual(res_poll["error"], "poll timed out")
            self.assertLess(elapsed_poll, 1.4)
        finally:
            socket.getaddrinfo = orig

    def test_https_slow_tls_handshake_and_slow_headers_deadline(self):
        # Raw TCP acceptor that never speaks TLS -> handshake must time out within deadline.
        def stall_tls(conn, stop):
            try:
                stop.wait(3.0)
            finally:
                conn.close()

        srv, port, stop = _start_raw_tcp_server(stall_tls)
        try:
            poll.URL = "https://127.0.0.1:%d" % port
            poll.WEB_BASE = poll.URL
            poll.ACTION_DEADLINE_SEC = 0.45
            poll.LAN_TIMEOUT = 5.0
            t0 = time.monotonic()
            code, res = self._run_act(
                "approve", "7", endpoint="lan", origin_id=poll._origin_id(poll.URL), request_hash="1" * 32
            )
            elapsed = time.monotonic() - t0
            self.assertEqual(code, 1)
            self.assertEqual(res["error"], "timed out")
            self.assertLess(elapsed, 1.4)
        finally:
            stop.set()
            srv.close()

        # Real TLS server that completes handshake then trickles headers -> must time out.
        cert = os.path.join(self.tmp.name, "cert.pem")
        key = os.path.join(self.tmp.name, "key.pem")
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-days", "1", "-subj", "/CN=127.0.0.1",
                "-addext", "subjectAltName=IP:127.0.0.1",
                "-keyout", key, "-out", cert,
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        sctx.load_cert_chain(cert, key)

        def slow_tls_headers(raw_conn, stop_ev):
            tls_conn = None
            try:
                tls_conn = sctx.wrap_socket(raw_conn, server_side=True)
                tls_conn.settimeout(1.0)
                try:
                    tls_conn.recv(4096)
                except OSError:
                    pass
                tls_conn.sendall(b"HTTP/1.1 200 OK\r\n")
                for i in range(40):
                    if stop_ev.is_set():
                        return
                    tls_conn.sendall(("X-Slow-%d: 1234\r\n" % i).encode("ascii"))
                    time.sleep(0.08)
            except OSError:
                pass
            finally:
                if tls_conn is not None:
                    tls_conn.close()
                else:
                    raw_conn.close()

        srv2, port2, stop2 = _start_raw_tcp_server(slow_tls_headers)
        old_ssl_cert = os.environ.get("SSL_CERT_FILE")
        os.environ["SSL_CERT_FILE"] = cert
        try:
            poll._chosen = None
            poll.URL = "https://127.0.0.1:%d" % port2
            poll.WEB_BASE = poll.URL
            poll.ACTION_DEADLINE_SEC = 0.5
            poll.LAN_TIMEOUT = 5.0
            t0 = time.monotonic()
            code, res = self._run_act(
                "approve", "7", endpoint="lan", origin_id=poll._origin_id(poll.URL), request_hash="1" * 32
            )
            elapsed = time.monotonic() - t0
            self.assertEqual(code, 1)
            self.assertEqual(res["error"], "timed out")
            self.assertLess(elapsed, 1.5)
        finally:
            if old_ssl_cert is None:
                os.environ.pop("SSL_CERT_FILE", None)
            else:
                os.environ["SSL_CERT_FILE"] = old_ssl_cert
            stop2.set()
            srv2.close()

    def test_backend_sh_timeout_124_137_and_sigterm_clean_json(self):
        cfg = os.path.join(self.tmp.name, "cfg.json")
        with open(cfg, "w") as f:
            json.dump({"url": "http://127.0.0.1:1", "api_key": "k", "public_url": ""}, f)

        # Fake timeout returning 124 and 137
        for exit_code in (124, 137):
            fake_bin = os.path.join(self.tmp.name, "bin_%d" % exit_code)
            os.makedirs(fake_bin, exist_ok=True)
            tmo = os.path.join(fake_bin, "timeout")
            with open(tmo, "w") as f:
                f.write("#!/usr/bin/env bash\nexit %d\n" % exit_code)
            os.chmod(tmo, 0o755)
            env = os.environ.copy()
            env["OMARCHY_SEERR_CONFIG"] = cfg
            env["XDG_STATE_HOME"] = self.state_home
            env["PATH"] = fake_bin + ":" + env.get("PATH", "")
            proc = subprocess.run(
                [
                    os.path.join(PLUGIN_DIR, "backend.sh"),
                    "approve",
                    "7",
                    "lan",
                    poll._origin_id("http://127.0.0.1:1"),
                    "1" * 32,
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(proc.returncode, exit_code)
            payload = json.loads(proc.stdout.strip())
            self.assertFalse(payload["ok"])
            self.assertEqual(payload["error"], "timed out")

        # SIGTERM to backend.sh while child is waiting on a stalled socket -> clean JSON & no orphan
        def stall_http(conn, stop_ev):
            try:
                stop_ev.wait(10.0)
            finally:
                conn.close()

        srv, port, stop = _start_raw_tcp_server(stall_http)
        try:
            cfg2 = os.path.join(self.tmp.name, "cfg_term.json")
            with open(cfg2, "w") as f:
                json.dump({"url": "http://127.0.0.1:%d" % port, "api_key": "k", "public_url": ""}, f)
            env = os.environ.copy()
            env["OMARCHY_SEERR_CONFIG"] = cfg2
            env["XDG_STATE_HOME"] = self.state_home
            proc = subprocess.Popen(
                [
                    os.path.join(PLUGIN_DIR, "backend.sh"),
                    "approve",
                    "7",
                    "lan",
                    poll._origin_id("http://127.0.0.1:%d" % port),
                    "1" * 32,
                ],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            time.sleep(0.4)
            proc.send_signal(signal.SIGTERM)
            out, _ = proc.communicate(timeout=5)
            self.assertNotEqual(proc.returncode, 0)
            payload = json.loads(out.strip())
            self.assertFalse(payload["ok"])
            self.assertEqual(payload["error"], "timed out")
        finally:
            stop.set()
            srv.close()

    # ---- 2. Non-recursive failover & hardened state I/O ----------------------

    def test_unwritable_endpoint_json_never_recurses_and_tracks_last_endpoint(self):
        class OkHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                _send_json(self, 200, {"pending": 0})

            def log_message(self, *args):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), OkHandler)
        lan_port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        ro_state = self._mkdir700("ro_state", "omarchy-seerr")
        self._set_state_dir(ro_state)
        with open(poll.ENDPOINT_FILE, "w") as f:
            json.dump({"which": "public", "since": time.time()}, f)
        os.chmod(ro_state, 0o500)

        calls = []
        orig_call = poll._call

        def spy_call(which, base, path, method, timeout):
            calls.append(which)
            return orig_call(which, base, path, method, timeout)

        poll._call = spy_call
        try:
            # Case A: sticky public dead, LAN alive, endpoint.json unwritable
            poll.URL = "http://127.0.0.1:%d" % lan_port
            poll.PUBLIC_URL = "https://127.0.0.1:1"
            poll.WEB_BASE = poll.URL
            self.assertFalse(poll.save_json(poll.ENDPOINT_FILE, {"which": "lan"}))
            code, res = self._run_main()
            self.assertEqual(code, 0)
            self.assertTrue(res["ok"])
            self.assertEqual(res["endpoint"], "lan")
            self.assertEqual(calls, ["public", "lan"])

            # Case B: sticky public dead, LAN dead, endpoint.json unwritable -> bounded 2 tries
            calls.clear()
            poll._chosen = None
            poll._LAST_ENDPOINT = None
            poll.URL = "http://127.0.0.1:1"
            poll.PUBLIC_URL = "https://127.0.0.1:1"
            code2, res2 = self._run_main()
            self.assertEqual(code2, 1)
            self.assertFalse(res2["ok"])
            self.assertEqual(calls, ["public", "lan"])
        finally:
            poll._call = orig_call
            os.chmod(ro_state, 0o700)
            srv.shutdown()
            srv.server_close()

    def test_load_json_hardening_and_endpoint_validation(self):
        # create=False: load_json must not create a missing state directory.
        missing_dir = os.path.join(self.tmp.name, "never_created", "omarchy-seerr")
        self._set_state_dir(missing_dir)
        self.assertEqual(poll.load_json(poll.ENDPOINT_FILE, "fallback"), "fallback")
        self.assertFalse(os.path.exists(os.path.dirname(missing_dir)))

        # FIFO and >1 MiB state files are rejected safely without blocking.
        sdir = self._mkdir700("state_hard", "omarchy-seerr")
        self._set_state_dir(sdir)
        os.mkfifo(poll.ENDPOINT_FILE)
        self.assertEqual(poll.load_json(poll.ENDPOINT_FILE, "default"), "default")
        os.unlink(poll.ENDPOINT_FILE)

        with open(poll.TITLES_FILE, "wb") as f:
            f.write(b'{"a":"' + b"x" * (1024 * 1024 + 64) + b'"}')
        self.assertEqual(poll.load_json(poll.TITLES_FILE, "too-big"), "too-big")

        # save_json returns True on success and False on unsafe dir.
        self.assertTrue(poll.save_json(poll.SEEN_FILE, [1, 2]))
        os.chmod(sdir, 0o777)
        self.assertFalse(poll.save_json(poll.SEEN_FILE, [3]))
        os.chmod(sdir, 0o700)

        # _sticky_public_valid validation
        now = 10000.0
        self.assertTrue(poll._sticky_public_valid({"which": "public", "since": now - 10}, now))
        self.assertFalse(poll._sticky_public_valid({"which": "public", "since": now + 10}, now))
        self.assertFalse(poll._sticky_public_valid({"which": "public", "since": float("nan")}, now))
        self.assertFalse(poll._sticky_public_valid({"which": "public", "since": float("inf")}, now))
        self.assertFalse(poll._sticky_public_valid({"which": "public", "since": True}, now))
        self.assertFalse(poll._sticky_public_valid(["public"], now))
        self.assertFalse(poll._sticky_public_valid({"which": "public", "since": now - 700}, now))

    # ---- 3. act() response validation & /count /request strictness -----------

    def test_act_response_and_unicode_id_validation(self):
        reply_spec = {"status": 200, "raw": b"{}"}
        hit_count = [0]
        req7 = {
            "id": 7,
            "status": 1,
            "type": "movie",
            "is4k": False,
            "media": {"tmdbId": 100, "mediaType": "movie"},
            "requestedBy": {"id": 1, "displayName": "user"},
            "seasons": [],
            "updatedAt": "2026-08-09T13:38:48.000Z",
        }
        req7_hash = poll.request_fingerprint(req7)

        class ActHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/api/v1/request/7":
                    _send_json(self, 200, req7)
                else:
                    self.send_response(404)
                    self.end_headers()

            def do_POST(self):
                hit_count[0] += 1
                body = reply_spec["raw"]
                self.send_response(reply_spec["status"])
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), ActHandler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            poll.URL = "http://127.0.0.1:%d" % port
            poll.WEB_BASE = poll.URL

            lan_orig = poll._origin_id(poll.URL)

            # Non-ASCII digits, zero, negative, empty must be rejected pre-network.
            for bad_id in ("", "0", "-5", "abc", "\u0661\u0662", "\u00b2", "7/extra"):
                code, res = self._run_act(
                    "approve", bad_id, endpoint="lan", origin_id=lan_orig, request_hash=req7_hash
                )
                self.assertEqual(code, 1, bad_id)
                self.assertEqual(res["error"], "bad request id", bad_id)
            self.assertEqual(hit_count[0], 0)

            bad_bodies = [
                (b"{}", "invalid response"),
                (b"", "invalid response"),
                (b"not-json", "invalid response"),
                (b"\xff\xfe", "invalid response"),
                (b"[]", "invalid response"),
                (json.dumps({"ok": True}).encode(), "invalid response"),
                (json.dumps({"message": "done"}).encode(), "invalid response"),
                (json.dumps({"id": 7}).encode(), "invalid response"),
                (json.dumps({"status": 2}).encode(), "invalid response"),
                (json.dumps({"error": "already handled"}).encode(), "already handled"),
                (json.dumps({"id": 7, "status": 1}).encode(), "invalid response"),
                (json.dumps({"id": 7, "status": 3}).encode(), "invalid response"),
                (json.dumps({"id": 99, "status": 2}).encode(), "invalid response"),
                (json.dumps({"id": True, "status": 2}).encode(), "invalid response"),
                (json.dumps({"id": 7, "status": True}).encode(), "invalid response"),
                (json.dumps({"id": "7", "status": 2}).encode(), "invalid response"),
                (json.dumps({"id": 7, "status": "2"}).encode(), "invalid response"),
            ]
            for raw, want_err in bad_bodies:
                reply_spec["raw"] = raw
                poll._chosen = None
                code, res = self._run_act(
                    "approve", "7", endpoint="lan", origin_id=lan_orig, request_hash=req7_hash
                )
                self.assertEqual(code, 1, raw)
                self.assertFalse(res["ok"], raw)
                self.assertEqual(res["error"], want_err, raw)

            # Decline must also require both matching id and status 3.
            for raw in (
                json.dumps({"ok": True}).encode(),
                json.dumps({"id": 7}).encode(),
                json.dumps({"status": 3}).encode(),
                json.dumps({"id": 7, "status": 1}).encode(),
                json.dumps({"id": 7, "status": 2}).encode(),
            ):
                reply_spec["raw"] = raw
                poll._chosen = None
                code, res = self._run_act(
                    "decline", "7", endpoint="lan", origin_id=lan_orig, request_hash=req7_hash
                )
                self.assertEqual(code, 1, raw)
                self.assertFalse(res["ok"], raw)
                self.assertEqual(res["error"], "invalid response", raw)

            # Valid approve (status 2) and decline (status 3)
            reply_spec["raw"] = json.dumps({"id": 7, "status": 2}).encode()
            code, res = self._run_act(
                "approve", "7", endpoint="lan", origin_id=lan_orig, request_hash=req7_hash
            )
            self.assertEqual(code, 0)
            self.assertEqual(res, {"ok": True, "id": 7, "action": "approve"})

            reply_spec["raw"] = json.dumps({"id": 7, "status": 3}).encode()
            code, res = self._run_act(
                "decline", "7", endpoint="lan", origin_id=lan_orig, request_hash=req7_hash
            )
            self.assertEqual(code, 0)
            self.assertEqual(res, {"ok": True, "id": 7, "action": "decline"})
        finally:
            srv.shutdown()
            srv.server_close()

    def test_action_pinned_origin_and_no_post_failover(self):
        cert = os.path.join(self.tmp.name, "pub_cert.pem")
        key = os.path.join(self.tmp.name, "pub_key.pem")
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-days", "1", "-subj", "/CN=127.0.0.1",
                "-addext", "subjectAltName=IP:127.0.0.1",
                "-keyout", key, "-out", cert,
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        lan_mode = {"mode": "drop"}
        pub_mode = {"mode": "ok"}
        lan_posts = []
        pub_posts = []
        req7 = {
            "id": 7,
            "status": 1,
            "type": "movie",
            "is4k": False,
            "media": {"tmdbId": 100, "mediaType": "movie"},
            "requestedBy": {"id": 1, "displayName": "user"},
            "seasons": [],
            "updatedAt": "2026-08-09T13:38:48.000Z",
        }
        req7_hash = poll.request_fingerprint(req7)

        class LanHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/api/v1/request/7":
                    _send_json(self, 200, req7)
                else:
                    _send_json(self, 200, {"pending": 0})

            def do_POST(self):
                lan_posts.append(self.path)
                m = lan_mode["mode"]
                if m == "drop":
                    self.connection.close()
                elif m == "500":
                    _send_json(self, 500, {"error": "boom"})
                elif m == "timeout":
                    time.sleep(1.5)
                else:
                    _send_json(self, 200, {"id": 7, "status": 2})

            def log_message(self, *args):
                pass

        class PubHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/api/v1/request/count":
                    _send_json(self, 200, {"pending": 1})
                elif self.path.startswith("/api/v1/request?"):
                    _send_json(self, 200, {"results": [req7]})
                elif self.path == "/api/v1/movie/100":
                    _send_json(self, 200, {"title": "Item 100", "releaseDate": "2026-01-01"})
                elif self.path == "/api/v1/request/7":
                    _send_json(self, 200, req7)
                else:
                    self.send_response(404)
                    self.end_headers()

            def do_POST(self):
                pub_posts.append(self.path)
                m = pub_mode["mode"]
                if m == "drop":
                    self.connection.close()
                elif m == "500":
                    _send_json(self, 500, {"error": "boom"})
                else:
                    status = 3 if self.path.endswith("/decline") else 2
                    _send_json(self, 200, {"id": 7, "status": status})

            def log_message(self, *args):
                pass

        lan_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), LanHandler)
        lan_port = lan_srv.server_address[1]
        threading.Thread(target=lan_srv.serve_forever, daemon=True).start()

        pub_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), PubHandler)
        pub_port = pub_srv.server_address[1]
        sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        sctx.load_cert_chain(cert, key)
        pub_srv.socket = sctx.wrap_socket(pub_srv.socket, server_side=True)
        threading.Thread(target=pub_srv.serve_forever, daemon=True).start()

        old_ssl_cert = os.environ.get("SSL_CERT_FILE")
        os.environ["SSL_CERT_FILE"] = cert
        try:
            poll.URL = "http://127.0.0.1:%d" % lan_port
            poll.PUBLIC_URL = "https://127.0.0.1:%d" % pub_port
            poll.WEB_BASE = poll.PUBLIC_URL
            lan_orig = poll._origin_id(poll.URL)
            pub_orig = poll._origin_id(poll.PUBLIC_URL)
            self.assertNotEqual(lan_orig, pub_orig)
            self.assertRegex(lan_orig, r"^[0-9a-f]{32}$")
            self.assertRegex(pub_orig, r"^[0-9a-f]{32}$")

            # 1. Uncertain LAN failures (connection drop, HTTP 500, timeout) must NEVER
            # retry the POST on PUBLIC_URL.
            for fail_mode in ("drop", "500", "timeout"):
                lan_mode["mode"] = fail_mode
                poll.ACTION_DEADLINE_SEC = 0.45 if fail_mode == "timeout" else 5.0
                poll.LAN_TIMEOUT = 0.45 if fail_mode == "timeout" else 2.5
                lan_posts.clear()
                pub_posts.clear()
                poll._chosen = None
                code, res = self._run_act(
                    "approve", "7", endpoint="lan", origin_id=lan_orig, request_hash=req7_hash
                )
                self.assertEqual(code, 1, fail_mode)
                self.assertFalse(res["ok"], fail_mode)
                self.assertEqual(len(lan_posts), 1, fail_mode)
                self.assertEqual(pub_posts, [], "POST must not fail over to public on %s" % fail_mode)

            # 2. Uncertain PUBLIC failures must NEVER fail over to LAN.
            poll.ACTION_DEADLINE_SEC = 5.0
            poll.LAN_TIMEOUT = 2.5
            lan_mode["mode"] = "ok"
            poll.save_json(
                poll.ENDPOINT_FILE,
                {"which": "public", "since": time.time(), "origin_id": pub_orig},
            )
            for fail_mode in ("drop", "500"):
                pub_mode["mode"] = fail_mode
                lan_posts.clear()
                pub_posts.clear()
                poll._chosen = None
                code, res = self._run_act(
                    "approve", "7", endpoint="public", origin_id=pub_orig, request_hash=req7_hash
                )
                self.assertEqual(code, 1, fail_mode)
                self.assertFalse(res["ok"], fail_mode)
                self.assertEqual(len(pub_posts), 1, fail_mode)
                self.assertEqual(lan_posts, [], "POST must not fail over to lan on %s" % fail_mode)

            # 3. Bare request IDs, endpoint-only calls, and direct unpinned POSTs
            # must be refused pre-network (never reading endpoint.json or _chosen).
            pub_mode["mode"] = "ok"
            lan_posts.clear()
            pub_posts.clear()
            poll._chosen = ("lan", poll.URL, poll.LAN_TIMEOUT)
            for verb in ("approve", "decline"):
                for ep_arg, orig_arg, hash_arg, want_err in (
                    (None, None, None, "missing endpoint origin"),
                    ("lan", None, None, "missing endpoint origin"),
                    ("public", None, None, "missing endpoint origin"),
                    ("lan", lan_orig, None, "missing request fingerprint"),
                    ("public", pub_orig, "bad-hash", "invalid request fingerprint"),
                ):
                    code, res = self._run_act(
                        verb, "7", endpoint=ep_arg, origin_id=orig_arg, request_hash=hash_arg
                    )
                    self.assertEqual(code, 1, (verb, ep_arg, orig_arg, hash_arg))
                    self.assertEqual(res["error"], want_err, (verb, ep_arg, orig_arg, hash_arg))
            for argv, want_err in (
                (["approve", "7"], "missing endpoint origin"),
                (["decline", "7"], "missing endpoint origin"),
                (["approve", "7", "lan"], "missing endpoint origin"),
                (["approve", "7", "lan", lan_orig], "missing request fingerprint"),
            ):
                code, res = self._run_main(argv)
                self.assertEqual(code, 1, argv)
                self.assertEqual(res["error"], want_err, argv)
            for ep_arg, orig_arg in ((None, None), ("lan", None), ("public", None)):
                with self.assertRaises(poll.EndpointRefused) as ctx:
                    poll.api("/api/v1/request/7/approve", method="POST", endpoint=ep_arg, origin_id=orig_arg)
                self.assertEqual(str(ctx.exception), "missing endpoint origin")
            self.assertEqual(lan_posts, [])
            self.assertEqual(pub_posts, [])

            # 4. Pinned public action targets public even after sticky_public expires.
            poll.save_json(poll.ENDPOINT_FILE, {})
            lan_posts.clear()
            pub_posts.clear()
            poll._chosen = None
            code, res = self._run_act(
                "decline", "7", endpoint="public", origin_id=pub_orig, request_hash=req7_hash
            )
            self.assertEqual(code, 0)
            self.assertEqual(res, {"ok": True, "id": 7, "action": "decline"})
            self.assertEqual(lan_posts, [])
            self.assertEqual(pub_posts, ["/api/v1/request/7/decline"])

            # 5. Origin mismatch or invalid endpoint/origin fails pre-network.
            lan_posts.clear()
            pub_posts.clear()
            for ep_arg, orig_arg, want_err in (
                ("lan", pub_orig, "endpoint changed"),
                ("public", lan_orig, "endpoint changed"),
                ("bogus", lan_orig, "invalid endpoint"),
                (None, lan_orig, "invalid endpoint"),
                ("lan", "not-a-hex-digest", "invalid origin"),
            ):
                poll._chosen = None
                code, res = self._run_act(
                    "approve", "7", endpoint=ep_arg, origin_id=orig_arg, request_hash=req7_hash
                )
                self.assertEqual(code, 1, (ep_arg, orig_arg))
                self.assertEqual(res["error"], want_err, (ep_arg, orig_arg))
            self.assertEqual(lan_posts, [])
            self.assertEqual(pub_posts, [])

            # 6. Stale origin_id in endpoint.json invalidates sticky_public.
            now = 10000.0
            self.assertTrue(
                poll._sticky_public_valid(
                    {"which": "public", "since": now - 5, "origin_id": pub_orig},
                    now=now,
                    expected_origin_id=pub_orig,
                )
            )
            self.assertFalse(
                poll._sticky_public_valid(
                    {"which": "public", "since": now - 5, "origin_id": lan_orig},
                    now=now,
                    expected_origin_id=pub_orig,
                )
            )

            # 7. End-to-end poll emits endpoint + origin_id, accepted by backend.sh action,
            # while bare CLI approval and post-reconfig approval are both refused pre-network.
            cfg = os.path.join(self.tmp.name, "e2e_pin.json")
            with open(cfg, "w") as f:
                json.dump(
                    {
                        "url": "http://127.0.0.1:1",
                        "public_url": poll.PUBLIC_URL,
                        "api_key": "test-api-key",
                    },
                    f,
                )
            env = os.environ.copy()
            env["OMARCHY_SEERR_CONFIG"] = cfg
            env["XDG_STATE_HOME"] = self.state_home
            env["SSL_CERT_FILE"] = cert
            p_poll = subprocess.run(
                [os.path.join(PLUGIN_DIR, "backend.sh"), "poll"],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(p_poll.returncode, 0, p_poll.stderr)
            poll_json = json.loads(p_poll.stdout)
            self.assertEqual(poll_json["endpoint"], "public")
            self.assertEqual(poll_json["origin_id"], pub_orig)

            # Bare CLI command refused pre-network even with sticky endpoint.json present
            pub_posts.clear()
            p_bare = subprocess.run(
                [os.path.join(PLUGIN_DIR, "backend.sh"), "approve", "7"],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(p_bare.returncode, 1)
            self.assertEqual(json.loads(p_bare.stdout)["error"], "missing endpoint origin")
            self.assertEqual(pub_posts, [])

            p_act = subprocess.run(
                [
                    os.path.join(PLUGIN_DIR, "backend.sh"),
                    "approve",
                    "7",
                    poll_json["endpoint"],
                    poll_json["origin_id"],
                    poll_json["requests"][0]["request_hash"],
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(p_act.returncode, 0, p_act.stdout + p_act.stderr)
            self.assertEqual(json.loads(p_act.stdout), {"ok": True, "id": 7, "action": "approve"})

            # If config is repointed at another Seerr instance after polling, the previously
            # polled endpoint/origin_id is refused pre-network without modifying the new server.
            with open(cfg, "w") as f:
                json.dump(
                    {
                        "url": "http://127.0.0.1:%d" % lan_port,
                        "public_url": "https://127.0.0.1:44443",
                        "api_key": "test-api-key",
                    },
                    f,
                )
            lan_posts.clear()
            pub_posts.clear()
            p_changed = subprocess.run(
                [
                    os.path.join(PLUGIN_DIR, "backend.sh"),
                    "approve",
                    "7",
                    poll_json["endpoint"],
                    poll_json["origin_id"],
                    poll_json["requests"][0]["request_hash"],
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(p_changed.returncode, 1)
            self.assertEqual(json.loads(p_changed.stdout)["error"], "endpoint changed")
            self.assertEqual(lan_posts, [])
            self.assertEqual(pub_posts, [])
        finally:
            if old_ssl_cert is None:
                os.environ.pop("SSL_CERT_FILE", None)
            else:
                os.environ["SSL_CERT_FILE"] = old_ssl_cert
            lan_srv.shutdown()
            lan_srv.server_close()
            pub_srv.shutdown()
            pub_srv.server_close()

    def test_invalid_count_or_request_never_masquerades_as_empty(self):
        mode = {"count": b"{}", "req": b"{}"}

        class BadRespHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = mode["count"] if self.path == "/api/v1/request/count" else mode["req"]
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), BadRespHandler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            poll.URL = "http://127.0.0.1:%d" % port
            poll.WEB_BASE = poll.URL
            poll.save_json(poll.SEEN_FILE, [42])

            for bad_count in (
                b"{}",
                b"[]",
                b'{"pending": true}',
                b'{"pending": -1}',
                b'{"pending": "0"}',
                b"<html>maintenance</html>",
            ):
                mode["count"] = bad_count
                poll._chosen = None
                code, res = self._run_main()
                self.assertEqual(code, 1, bad_count)
                self.assertFalse(res["ok"], bad_count)
                self.assertEqual(res["error"], "invalid response", bad_count)
            # seen.json must NOT have been pruned by any invalid /count response!
            self.assertEqual(poll.load_json(poll.SEEN_FILE, None), [42])

            mode["count"] = b'{"pending": 1}'
            for bad_req in (b"{}", b"[]", b'{"results": null}', b'{"results": "nope"}', b"not-json"):
                mode["req"] = bad_req
                poll._chosen = None
                code, res = self._run_main()
                self.assertEqual(code, 1, bad_req)
                self.assertFalse(res["ok"], bad_req)
                self.assertEqual(res["error"], "invalid response", bad_req)
        finally:
            srv.shutdown()
            srv.server_close()

    # ---- 4. notify-send safety, URL/poster/field caps, titles & seen ---------

    def test_notify_send_double_dash_escaping_and_cap(self):
        fake_bin = os.path.join(self.tmp.name, "notify_bin")
        os.makedirs(fake_bin, exist_ok=True)
        argv_log = os.path.join(self.tmp.name, "notify_argv.jsonl")
        script = os.path.join(fake_bin, "notify-send")
        with open(script, "w") as f:
            f.write(
                "#!/usr/bin/env python3\n"
                "import json, os, sys\n"
                "with open(os.environ['ARGV_LOG'], 'a') as out:\n"
                "    out.write(json.dumps(sys.argv[1:]) + '\\n')\n"
            )
        os.chmod(script, 0o755)

        old_path = os.environ.get("PATH", "")
        os.environ["PATH"] = fake_bin + ":" + old_path
        os.environ["ARGV_LOG"] = argv_log
        try:
            poll.notify([
                {
                    "requested_by": "--urgency=critical\n<b>user&1</b>",
                    "title": "<script>alert(1)</script> " + ("A" * 400),
                    "year": "2026",
                    "seasons": "S1",
                }
            ])
        finally:
            os.environ["PATH"] = old_path
            os.environ.pop("ARGV_LOG", None)

        with open(argv_log) as f:
            lines = [json.loads(line) for line in f.read().splitlines()]
        self.assertEqual(len(lines), 1)
        args = lines[0]
        self.assertIn("--", args)
        dd_idx = args.index("--")
        self.assertEqual(args[dd_idx + 1], "Request needs approval")
        body = args[dd_idx + 2]
        self.assertLessEqual(len(body), 300)
        self.assertNotIn("\n", body)
        self.assertNotIn("\r", body)
        self.assertNotIn("<", body)
        self.assertNotIn(">", body)
        self.assertIn("&lt;b&gt;user&amp;1&lt;/b&gt;", body)
        self.assertIn("&lt;script&gt;", body)

    def test_web_base_poster_fields_titles_cap_and_seen_hardening(self):
        # _validate_web_base unit checks
        self.assertEqual(poll._validate_web_base("https://seerr.example.com/"), "https://seerr.example.com")
        self.assertEqual(poll._validate_web_base("http://127.0.0.1:5055"), "http://127.0.0.1:5055")
        self.assertEqual(poll._validate_web_base("http://localhost:5055"), "http://localhost:5055")
        for bad_wb in (
            "javascript:alert(1)",
            "file:///etc/passwd",
            "http://10.0.0.5:5055",
            "http://seerr.example.com",
            "https://user:pass@seerr.example.com",
            "https://seerr.example.com?x=1",
            "https://seerr.example.com#frag",
            "https://seerr.example.com:99999",
            "https://seerr.example.com\nfoo",
        ):
            self.assertEqual(poll._validate_web_base(bad_wb), "", bad_wb)

        # _safe_poster_url unit checks
        self.assertEqual(
            poll._safe_poster_url("/valid_Poster-01.jpg"),
            "https://image.tmdb.org/t/p/w185/valid_Poster-01.jpg",
        )
        for bad_poster in (
            "/../etc/passwd",
            "/a..b.jpg",
            "/nested/path.jpg",
            "https://evil.example/a.jpg",
            "/bad?query=1",
            "/" + "a" * 129,
            "no-leading-slash.jpg",
        ):
            self.assertEqual(poll._safe_poster_url(bad_poster), "", bad_poster)

        # End-to-end poll with:
        #  - pre-seeded 550-entry titles.json + corrupted entry
        #  - pre-seeded seen.json with [True, False, {"bad": 1}, "1", 2]
        #  - unsafe WEB_BASE, bad posterPath, oversized control-char fields, non-int id row
        seed_titles = {
            "movie:%d" % i: {
                "title": "Cached %d" % i,
                "year": "2020",
                "poster": "https://evil.example/leak.jpg" if i == 1 else "",
                "resolved": True,
            }
            for i in range(1, 551)
        }
        seed_titles["bad:entry"] = "not-a-dict"
        poll.save_json(poll.TITLES_FILE, seed_titles)
        poll.save_json(poll.SEEN_FILE, [True, False, {"bad": 1}, "1", 2])

        class MetaHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/api/v1/request/count":
                    _send_json(self, 200, {"pending": 3})
                elif self.path.startswith("/api/v1/request?"):
                    _send_json(self, 200, {
                        "results": [
                            {
                                "id": 1,
                                "type": "weird-type",
                                "createdAt": "2026-01-01T00:00:00Z" + ("X" * 80),
                                "media": {"tmdbId": 9001, "mediaType": "weird"},
                                "requestedBy": {"displayName": "u\n\r\x00" + ("R" * 150)},
                                "seasons": [{"seasonNumber": n} for n in range(1, 40)],
                            },
                            {
                                "id": 2,
                                "type": "movie",
                                "createdAt": "2026-01-01T00:00:00Z",
                                "media": {"tmdbId": 1, "mediaType": "movie"},
                                "requestedBy": {"displayName": "seen-user"},
                            },
                            {
                                "id": True,  # bool id must be dropped
                                "type": "movie",
                                "media": {"tmdbId": 2, "mediaType": "movie"},
                            },
                            {
                                "id": -3,  # non-positive id must be dropped
                                "type": "movie",
                                "media": {"tmdbId": 3, "mediaType": "movie"},
                            },
                        ]
                    })
                elif self.path == "/api/v1/movie/9001":
                    _send_json(self, 200, {
                        "title": "T\n\x07" + ("M" * 260),
                        "releaseDate": "2026-05-01",
                        "posterPath": "/../evil.jpg",
                    })
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, *args):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MetaHandler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        notified_ids = []
        orig_notify = poll.notify
        poll.notify = lambda items: notified_ids.extend(it["id"] for it in items)
        try:
            poll.URL = "http://127.0.0.1:%d" % port
            poll.WEB_BASE = "javascript:alert(1)"
            poll.NOTIFY = True
            code, res = self._run_main()
            self.assertEqual(code, 0)
            self.assertTrue(res["ok"])
            self.assertEqual([r["id"] for r in res["requests"]], [1, 2])
            # ID 1 MUST be notified (True in seen.json must not match 1); ID 2 was seen.
            self.assertEqual(notified_ids, [1])

            item1, item2 = res["requests"]
            self.assertEqual(item1["type"], "movie")
            self.assertLessEqual(len(item1["title"]), 200)
            self.assertNotIn("\n", item1["title"])
            self.assertLessEqual(len(item1["requested_by"]), 100)
            self.assertLessEqual(len(item1["seasons"]), 80)
            self.assertLessEqual(len(item1["created_at"]), 40)
            self.assertEqual(item1["poster"], "")
            self.assertEqual(item1["web_url"], "")
            self.assertIs(item1["approvable"], False)
            # Cached item2 (movie without seasons) is approvable; evil poster stripped!
            self.assertEqual(item2["poster"], "")
            self.assertIs(item2["approvable"], True)

            saved_titles = poll.load_json(poll.TITLES_FILE, {})
            self.assertLessEqual(len(saved_titles), 500)
            self.assertIn("movie:9001", saved_titles)
            self.assertNotIn("bad:entry", saved_titles)
        finally:
            poll.notify = orig_notify
            srv.shutdown()
            srv.server_close()

    # ---- 5. QML sanitization & Readiness/watchdog timing parity --------------

    def test_qml_sanitization_and_watchdog_contract(self):
        # Verify Readiness.js MAX_POLL_OVERRUN_MS > SeerrService.qml pollTimeoutMs/actionTimeoutMs
        with open(os.path.join(PLUGIN_DIR, "Readiness.js")) as f:
            readiness_src = f.read()
        with open(os.path.join(PLUGIN_DIR, "SeerrService.qml")) as f:
            svc_src = f.read()

        m_overrun = re.search(r"MAX_POLL_OVERRUN_MS\s*=\s*(\d+)", readiness_src)
        m_poll_tmo = re.search(r"readonly property int pollTimeoutMs:\s*(\d+)", svc_src)
        m_act_tmo = re.search(r"readonly property int actionTimeoutMs:\s*(\d+)", svc_src)
        self.assertIsNotNone(m_overrun)
        self.assertIsNotNone(m_poll_tmo)
        self.assertIsNotNone(m_act_tmo)
        overrun = int(m_overrun.group(1))
        poll_tmo = int(m_poll_tmo.group(1))
        act_tmo = int(m_act_tmo.group(1))
        self.assertGreaterEqual(overrun, 25000)
        self.assertGreater(overrun, poll_tmo)
        self.assertGreater(poll_tmo, 18000)
        self.assertGreater(act_tmo, 18000)

        # Verify actionWatchdog sets actionTimedOut, failedId, actionError, clears busyId, stops action, refreshes
        m_aw = re.search(r"id:\s*actionWatchdog\b[\s\S]*?onTriggered:\s*\{([\s\S]*?)\n\s*\}", svc_src)
        self.assertIsNotNone(m_aw)
        aw_body = m_aw.group(1)
        for token in (
            "svc.actionTimedOut = true",
            "svc.failedId = svc.busyId",
            'svc.actionError = "timed out"',
            "svc.busyId = 0",
            "action.running = false",
            "svc.refresh()",
        ):
            self.assertIn(token, aw_body)

        # Verify act() passes pinned endpoint, origin_id, and request_hash to backend.sh and refuses when absent.
        m_act = re.search(r"function act\([\s\S]*?\n  \}", svc_src)
        self.assertIsNotNone(m_act)
        act_body = m_act.group(0)
        for token in (
            '["bash", pluginDir + "/backend.sh", verb, String(numId), ep, orig, reqHash]',
            "if (!ep || !orig)",
            "if (!reqHash)",
        ):
            self.assertIn(token, act_body)

        with open(os.path.join(PLUGIN_DIR, "Panel.qml")) as f:
            panel_src = f.read()
        self.assertIn(
            "seerr.approve(modelData.id, modelData.endpoint, modelData.origin_id, modelData.request_hash)",
            panel_src,
        )
        self.assertIn(
            "seerr.decline(modelData.id, modelData.endpoint, modelData.origin_id, modelData.request_hash)",
            panel_src,
        )
        self.assertIn("enabled: seerr.busyId === 0 && row.canApprove", panel_src)
        self.assertIn("enabled: seerr.busyId === 0 && row.validTarget", panel_src)
        # Posters must never be instantiated while the popup is closed and must be opt-in.
        self.assertIn("model: root.opened ? seerr.requests : []", panel_src)
        self.assertIn("active: root.opened && root.showPosters && row.validPoster", panel_src)
        self.assertIn("source: (root.opened && root.showPosters && row.validPoster) ? modelData.poster : \"\"", panel_src)
        self.assertIn("? !!root.settings.showPosters : false", panel_src)
        self.assertNotIn("source: row.validPoster ? modelData.poster", panel_src)

        with open(os.path.join(PLUGIN_DIR, "manifest.json")) as f:
            manifest = json.load(f)
        self.assertIs(manifest["barWidget"]["defaults"]["showPosters"], False)
        poster_schema = [s for s in manifest["barWidget"]["schema"] if s["key"] == "showPosters"]
        self.assertEqual(len(poster_schema), 1)
        self.assertEqual(poster_schema[0]["type"], "boolean")
        self.assertIs(poster_schema[0]["defaultValue"], False)
        self.assertIn("image.tmdb.org", poster_schema[0]["label"])

        with open(os.path.join(PLUGIN_DIR, "README.md")) as f:
            readme = f.read()
        self.assertIn("image.tmdb.org", readme)
        self.assertIn("showPosters", readme)
        self.assertIn("./backend.sh approve 140 lan <origin_id> <request_hash>", readme)
        self.assertIn("./backend.sh decline 140 lan <origin_id> <request_hash>", readme)
        self.assertNotRegex(readme, r"\./backend\.sh (?:approve|decline) 140\s*(?:#|\n)")

        # Execute SeerrService.qml's JS helper functions under Node to verify exact runtime behavior.
        fn_block = re.search(
            r"(function cleanText\([\s\S]*?function sanitizeItems\([\s\S]*?\n  \})",
            svc_src,
        )
        self.assertIsNotNone(fn_block)
        node_test = (
            fn_block.group(1)
            + """
const assert = require("node:assert/strict");
assert.equal(cleanPoster("https://image.tmdb.org/t/p/w185/abc_12.jpg"), "https://image.tmdb.org/t/p/w185/abc_12.jpg");
assert.equal(cleanPoster("https://image.tmdb.org/t/p/w185/../evil.jpg"), "");
assert.equal(cleanPoster("https://evil.example/a.jpg"), "");
assert.equal(cleanWebUrl("https://seerr.example/movie/1"), "https://seerr.example/movie/1");
assert.equal(cleanWebUrl("javascript:alert(1)"), "");
assert.equal(cleanWebUrl("file:///etc/passwd"), "");
assert.equal(cleanEndpoint("lan"), "lan");
assert.equal(cleanEndpoint("public"), "public");
assert.equal(cleanEndpoint("other"), "");
const validOrig = "0123456789abcdef0123456789abcdef";
const validHash = "fedcba9876543210fedcba9876543210";
assert.equal(cleanOriginId(validOrig), validOrig);
assert.equal(cleanOriginId("not-hex"), "");
assert.equal(cleanOriginId("0123456789ABCDEF0123456789ABCDEF"), "");
assert.equal(cleanRequestHash(validHash), validHash);
assert.equal(cleanRequestHash("not-hex"), "");
assert.equal(cleanRequestHash("FEDCBA9876543210FEDCBA9876543210"), "");
const items = sanitizeItems([
  { id: 0, title: "zero" },
  { id: -1, title: "neg" },
  { id: "bad", title: "nan" },
  {
    id: 5,
    type: "bogus",
    title: "T\\n" + "x".repeat(250),
    year: "202600000000000",
    poster: "https://evil.example/p.jpg",
    seasons: "S".repeat(120),
    is4k: true,
    approvable: false,
    request_hash: validHash,
    requested_by: "U".repeat(150),
    created_at: "C".repeat(60),
    web_url: "javascript:void(0)"
  }
], "public", validOrig);
assert.equal(items.length, 1);
assert.equal(items[0].id, 5);
assert.equal(items[0].type, "movie");
assert.equal(items[0].title.length, 200);
assert.equal(items[0].year.length, 10);
assert.equal(items[0].poster, "");
assert.equal(items[0].seasons.length, 80);
assert.equal(items[0].is4k, true);
assert.equal(items[0].approvable, false);
assert.equal(items[0].request_hash, validHash);
assert.equal(items[0].requested_by.length, 100);
assert.equal(items[0].created_at.length, 40);
assert.equal(items[0].web_url, "");
assert.equal(items[0].endpoint, "public");
assert.equal(items[0].origin_id, validOrig);
const badItems = sanitizeItems([{ id: 6, title: "ok", request_hash: "short" }], "bogus", "short");
assert.equal(badItems[0].endpoint, "");
assert.equal(badItems[0].origin_id, "");
assert.equal(badItems[0].request_hash, "");
assert.equal(badItems[0].is4k, false);
assert.equal(badItems[0].approvable, true);
"""
        )
        res = subprocess.run(["node", "-e", node_test], capture_output=True, text=True, timeout=5)
        self.assertEqual(res.returncode, 0, res.stderr)

    # ---- 6. Request-fingerprint & season-change race protections -----------

    def test_request_fingerprint_season_guard_and_races(self):
        # Live server simulation: list response includes extra keys (canRemove, profileName, media.seasons)
        # that detail response omits/changes -> request_fingerprint must match across list vs detail!
        base_movie = {
            "id": 7,
            "status": 1,
            "type": "movie",
            "is4k": False,
            "media": {"tmdbId": 555, "mediaType": "movie", "seasons": []},
            "requestedBy": {"id": 2, "displayName": "requester", "permissions": 32},
            "seasons": [],
            "updatedAt": "2026-08-09T13:38:48.000Z",
            "profileId": 3,
            "serverId": 0,
            "rootFolder": "/movies",
            "canRemove": False,
            "profileName": "HD",
        }
        base_tv = {
            "id": 7,
            "status": 1,
            "type": "tv",
            "is4k": False,
            "media": {"tmdbId": 556, "mediaType": "tv", "seasons": [{"seasonNumber": 1}]},
            "requestedBy": {"id": 2, "displayName": "requester", "permissions": 32},
            "seasons": [{"seasonNumber": 1}],
            "updatedAt": "2026-08-09T13:38:48.000Z",
            "profileId": 3,
            "serverId": 0,
            "rootFolder": "/tv",
            "canRemove": False,
            "profileName": "HD",
        }
        state = {"list_item": dict(base_movie), "detail_item": None, "post_item": None}

        def set_item(item):
            state["list_item"] = dict(item)
            det = {k: v for k, v in item.items() if k not in ("canRemove", "profileName")}
            media = dict(item.get("media") or {})
            media.pop("seasons", None)
            det["media"] = media
            state["detail_item"] = det

        set_item(base_movie)
        posts = []
        gets = []

        class RaceHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                gets.append(self.path)
                if self.path == "/api/v1/request/count":
                    _send_json(self, 200, {"pending": 1})
                elif self.path.startswith("/api/v1/request?"):
                    _send_json(self, 200, {"results": [state["list_item"]]})
                elif self.path == "/api/v1/movie/555":
                    _send_json(self, 200, {"title": "Sample Film", "releaseDate": "2024-01-01"})
                elif self.path == "/api/v1/tv/556":
                    _send_json(self, 200, {"name": "Sample Series", "firstAirDate": "2024-01-01"})
                elif self.path == "/api/v1/request/7":
                    _send_json(self, 200, state["detail_item"])
                else:
                    self.send_response(404)
                    self.end_headers()

            def do_POST(self):
                posts.append(self.path)
                status = 3 if self.path.endswith("/decline") else 2
                if state["post_item"] is not None:
                    res = dict(state["post_item"])
                else:
                    res = dict(state["detail_item"], status=status)
                _send_json(self, 200, res)

            def log_message(self, *args):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), RaceHandler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            cfg = os.path.join(self.tmp.name, "race_cfg.json")
            with open(cfg, "w") as f:
                json.dump({"url": "http://127.0.0.1:%d" % port, "api_key": "test-key", "public_url": ""}, f)
            env = dict(os.environ, OMARCHY_SEERR_CONFIG=cfg, XDG_STATE_HOME=self.state_home)

            def run_sh(*args):
                p = subprocess.run([os.path.join(PLUGIN_DIR, "backend.sh"), *args], env=env, capture_output=True, text=True, timeout=10)
                return p.returncode, json.loads(p.stdout)

            # 1. Standard movie request is approvable and emits valid 32-hex fingerprint matching detail response.
            rc, polled = run_sh("poll")
            self.assertEqual(rc, 0)
            row = polled["requests"][0]
            self.assertIs(row["approvable"], True)
            self.assertRegex(row["request_hash"], r"^[0-9a-f]{32}$")
            old_hash = row["request_hash"]
            ep, orig = polled["endpoint"], polled["origin_id"]

            # 2. Mutate movie request on server before approval -> every mutation blocks pre-POST (0 POSTs).
            mutations = [
                {"is4k": True},
                {"updatedAt": "2026-08-09T14:00:00.000Z"},
                {"profileId": 9},
                {"serverId": 2},
                {"rootFolder": "/movies-alt"},
                {"status": 2},
            ]
            for patch in mutations:
                saved_item = dict(state["list_item"])
                set_item(dict(saved_item, **patch))
                posts.clear()
                rc_m, res_m = run_sh("approve", "7", ep, orig, old_hash)
                self.assertEqual(rc_m, 1, patch)
                self.assertFalse(res_m["ok"], patch)
                self.assertEqual(res_m["error"], "request changed", (patch, res_m))
                self.assertEqual(posts, [], "POST was sent despite pre-flight mutation: %r" % (patch,))
                set_item(saved_item)

            # Matching fingerprint on standard movie request approves cleanly.
            posts.clear()
            rc_ok, res_ok = run_sh("approve", "7", ep, orig, old_hash)
            self.assertEqual(rc_ok, 0, res_ok)
            self.assertEqual(res_ok, {"ok": True, "id": 7, "action": "approve"})
            self.assertEqual(posts, ["/api/v1/request/7/approve"])

            # 3. Post-POST concurrent race detection on movie approval.
            for post_patch, want_err in (
                ({"status": 2, "seasons": [{"seasonNumber": 1}]}, "approved request changed"),
                ({"status": 2, "is4k": True}, "approved request changed"),
                ({"status": 2, "media": {"tmdbId": 999, "mediaType": "movie"}}, "approved request changed"),
            ):
                state["post_item"] = dict(state["detail_item"], **post_patch)
                rc_r, res_r = run_sh("approve", "7", ep, orig, old_hash)
                self.assertEqual(rc_r, 1, post_patch)
                self.assertEqual(res_r["error"], want_err, (post_patch, res_r))
            state["post_item"] = None

            # 4. ALL TV requests (including normal S1, 60 seasons S1-S60, >80 chars, and malformed seasons)
            #    must leave approval to Seerr's native web UI (approvable=False, approve refused with 0 POSTs),
            #    while decline still works and detects season mutations before POST!
            for label, seasons_list, want_label in (
                ("single season", [{"seasonNumber": 1}], "S1"),
                ("two seasons", [{"seasonNumber": 1}, {"seasonNumber": 2}], "S1, S2"),
                ("60 contiguous seasons", [{"seasonNumber": n} for n in range(1, 61)], "S1-S60"),
                ("30 non-contiguous seasons", [{"seasonNumber": n * 2 + 1} for n in range(30)], None),
                ("malformed season", [{"seasonNumber": "bad"}], ""),
            ):
                tv_item = dict(base_tv, seasons=seasons_list)
                set_item(tv_item)
                rc, poll_tv = run_sh("poll")
                self.assertEqual(rc, 0, label)
                row_tv = poll_tv["requests"][0]
                if want_label is not None:
                    self.assertEqual(row_tv["seasons"], want_label, label)
                else:
                    self.assertLessEqual(len(row_tv["seasons"]), poll.MAX_SEASONS_LEN)
                    self.assertTrue(row_tv["seasons"].endswith("…"))
                self.assertIs(row_tv["approvable"], False, label)
                posts.clear()
                rc_app, res_app = run_sh("approve", "7", ep, orig, row_tv["request_hash"])
                self.assertEqual(rc_app, 1, label)
                self.assertEqual(res_app["error"], "tv requests must be approved in Seerr", (label, res_app))
                self.assertEqual(posts, [], "TV approve sent POST for %s!" % label)

            # Mutating season 55 (past MAX_ITEMS=50) changes request_hash and blocks even decline.
            s60 = [{"seasonNumber": n} for n in range(1, 61)]
            set_item(dict(base_tv, seasons=s60))
            rc, poll_60 = run_sh("poll")
            h60 = poll_60["requests"][0]["request_hash"]
            set_item(dict(base_tv, seasons=[{"seasonNumber": n} for n in range(1, 61) if n != 55]))
            posts.clear()
            rc_mut_dec, res_mut_dec = run_sh("decline", "7", ep, orig, h60)
            self.assertEqual(rc_mut_dec, 1)
            self.assertEqual(res_mut_dec["error"], "request changed")
            self.assertEqual(posts, [])

            # Unchanged TV decline succeeds cleanly.
            posts.clear()
            rc_dec, res_dec = run_sh("decline", "7", ep, orig, poll.request_fingerprint(state["detail_item"]))
            self.assertEqual(rc_dec, 0, res_dec)
            self.assertEqual(posts, ["/api/v1/request/7/decline"])

            # 5. REQUEST_ADVANCED requester on a movie request -> approvable=False, approve refused pre-POST, decline allowed.
            adv_movie = dict(
                base_movie,
                requestedBy={"id": 9, "displayName": "power-user", "permissions": 32 | 8192},
            )
            set_item(adv_movie)
            rc, poll_adv = run_sh("poll")
            self.assertEqual(rc, 0)
            row_adv = poll_adv["requests"][0]
            self.assertIs(row_adv["approvable"], False)
            posts.clear()
            rc_adv, res_adv = run_sh("approve", "7", ep, orig, row_adv["request_hash"])
            self.assertEqual(rc_adv, 1)
            self.assertEqual(res_adv["error"], "mutable requests must be approved in Seerr", res_adv)
            self.assertEqual(posts, [])
            rc_adv_dec, res_adv_dec = run_sh("decline", "7", ep, orig, row_adv["request_hash"])
            self.assertEqual(rc_adv_dec, 0, res_adv_dec)
            self.assertEqual(posts, ["/api/v1/request/7/decline"])

            # 6. Movie request with unexpected seasons or weird type -> approvable=False, approve refused pre-POST.
            for bad_item in (
                dict(base_movie, seasons=[{"seasonNumber": 1}]),
                dict(base_movie, type="weird"),
            ):
                set_item(bad_item)
                rc, poll_bad = run_sh("poll")
                self.assertEqual(rc, 0)
                row_bad = poll_bad["requests"][0]
                self.assertIs(row_bad["approvable"], False)
                posts.clear()
                rc_bad, res_bad = run_sh("approve", "7", ep, orig, row_bad["request_hash"])
                self.assertEqual(rc_bad, 1)
                self.assertEqual(res_bad["error"], "request must be approved in Seerr", res_bad)
                self.assertEqual(posts, [])
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
