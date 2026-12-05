#!/usr/bin/env python3
"""Comprehensive hardening regression suite for omarchy-seerr-requests.

Run with:
    python3 -B hardening.test.py

Uses only local ephemeral loopback sockets, synthetic payloads, and temporary
directories (zero real servers, credentials, or media metadata).
"""

import contextlib
import fcntl
import http.server
import io
import json
import os
import re
import signal
import socket
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
import zlib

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


def _make_cert(cert_path, key_path, subj, san):
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-days", "1", "-subj", subj,
            "-addext", "subjectAltName=%s" % san,
            "-keyout", key_path, "-out", cert_path,
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _start_tls_http_server(handler_cls, cert, key):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(cert, key)
    srv.socket = sctx.wrap_socket(srv.socket, server_side=True)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, port


class HardeningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tls_tmp = tempfile.TemporaryDirectory()
        cls._cert = os.path.join(cls._tls_tmp.name, "cert.pem")
        cls._key = os.path.join(cls._tls_tmp.name, "key.pem")
        cls._rogue_cert = os.path.join(cls._tls_tmp.name, "rogue-cert.pem")
        cls._rogue_key = os.path.join(cls._tls_tmp.name, "rogue-key.pem")
        cls._wronghost_cert = os.path.join(cls._tls_tmp.name, "wronghost-cert.pem")
        cls._wronghost_key = os.path.join(cls._tls_tmp.name, "wronghost-key.pem")
        cls._bundle = os.path.join(cls._tls_tmp.name, "bundle.pem")
        _make_cert(cls._cert, cls._key, "/CN=127.0.0.1", "IP:127.0.0.1,IP:::1,DNS:localhost")
        _make_cert(cls._rogue_cert, cls._rogue_key, "/CN=127.0.0.1", "IP:127.0.0.1,DNS:localhost")
        _make_cert(cls._wronghost_cert, cls._wronghost_key, "/CN=other.example", "DNS:other.example")
        with open(cls._bundle, "wb") as out:
            for p in (cls._cert, cls._wronghost_cert):
                with open(p, "rb") as src:
                    out.write(src.read())

    @classmethod
    def tearDownClass(cls):
        cls._tls_tmp.cleanup()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state_home = os.path.join(self.tmp.name, "state")
        os.makedirs(self.state_home, mode=0o700, exist_ok=True)
        self._old_ssl_cert_file = os.environ.get("SSL_CERT_FILE")
        os.environ["SSL_CERT_FILE"] = self._bundle
        poll._TLS_CACHE = (None, None)
        self._saved = {
            "STATE_DIR": poll.STATE_DIR,
            "SEEN_FILE": poll.SEEN_FILE,
            "TITLES_FILE": poll.TITLES_FILE,
            "ENDPOINT_FILE": poll.ENDPOINT_FILE,
            "NOTIFY_CANCEL_FILE": poll.NOTIFY_CANCEL_FILE,
            "PENDING_POSTERS_FILE": poll.PENDING_POSTERS_FILE,
            "POSTER_FETCH_BASE": poll.POSTER_FETCH_BASE,
            "POSTER_DEADLINE_SEC": poll.POSTER_DEADLINE_SEC,
            "POSTER_TIMEOUT": poll.POSTER_TIMEOUT,
            "MAX_POSTER_CACHE": poll.MAX_POSTER_CACHE,
            "MAX_POSTER_CACHE_BYTES": poll.MAX_POSTER_CACHE_BYTES,
            "URL": poll.URL,
            "PUBLIC_URL": poll.PUBLIC_URL,
            "API_KEY": poll.API_KEY,
            "WEB_BASE": poll.WEB_BASE,
            "NOTIFY": poll.NOTIFY,
            "STAGE_NOTIFY": poll.STAGE_NOTIFY,
            "NOTIFY_SESSION": poll.NOTIFY_SESSION,
            "NOTIFY_EPOCH_RAW": poll.NOTIFY_EPOCH_RAW,
            "POLL_DEADLINE_SEC": poll.POLL_DEADLINE_SEC,
            "NOTIFY_DEADLINE_SEC": poll.NOTIFY_DEADLINE_SEC,
            "MAX_CANCEL_SESSIONS": poll.MAX_CANCEL_SESSIONS,
            "LAN_TIMEOUT": poll.LAN_TIMEOUT,
            "PUBLIC_TIMEOUT": poll.PUBLIC_TIMEOUT,
            "_chosen": poll._chosen,
            "_LAST_ENDPOINT": poll._LAST_ENDPOINT,
            "_notify_aborted": poll._notify_aborted,
            "_poster_aborted": poll._poster_aborted,
            "argv": list(sys.argv),
        }
        self._set_state_dir(os.path.join(self.state_home, "omarchy-seerr"))
        poll.PUBLIC_URL = ""
        poll.API_KEY = "test-api-key"
        poll.NOTIFY = False
        poll.STAGE_NOTIFY = False
        poll.NOTIFY_SESSION = ""
        poll.NOTIFY_EPOCH_RAW = ""
        poll._chosen = None
        poll._LAST_ENDPOINT = None
        poll._notify_aborted = False
        poll._poster_aborted = False
        poll._start_deadline(None)

    def tearDown(self):
        poll._start_deadline(None)
        if self._old_ssl_cert_file is None:
            os.environ.pop("SSL_CERT_FILE", None)
        else:
            os.environ["SSL_CERT_FILE"] = self._old_ssl_cert_file
        poll._TLS_CACHE = (None, None)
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
        poll.NOTIFY_CANCEL_FILE = os.path.join(state_dir, "notify_cancel.json")
        poll.PENDING_POSTERS_FILE = os.path.join(state_dir, "pending_posters.json")

    def _mkdir700(self, *parts):
        cur = self.tmp.name
        for p in parts:
            cur = os.path.join(cur, p)
            os.makedirs(cur, mode=0o700, exist_ok=True)
            os.chmod(cur, 0o700)
        return cur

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

    def test_poll_slow_headers_deadline(self):
        sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        sctx.load_cert_chain(self._cert, self._key)

        def slow_headers(raw_conn, stop):
            conn = None
            try:
                conn = sctx.wrap_socket(raw_conn, server_side=True)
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
                conn.sendall(b'Content-Length: 13\r\n\r\n{"pending":0}')
            except OSError:
                pass
            finally:
                if conn is not None:
                    conn.close()
                else:
                    raw_conn.close()

        srv, port, stop = _start_raw_tcp_server(slow_headers)
        try:
            poll.URL = "https://127.0.0.1:%d" % port
            poll.WEB_BASE = poll.URL
            poll.POLL_DEADLINE_SEC = 0.5
            poll.LAN_TIMEOUT = 5.0
            t0 = time.monotonic()
            code, res = self._run_main()
            elapsed = time.monotonic() - t0
            self.assertEqual(code, 1)
            self.assertFalse(res["ok"])
            self.assertEqual(res["error"], "poll timed out")
            self.assertLess(elapsed, 1.5)
        finally:
            stop.set()
            srv.close()

    def test_poll_slow_body_deadline(self):
        sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        sctx.load_cert_chain(self._cert, self._key)

        def slow_body(raw_conn, stop):
            conn = None
            try:
                conn = sctx.wrap_socket(raw_conn, server_side=True)
                conn.settimeout(1.0)
                try:
                    conn.recv(4096)
                except OSError:
                    pass
                body = b'{"pending":0,"pad":"' + b"x" * 200 + b'"}'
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
                if conn is not None:
                    conn.close()
                else:
                    raw_conn.close()

        srv, port, stop = _start_raw_tcp_server(slow_body)
        try:
            poll.URL = "https://127.0.0.1:%d" % port
            poll.WEB_BASE = poll.URL
            poll.POLL_DEADLINE_SEC = 0.5
            poll.LAN_TIMEOUT = 5.0
            t0 = time.monotonic()
            code, res = self._run_main()
            elapsed = time.monotonic() - t0
            self.assertEqual(code, 1)
            self.assertFalse(res["ok"])
            self.assertEqual(res["error"], "poll timed out")
            self.assertLess(elapsed, 1.5)
        finally:
            stop.set()
            srv.close()

    def test_poll_blocked_dns_deadline(self):
        orig = socket.getaddrinfo

        def hung_dns(host, port, *args, **kwargs):
            time.sleep(4.0)
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", int(port)))]

        socket.getaddrinfo = hung_dns
        try:
            poll.URL = "https://slow-dns.invalid:8443"
            poll.WEB_BASE = poll.URL
            poll.POLL_DEADLINE_SEC = 0.45
            poll.LAN_TIMEOUT = 5.0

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
            poll.POLL_DEADLINE_SEC = 0.45
            poll.LAN_TIMEOUT = 5.0
            t0 = time.monotonic()
            code, res = self._run_main()
            elapsed = time.monotonic() - t0
            self.assertEqual(code, 1)
            self.assertEqual(res["error"], "poll timed out")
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
            poll.POLL_DEADLINE_SEC = 0.5
            poll.LAN_TIMEOUT = 5.0
            t0 = time.monotonic()
            code, res = self._run_main()
            elapsed = time.monotonic() - t0
            self.assertEqual(code, 1)
            self.assertEqual(res["error"], "poll timed out")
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
            json.dump({"url": "https://127.0.0.1:1", "api_key": "k", "public_url": ""}, f)
        os.chmod(cfg, 0o600)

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
                [os.path.join(PLUGIN_DIR, "backend.sh"), "poll"],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(proc.returncode, exit_code)
            payload = json.loads(proc.stdout.strip())
            self.assertFalse(payload["ok"])
            self.assertEqual(payload["error"], "timed out")

        # SIGTERM to backend.sh while child is waiting on a stalled TLS socket -> clean JSON & no orphan
        def stall_tls(conn, stop_ev):
            try:
                stop_ev.wait(10.0)
            finally:
                conn.close()

        srv, port, stop = _start_raw_tcp_server(stall_tls)
        try:
            cfg2 = os.path.join(self.tmp.name, "cfg_term.json")
            with open(cfg2, "w") as f:
                json.dump({"url": "https://127.0.0.1:%d" % port, "api_key": "k", "public_url": ""}, f)
            os.chmod(cfg2, 0o600)
            env = os.environ.copy()
            env["OMARCHY_SEERR_CONFIG"] = cfg2
            env["XDG_STATE_HOME"] = self.state_home
            proc = subprocess.Popen(
                [os.path.join(PLUGIN_DIR, "backend.sh"), "poll"],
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

    def test_verified_https_only_rejects_loopback_http(self):
        # Plain-HTTP connection/handler helpers must be completely absent.
        self.assertFalse(hasattr(poll, "_LoopbackHTTPConnection"))
        self.assertFalse(hasattr(poll, "_LoopbackHTTPHandler"))
        self.assertFalse(hasattr(poll, "_LOOPBACK_NETS"))

        # Raw TCP listener on loopback records any incoming connection or bytes.
        tcp_hits = []

        def trap_conn(conn, _stop):
            try:
                conn.settimeout(0.2)
                data = b""
                try:
                    data = conn.recv(4096)
                except OSError:
                    pass
                tcp_hits.append(data)
            finally:
                conn.close()

        trap_srv, trap_port, trap_stop = _start_raw_tcp_server(trap_conn)
        try:
            # 1. Plain HTTP to any loopback form is rejected pre-connect (zero TCP hits).
            for bad_url in (
                "http://127.0.0.1:%d" % trap_port,
                "http://localhost:%d" % trap_port,
                "http://127.0.0.2:%d" % trap_port,
                "http://[::1]:%d" % trap_port,
            ):
                poll._chosen = None
                poll.URL = bad_url
                poll.PUBLIC_URL = ""
                poll.WEB_BASE = bad_url
                code, res = self._run_main()
                self.assertEqual(code, 1, bad_url)
                self.assertFalse(res["ok"], bad_url)
                self.assertEqual(res["error"], "url must be https", (bad_url, res))

            # Direct _call and _OPENER.open on loopback http:// also refuse pre-connect.
            with self.assertRaises(poll.EndpointRefused) as ctx:
                poll._call("lan", "http://127.0.0.1:%d" % trap_port, "/api/v1/request/count", 2.0)
            self.assertEqual(str(ctx.exception), "url must be https")

            with self.assertRaises(poll.EndpointRefused) as ctx2:
                poll._call("public", "http://127.0.0.1:%d" % trap_port, "/api/v1/request/count", 2.0)
            self.assertEqual(str(ctx2.exception), "public_url must be https")

            with self.assertRaises(poll.EndpointRefused):
                poll._OPENER.open(
                    urllib.request.Request(
                        "http://127.0.0.1:%d/api/v1/request/count" % trap_port,
                        headers={"X-Api-Key": poll.API_KEY},
                    ),
                    timeout=2.0,
                )

            self.assertEqual(tcp_hits, [], "plain HTTP loopback must never open a socket")

            # 2. A plain-HTTP listener reached via https:// fails TLS handshake before key send.
            plain_keys = []

            class PlainHTTPHandler(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    plain_keys.append(self.headers.get("X-Api-Key", ""))
                    _send_json(self, 200, {"pending": 0})

                def log_message(self, *args):
                    pass

            plain_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), PlainHTTPHandler)
            plain_port = plain_srv.server_address[1]
            threading.Thread(target=plain_srv.serve_forever, daemon=True).start()
            try:
                poll._chosen = None
                poll.URL = "https://127.0.0.1:%d" % plain_port
                poll.PUBLIC_URL = ""
                code, res = self._run_main()
                self.assertEqual(code, 1)
                self.assertEqual(res["error"], "tls verify failed")
                self.assertEqual(plain_keys, [])
            finally:
                plain_srv.shutdown()
                plain_srv.server_close()

            # 3. Untrusted cert and wrong-hostname cert on loopback fail TLS before sending key.
            rogue_keys = []

            class RogueHandler(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    rogue_keys.append(self.headers.get("X-Api-Key", ""))
                    _send_json(self, 200, {"pending": 0})

                def log_message(self, *args):
                    pass

            for label, cert, key in (
                ("untrusted loopback cert", self._rogue_cert, self._rogue_key),
                ("wrong-hostname loopback cert", self._wronghost_cert, self._wronghost_key),
            ):
                rsrv, rport = _start_tls_http_server(RogueHandler, cert, key)
                try:
                    poll._chosen = None
                    poll.URL = "https://127.0.0.1:%d" % rport
                    poll.PUBLIC_URL = ""
                    code, res = self._run_main()
                    self.assertEqual(code, 1, label)
                    self.assertEqual(res["error"], "tls verify failed", (label, res))
                    self.assertEqual(rogue_keys, [], label)
                finally:
                    rsrv.shutdown()
                    rsrv.server_close()

            # 4. Verified HTTPS on loopback (127.0.0.1 and localhost) succeeds and sends key.
            ok_keys = []

            class VerifiedHandler(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    ok_keys.append(self.headers.get("X-Api-Key", ""))
                    _send_json(self, 200, {"pending": 0})

                def log_message(self, *args):
                    pass

            vsrv, vport = _start_tls_http_server(VerifiedHandler, self._cert, self._key)
            try:
                for host in ("127.0.0.1", "localhost"):
                    ok_keys.clear()
                    poll._chosen = None
                    poll.URL = "https://%s:%d" % (host, vport)
                    poll.PUBLIC_URL = ""
                    poll.WEB_BASE = poll.URL
                    code, res = self._run_main()
                    self.assertEqual(code, 0, host)
                    self.assertTrue(res["ok"], host)
                    self.assertEqual(ok_keys, [poll.API_KEY], host)
            finally:
                vsrv.shutdown()
                vsrv.server_close()
        finally:
            trap_stop.set()
            trap_srv.close()

    # ---- 2. Non-recursive failover & hardened state I/O ----------------------

    def test_unwritable_endpoint_json_never_recurses_and_tracks_last_endpoint(self):
        class OkHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                _send_json(self, 200, {"pending": 0})

            def log_message(self, *args):
                pass

        srv, lan_port = _start_tls_http_server(OkHandler, self._cert, self._key)

        ro_state = self._mkdir700("ro_state", "omarchy-seerr")
        self._set_state_dir(ro_state)
        with open(poll.ENDPOINT_FILE, "w") as f:
            json.dump({"which": "public", "since": time.time()}, f)
        os.chmod(ro_state, 0o500)

        calls = []
        orig_call = poll._call

        def spy_call(which, base, path, timeout):
            calls.append(which)
            return orig_call(which, base, path, timeout)

        poll._call = spy_call
        try:
            # Case A: sticky public dead, LAN alive, endpoint.json unwritable
            poll.URL = "https://127.0.0.1:%d" % lan_port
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
            poll.URL = "https://127.0.0.1:1"
            poll.PUBLIC_URL = "https://127.0.0.1:2"
            code2, res2 = self._run_main()
            self.assertEqual(code2, 1)
            self.assertFalse(res2["ok"])
            self.assertEqual(calls, ["public", "lan"])
        finally:
            poll._call = orig_call
            os.chmod(ro_state, 0o700)
            srv.shutdown()
            srv.server_close()

    def test_web_base_never_becomes_api_fallback_without_explicit_public_url(self):
        web_base_hits = []
        api_hits = []

        class WebBaseTrapHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                web_base_hits.append((self.path, self.headers.get("X-Api-Key", "")))
                _send_json(self, 200, {"pending": 0})

            def log_message(self, *args):
                pass

        class SeerrAPIHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                api_hits.append((self.path, self.headers.get("X-Api-Key", "")))
                if self.path == "/api/v1/request/count":
                    _send_json(self, 200, {"pending": 1})
                elif self.path.startswith("/api/v1/request?"):
                    _send_json(self, 200, {
                        "results": [
                            {
                                "id": 11,
                                "type": "movie",
                                "createdAt": "2026-08-09T13:38:48.000Z",
                                "media": {"tmdbId": 555, "mediaType": "movie"},
                                "requestedBy": {"displayName": "requester"},
                            }
                        ]
                    })
                elif self.path == "/api/v1/movie/555":
                    _send_json(self, 200, {"title": "Sample Film", "releaseDate": "2024-01-01"})
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, *args):
                pass

        web_srv, web_port = _start_tls_http_server(WebBaseTrapHandler, self._cert, self._key)
        api_srv, api_port = _start_tls_http_server(SeerrAPIHandler, self._cert, self._key)
        try:
            web_origin = "https://127.0.0.1:%d" % web_port
            api_origin = "https://127.0.0.1:%d" % api_port
            dead_origin = "https://127.0.0.1:1"
            cfg_path = os.path.join(self.tmp.name, "fallback_cfg.json")
            env = dict(os.environ, OMARCHY_SEERR_CONFIG=cfg_path, XDG_STATE_HOME=self.state_home)

            # 1. With url unreachable and public_url omitted / null / empty, web_base must
            #    never be contacted or receive X-Api-Key (even with stale sticky-public state).
            endpoint_file = os.path.join(self.state_home, "omarchy-seerr", "endpoint.json")
            os.makedirs(os.path.dirname(endpoint_file), mode=0o700, exist_ok=True)
            for label, extra in (
                ("omitted", {}),
                ("null", {"public_url": None}),
                ("empty", {"public_url": ""}),
            ):
                with open(endpoint_file, "w") as f:
                    json.dump(
                        {
                            "which": "public",
                            "since": time.time(),
                            "origin_id": poll._origin_id(web_origin),
                        },
                        f,
                    )
                cfg = {"url": dead_origin, "api_key": "admin-secret", "web_base": web_origin}
                cfg.update(extra)
                with open(cfg_path, "w") as f:
                    json.dump(cfg, f)
                os.chmod(cfg_path, 0o600)
                proc = subprocess.run(
                    [os.path.join(PLUGIN_DIR, "backend.sh"), "poll"],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(proc.returncode, 1, label)
                res = json.loads(proc.stdout)
                self.assertFalse(res["ok"], label)
                self.assertEqual(res["error"], "unreachable", (label, res))
            self.assertEqual(web_base_hits, [], "web_base must never receive API requests")

            # 2. When url is reachable and public_url is unset, browser links still use
            #    web_base while API calls go strictly to url.
            with open(cfg_path, "w") as f:
                json.dump(
                    {"url": api_origin, "api_key": "admin-secret", "web_base": web_origin},
                    f,
                )
            os.chmod(cfg_path, 0o600)
            proc_lan = subprocess.run(
                [os.path.join(PLUGIN_DIR, "backend.sh"), "poll"],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(proc_lan.returncode, 0, proc_lan.stderr)
            res_lan = json.loads(proc_lan.stdout)
            self.assertTrue(res_lan["ok"])
            self.assertEqual(res_lan["endpoint"], "lan")
            self.assertEqual(res_lan["requests"][0]["web_url"], "%s/movie/555" % web_origin)
            self.assertEqual(web_base_hits, [])
            self.assertTrue(any(k == "admin-secret" for _, k in api_hits))

            # 3. When public_url IS explicitly configured, failover reaches public_url
            #    while web_base remains browser-links-only and receives zero API calls.
            api_hits.clear()
            with open(cfg_path, "w") as f:
                json.dump(
                    {
                        "url": dead_origin,
                        "api_key": "admin-secret",
                        "web_base": web_origin,
                        "public_url": api_origin,
                    },
                    f,
                )
            os.chmod(cfg_path, 0o600)
            proc_pub = subprocess.run(
                [os.path.join(PLUGIN_DIR, "backend.sh"), "poll"],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(proc_pub.returncode, 0, proc_pub.stderr)
            res_pub = json.loads(proc_pub.stdout)
            self.assertTrue(res_pub["ok"])
            self.assertEqual(res_pub["endpoint"], "public")
            self.assertEqual(res_pub["requests"][0]["web_url"], "%s/movie/555" % web_origin)
            self.assertEqual(web_base_hits, [])
            self.assertTrue(any(k == "admin-secret" for _, k in api_hits))
        finally:
            web_srv.shutdown()
            web_srv.server_close()
            api_srv.shutdown()
            api_srv.server_close()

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
        pub_orig = poll._origin_id("https://public.example:443")
        other_orig = poll._origin_id("https://other.example:443")
        self.assertTrue(poll._sticky_public_valid({"which": "public", "since": now - 10}, now))
        self.assertTrue(
            poll._sticky_public_valid(
                {"which": "public", "since": now - 10, "origin_id": pub_orig},
                now,
                expected_origin_id=pub_orig,
            )
        )
        self.assertFalse(
            poll._sticky_public_valid(
                {"which": "public", "since": now - 10, "origin_id": other_orig},
                now,
                expected_origin_id=pub_orig,
            )
        )
        self.assertFalse(poll._sticky_public_valid({"which": "public", "since": now + 10}, now))
        self.assertFalse(poll._sticky_public_valid({"which": "public", "since": float("nan")}, now))
        self.assertFalse(poll._sticky_public_valid({"which": "public", "since": float("inf")}, now))
        self.assertFalse(poll._sticky_public_valid({"which": "public", "since": True}, now))
        self.assertFalse(poll._sticky_public_valid(["public"], now))
        self.assertFalse(poll._sticky_public_valid({"which": "public", "since": now - 700}, now))

    # ---- 3. Read-only surface & /count /request strictness -----------------

    def test_read_only_surface_and_season_formatting(self):
        # Write-action entrypoints must not exist anywhere in poll.py.
        self.assertFalse(hasattr(poll, "act"))
        self.assertFalse(hasattr(poll, "request_fingerprint"))
        self.assertFalse(hasattr(poll, "_approval_block_reason"))
        with open(os.path.join(PLUGIN_DIR, "poll.py"), encoding="utf-8") as f:
            poll_src = f.read()
        for forbidden in ('method="POST"', '"PUT"', '"DELETE"', "/approve", "/decline"):
            self.assertNotIn(forbidden, poll_src)

        base_movie = {
            "id": 7,
            "status": 1,
            "type": "movie",
            "is4k": False,
            "media": {"tmdbId": 555, "mediaType": "movie"},
            "requestedBy": {"id": 2, "displayName": "requester"},
            "seasons": [],
            "createdAt": "2026-08-09T13:38:48.000Z",
        }
        base_tv = {
            "id": 8,
            "status": 1,
            "type": "tv",
            "is4k": True,
            "media": {"tmdbId": 556, "mediaType": "tv"},
            "requestedBy": {"id": 2, "displayName": "requester"},
            "seasons": [{"seasonNumber": 1}],
            "createdAt": "2026-08-09T13:38:48.000Z",
        }
        fallback_item = {
            "id": 9,
            "status": 1,
            "type": "movie",
            "is4k": False,
            "media": {},
            "requestedBy": {"id": 2, "displayName": "requester"},
            "createdAt": "2026-08-09T13:38:48.000Z",
        }
        state = {"results": [base_movie]}
        gets = []
        posts = []

        class ReadOnlyHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                gets.append(self.path)
                if self.path == "/api/v1/request/count":
                    _send_json(self, 200, {"pending": len(state["results"])})
                elif self.path.startswith("/api/v1/request?"):
                    _send_json(self, 200, {"results": state["results"]})
                elif self.path == "/api/v1/movie/555":
                    _send_json(self, 200, {"title": "Sample Film", "releaseDate": "2024-01-01"})
                elif self.path == "/api/v1/tv/556":
                    _send_json(self, 200, {"name": "Sample Series", "firstAirDate": "2024-01-01"})
                else:
                    self.send_response(404)
                    self.end_headers()

            def do_POST(self):
                posts.append(self.path)
                _send_json(self, 405, {"error": "POST disabled"})

            def log_message(self, *args):
                pass

        srv, port = _start_tls_http_server(ReadOnlyHandler, self._cert, self._key)
        try:
            cfg = os.path.join(self.tmp.name, "ro_cfg.json")
            with open(cfg, "w") as f:
                json.dump({"url": "https://127.0.0.1:%d" % port, "api_key": "test-key", "public_url": ""}, f)
            os.chmod(cfg, 0o600)
            env = dict(os.environ, OMARCHY_SEERR_CONFIG=cfg, XDG_STATE_HOME=self.state_home)

            # Both backend.sh and poll.py refuse write/unknown subcommands pre-network.
            for cmd in (
                [os.path.join(PLUGIN_DIR, "backend.sh"), "approve", "7"],
                [os.path.join(PLUGIN_DIR, "backend.sh"), "decline", "7"],
                [os.path.join(PLUGIN_DIR, "backend.sh"), "approve", "7", "lan", "a" * 32, "b" * 32],
                [os.path.join(PLUGIN_DIR, "backend.sh"), "bogus"],
                [sys.executable, "-B", os.path.join(PLUGIN_DIR, "poll.py"), "approve", "7"],
                [sys.executable, "-B", os.path.join(PLUGIN_DIR, "poll.py"), "decline", "7"],
            ):
                py_env = dict(env, SEERR_URL="https://127.0.0.1:%d" % port, SEERR_API_KEY="test-key")
                p = subprocess.run(cmd, env=py_env, capture_output=True, text=True, timeout=10)
                self.assertEqual(p.returncode, 1, cmd)
                res = json.loads(p.stdout)
                self.assertFalse(res["ok"], cmd)
                self.assertEqual(res["error"], "unknown command", (cmd, res))
            self.assertEqual(gets, [])
            self.assertEqual(posts, [])

            # End-to-end poll emits valid web_url values without approvable/request_hash/origin_id.
            state["results"] = [base_movie, base_tv, fallback_item]
            p_poll = subprocess.run(
                [os.path.join(PLUGIN_DIR, "backend.sh"), "poll"],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(p_poll.returncode, 0, p_poll.stderr)
            polled = json.loads(p_poll.stdout)
            self.assertTrue(polled["ok"])
            self.assertEqual(polled["endpoint"], "lan")
            self.assertNotIn("origin_id", polled)
            self.assertEqual(len(polled["requests"]), 3)
            self.assertEqual(polled["requests"][0]["web_url"], "https://127.0.0.1:%d/movie/555" % port)
            self.assertEqual(polled["requests"][1]["web_url"], "https://127.0.0.1:%d/tv/556" % port)
            self.assertEqual(polled["requests"][2]["web_url"], "https://127.0.0.1:%d/requests" % port)
            for row in polled["requests"]:
                self.assertNotIn("approvable", row)
                self.assertNotIn("request_hash", row)

            # Season formatting stays accurate and length-bounded.
            poll.URL = "https://127.0.0.1:%d" % port
            poll.WEB_BASE = poll.URL
            for label, seasons_list, want_label in (
                ("single season", [{"seasonNumber": 1}], "S1"),
                ("two seasons", [{"seasonNumber": 1}, {"seasonNumber": 2}], "S1, S2"),
                ("60 contiguous seasons", [{"seasonNumber": n} for n in range(1, 61)], "S1-S60"),
                ("30 non-contiguous seasons", [{"seasonNumber": n * 2 + 1} for n in range(30)], None),
                ("malformed season", [{"seasonNumber": "bad"}], ""),
            ):
                state["results"] = [dict(base_tv, seasons=seasons_list)]
                poll._chosen = None
                code, poll_tv = self._run_main()
                self.assertEqual(code, 0, label)
                row_tv = poll_tv["requests"][0]
                if want_label is not None:
                    self.assertEqual(row_tv["seasons"], want_label, label)
                else:
                    self.assertLessEqual(len(row_tv["seasons"]), poll.MAX_SEASONS_LEN)
                    self.assertTrue(row_tv["seasons"].endswith("…"))
            self.assertEqual(posts, [])
        finally:
            srv.shutdown()
            srv.server_close()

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

        srv, port = _start_tls_http_server(BadRespHandler, self._cert, self._key)
        try:
            poll.URL = "https://127.0.0.1:%d" % port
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

    # ---- 4. D-Bus notification IPC safety, URL/poster/field caps, titles & seen

    @staticmethod
    def _decode_notify_body(raw):
        pos = 0

        def align(n):
            nonlocal pos
            rem = pos % n
            if rem:
                pos += n - rem

        def read_u32():
            nonlocal pos
            align(4)
            val = struct.unpack_from("<I", raw, pos)[0]
            pos += 4
            return val

        def read_i32():
            nonlocal pos
            align(4)
            val = struct.unpack_from("<i", raw, pos)[0]
            pos += 4
            return val

        def read_str():
            nonlocal pos
            n = read_u32()
            s = raw[pos : pos + n].decode("utf-8")
            assert raw[pos + n] == 0
            pos += n + 1
            return s

        app_name = read_str()
        replaces_id = read_u32()
        app_icon = read_str()
        summary = read_str()
        body = read_str()
        actions_len = read_u32()
        assert actions_len == 0
        hints_len = read_u32()
        align(8)
        hints_end = pos + hints_len
        hints = {}
        while pos < hints_end:
            align(8)
            k = read_str()
            sig_len = raw[pos]
            pos += 1
            sig = raw[pos : pos + sig_len].decode("ascii")
            pos += sig_len + 1
            assert sig == "y"
            v = raw[pos]
            pos += 1
            hints[k] = v
        assert pos == hints_end
        expire_timeout = read_i32()
        assert pos == len(raw)
        return {
            "app_name": app_name,
            "replaces_id": replaces_id,
            "app_icon": app_icon,
            "summary": summary,
            "body": body,
            "hints": hints,
            "expire_timeout": expire_timeout,
        }

    @staticmethod
    def _build_dbus_reply(msg_type, serial, reply_serial, body=b"", sig=""):
        fields = bytearray()
        poll._dbus_pack_header_field(fields, 5, "u", reply_serial)
        if msg_type == 3:
            poll._dbus_pack_header_field(
                fields, 4, "s", "org.freedesktop.DBus.Error.ServiceUnknown"
            )
        if sig:
            poll._dbus_pack_header_field(fields, 8, "g", sig)
        hdr = bytearray(
            struct.pack("<BBBBIII", ord("l"), msg_type, 0, 1, len(body), serial, len(fields))
        )
        hdr.extend(fields)
        poll._dbus_align(hdr, 8)
        hdr.extend(body)
        return bytes(hdr)

    def _start_fake_dbus(self, sock_path, mode="ok", on_notify=None, stall_event=None, max_conns=1):
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(sock_path)
        srv.listen(5)
        srv.settimeout(3.0)
        received = []
        raw_bytes = []

        def recv_exact(conn, n):
            buf = bytearray()
            while len(buf) < n:
                chunk = conn.recv(n - len(buf))
                if not chunk:
                    raise EOFError()
                buf.extend(chunk)
            return bytes(buf)

        def read_line(conn):
            buf = bytearray()
            while len(buf) < 4096:
                b = conn.recv(1)
                if not b:
                    raise EOFError()
                buf.extend(b)
                if buf.endswith(b"\r\n"):
                    return bytes(buf[:-2])
            raise ValueError()

        def serve():
            for _ in range(max_conns):
                try:
                    conn, _ = srv.accept()
                except OSError:
                    return
                conn.settimeout(5.0)
                with conn:
                    if mode == "capture_raw":
                        try:
                            chunk = conn.recv(4096)
                            if chunk:
                                raw_bytes.append(chunk)
                        except OSError:
                            pass
                        return
                    try:
                        nul = recv_exact(conn, 1)
                        assert nul == b"\x00"
                        auth_line = read_line(conn)
                        assert auth_line.startswith(b"AUTH EXTERNAL ")
                        if mode == "challenge":
                            conn.sendall(b"DATA\r\n")
                            assert read_line(conn) == b"DATA"
                        conn.sendall(b"OK 0123456789abcdef0123456789abcdef\r\n")
                        assert read_line(conn) == b"BEGIN"
                        reply_seq = 1
                        while True:
                            hdr = recv_exact(conn, 16)
                            body_len, serial, fields_len = struct.unpack("<III", hdr[4:16])
                            pad = (-fields_len) % 8
                            fields = recv_exact(conn, fields_len)
                            if pad:
                                recv_exact(conn, pad)
                            body = recv_exact(conn, body_len) if body_len else b""
                            if b"Hello\x00" in fields:
                                # Send an unsolicited signal first to test skipping signals.
                                sig_hdr = bytearray(
                                    struct.pack("<BBBBIII", ord("l"), 4, 0, 1, 0, reply_seq, 0)
                                )
                                reply_seq += 1
                                conn.sendall(bytes(sig_hdr))
                                hello_body = bytearray()
                                poll._dbus_pack_string(hello_body, ":1.42")
                                conn.sendall(
                                    self._build_dbus_reply(
                                        2, reply_seq, serial, bytes(hello_body), "s"
                                    )
                                )
                                reply_seq += 1
                            elif b"Notify\x00" in fields:
                                msg = self._decode_notify_body(body)
                                received.append(msg)
                                if on_notify is not None:
                                    on_notify(len(received), msg)
                                if stall_event is not None:
                                    stall_event.wait(timeout=10.0)
                                    return
                                if mode == "error":
                                    err_body = bytearray()
                                    poll._dbus_pack_string(err_body, "no daemon")
                                    conn.sendall(
                                        self._build_dbus_reply(
                                            3, reply_seq, serial, bytes(err_body), "s"
                                        )
                                    )
                                    reply_seq += 1
                                else:
                                    conn.sendall(
                                        self._build_dbus_reply(
                                            2, reply_seq, serial, struct.pack("<I", reply_seq), "u"
                                        )
                                    )
                                    reply_seq += 1
                    except (EOFError, OSError):
                        pass

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        return srv, thread, received, raw_bytes

    def test_dbus_notify_ipc_no_subprocess_escaping_and_cap(self):
        # Static guard: poll.py must never import subprocess or invoke notify-send,
        # so requester/media details can never leak through process arguments.
        with open(os.path.join(PLUGIN_DIR, "poll.py"), encoding="utf-8") as f:
            poll_src = f.read()
        self.assertNotIn("notify-send", poll_src)
        self.assertIsNone(re.search(r"^\s*(import|from)\s+subprocess\b", poll_src, re.M))

        # Runtime tripwire: a fake notify-send on PATH must never be executed.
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

        sock_path = os.path.join(self.tmp.name, "dbus.sock")
        srv, thread, received, _ = self._start_fake_dbus(sock_path, mode="challenge")

        old_path = os.environ.get("PATH", "")
        old_dbus = os.environ.get("DBUS_SESSION_BUS_ADDRESS")
        os.environ["PATH"] = fake_bin + ":" + old_path
        os.environ["ARGV_LOG"] = argv_log
        os.environ["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=" + sock_path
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
            if old_dbus is None:
                os.environ.pop("DBUS_SESSION_BUS_ADDRESS", None)
            else:
                os.environ["DBUS_SESSION_BUS_ADDRESS"] = old_dbus
            thread.join(timeout=2)
            srv.close()

        # Tripwire notify-send must never have been invoked.
        self.assertFalse(os.path.exists(argv_log))

        self.assertEqual(len(received), 1)
        msg = received[0]
        self.assertEqual(msg["app_name"], "Seerr")
        self.assertEqual(msg["replaces_id"], 0)
        self.assertEqual(msg["app_icon"], "")
        self.assertEqual(msg["summary"], "Request needs approval")
        self.assertEqual(msg["hints"], {"urgency": 1})
        self.assertEqual(msg["expire_timeout"], -1)
        body = msg["body"]
        self.assertLessEqual(len(body), 300)
        self.assertNotIn("\n", body)
        self.assertNotIn("\r", body)
        self.assertNotIn("<", body)
        self.assertNotIn(">", body)
        self.assertIn("&lt;b&gt;user&amp;1&lt;/b&gt;", body)
        self.assertIn("&lt;script&gt;", body)

    def test_dbus_notify_address_filtering_peercred_and_error_degradation(self):
        old_dbus = os.environ.get("DBUS_SESSION_BUS_ADDRESS")
        old_xdg = os.environ.get("XDG_RUNTIME_DIR")
        try:
            # Non-unix transports and NUL-bearing paths must be refused.
            os.environ["DBUS_SESSION_BUS_ADDRESS"] = (
                "tcp:host=127.0.0.1,port=1234;"
                "nonce-tcp:host=127.0.0.1,port=1235;"
                "autolaunch:;"
                "unix:path=/tmp/bad%00sock;"
                "unix:path=/tmp/good%20bus,guid=abc;"
                "unix:abstract=/tmp/abs-bus"
            )
            addrs = poll._dbus_session_addresses()
            self.assertEqual(addrs, [b"/tmp/good bus", b"\x00/tmp/abs-bus"])

            # Explicit non-unix DBUS_SESSION_BUS_ADDRESS does not fall back to XDG_RUNTIME_DIR.
            os.environ["XDG_RUNTIME_DIR"] = "/run/user/9999"
            os.environ["DBUS_SESSION_BUS_ADDRESS"] = "tcp:host=127.0.0.1,port=1234"
            self.assertEqual(poll._dbus_session_addresses(), [])

            # Unset DBUS_SESSION_BUS_ADDRESS falls back to $XDG_RUNTIME_DIR/bus.
            os.environ.pop("DBUS_SESSION_BUS_ADDRESS", None)
            self.assertEqual(poll._dbus_session_addresses(), [b"/run/user/9999/bus"])

            # D-Bus ERROR reply stops cleanly after first toast without raising.
            err_sock = os.path.join(self.tmp.name, "dbus_err.sock")
            srv_e, t_e, rec_e, _ = self._start_fake_dbus(err_sock, mode="error")
            os.environ["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=" + err_sock
            poll.notify([
                {"requested_by": "u1", "title": "Title 1", "year": "2026", "seasons": ""},
                {"requested_by": "u2", "title": "Title 2", "year": "2026", "seasons": ""},
            ])
            t_e.join(timeout=2)
            srv_e.close()
            self.assertEqual(len(rec_e), 1)

            # Peer UID mismatch must abort BEFORE sending AUTH or any notification data.
            uid_sock = os.path.join(self.tmp.name, "dbus_uid.sock")
            srv_u, t_u, _, raw_u = self._start_fake_dbus(uid_sock, mode="capture_raw")
            os.environ["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=" + uid_sock
            orig_check = poll._DbusNotifier._check_peer_uid
            poll._DbusNotifier._check_peer_uid = lambda _self, _sock: False
            try:
                poll.notify([
                    {"requested_by": "secret-user", "title": "Secret Title", "year": "2026", "seasons": ""}
                ])
            finally:
                poll._DbusNotifier._check_peer_uid = orig_check
            t_u.join(timeout=2)
            srv_u.close()
            self.assertEqual(raw_u, [])
        finally:
            if old_dbus is None:
                os.environ.pop("DBUS_SESSION_BUS_ADDRESS", None)
            else:
                os.environ["DBUS_SESSION_BUS_ADDRESS"] = old_dbus
            if old_xdg is None:
                os.environ.pop("XDG_RUNTIME_DIR", None)
            else:
                os.environ["XDG_RUNTIME_DIR"] = old_xdg

    def test_notify_opt_out_invalidates_pending_and_inflight_delivery(self):
        queue_ids = {"ids": [1]}

        class StageHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/api/v1/request/count":
                    _send_json(self, 200, {"pending": len(queue_ids["ids"])})
                elif self.path.startswith("/api/v1/request?"):
                    results = [
                        {
                            "id": i,
                            "type": "movie",
                            "createdAt": "2026-08-09T13:38:48.000Z",
                            "media": {"tmdbId": 700 + i, "mediaType": "movie"},
                            "requestedBy": {"displayName": "requester-%d" % i},
                        }
                        for i in queue_ids["ids"]
                    ]
                    _send_json(self, 200, {"results": results})
                elif self.path.startswith("/api/v1/movie/"):
                    tid = self.path.rsplit("/", 1)[-1]
                    _send_json(self, 200, {"title": "Film %s" % tid, "releaseDate": "2026-01-01"})
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, *args):
                pass

        srv, port = _start_tls_http_server(StageHandler, self._cert, self._key)
        sess = "0123456789abcdef0123456789abcdef"
        cfg = os.path.join(self.tmp.name, "stage_cfg.json")
        with open(cfg, "w") as f:
            json.dump({"url": "https://127.0.0.1:%d" % port, "api_key": "secret-key", "public_url": ""}, f)
        os.chmod(cfg, 0o600)

        base_env = os.environ.copy()
        base_env["OMARCHY_SEERR_CONFIG"] = cfg
        base_env["XDG_STATE_HOME"] = self.state_home
        state_dir = os.path.join(self.state_home, "omarchy-seerr")
        os.makedirs(state_dir, mode=0o700, exist_ok=True)
        seen_file = os.path.join(state_dir, "seen.json")
        cancel_file = os.path.join(state_dir, "notify_cancel.json")

        def staged_path(tok, s, ep):
            return os.path.join(state_dir, poll._staged_notify_name(tok, s, ep))

        def staged_files():
            return sorted(
                n for n in os.listdir(state_dir)
                if n.startswith("pending_notify.") or n.startswith(".pending_notify.")
            )

        def run_sh(args, extra_env=None):
            e = dict(base_env)
            if extra_env:
                e.update(extra_env)
            p = subprocess.run(
                [os.path.join(PLUGIN_DIR, "backend.sh"), *args],
                env=e,
                capture_output=True,
                text=True,
                timeout=10,
            )
            return p.returncode, json.loads(p.stdout)

        try:
            # Seed seen.json so subsequent new IDs trigger staging.
            with open(seen_file, "w") as f:
                json.dump([], f)

            # 1. --stage-notify stages 0600 session+epoch-bound pending_notify.<hash>.json
            #    with token & sends 0 D-Bus toasts.
            s1 = os.path.join(self.tmp.name, "dbus_stage.sock")
            ds1, dt1, rec1, _ = self._start_fake_dbus(s1)
            dbus_env1 = {"DBUS_SESSION_BUS_ADDRESS": "unix:path=" + s1}
            rc, staged = run_sh(["--stage-notify", sess, "0"], dbus_env1)
            self.assertEqual(rc, 0)
            tok0 = staged.get("notify_token", "")
            self.assertRegex(tok0, r"^[0-9a-f]{32}$")
            p0 = staged_path(tok0, sess, 0)
            self.assertTrue(os.path.exists(p0))
            self.assertEqual(os.stat(p0).st_mode & 0o777, 0o600)
            with open(p0) as f:
                p0_data = json.load(f)
            self.assertEqual(p0_data["token"], tok0)
            self.assertEqual(p0_data["session"], sess)
            self.assertEqual(p0_data["epoch"], 0)
            ds1.close()
            dt1.join(timeout=2)
            self.assertEqual(rec1, [], "--stage-notify must not dispatch D-Bus notifications")

            # 2. cancel-notify unlinks matching staged files and blocks dispatch for that epoch.
            rc, cancelled = run_sh(["cancel-notify", sess, "1"], {"OMARCHY_SEERR_CONFIG": "/no/such/cfg.json"})
            self.assertEqual(rc, 0)
            self.assertTrue(cancelled["ok"])
            self.assertFalse(os.path.exists(p0))
            self.assertTrue(os.path.exists(cancel_file))

            s2 = os.path.join(self.tmp.name, "dbus_cancel.sock")
            ds2, dt2, rec2, _ = self._start_fake_dbus(s2)
            rc, disp = run_sh(
                ["dispatch-notify", tok0, sess, "0"],
                {"DBUS_SESSION_BUS_ADDRESS": "unix:path=" + s2, "OMARCHY_SEERR_CONFIG": "/no/such/cfg.json"},
            )
            ds2.close()
            dt2.join(timeout=2)
            self.assertEqual(rc, 0)
            self.assertEqual(disp["sent"], 0)
            self.assertTrue(disp.get("cancelled"))
            self.assertEqual(rec2, [])

            # 3. Race: notify_cancel.json exists at epoch 1 while staged file still exists
            #    (simulating opt-out right before dispatch-notify starts) -> 0 sent & file unlinked.
            with open(p0, "w") as f:
                json.dump(
                    {
                        "token": tok0,
                        "session": sess,
                        "epoch": 0,
                        "expires_at": time.time() + 20,
                        "bodies": ["requester-1 requested Film 701 (2026)"],
                    },
                    f,
                )
            s3 = os.path.join(self.tmp.name, "dbus_race.sock")
            ds3, dt3, rec3, _ = self._start_fake_dbus(s3)
            rc, disp_race = run_sh(
                ["dispatch-notify", tok0, sess, "0"],
                {"DBUS_SESSION_BUS_ADDRESS": "unix:path=" + s3},
            )
            ds3.close()
            dt3.join(timeout=2)
            self.assertEqual(rc, 0)
            self.assertEqual(disp_race["sent"], 0)
            self.assertTrue(disp_race.get("cancelled"))
            self.assertFalse(os.path.exists(p0))
            self.assertEqual(rec3, [])

            # 4. Pre-staging opt-out: cancel_epoch=1 already recorded -> --stage-notify at epoch=0
            #    must not stage any file or emit notify_token.
            with open(seen_file, "w") as f:
                json.dump([], f)
            queue_ids["ids"] = [2]
            rc, blocked_stage = run_sh(["--stage-notify", sess, "0"], dbus_env1)
            self.assertEqual(rc, 0)
            self.assertNotIn("notify_token", blocked_stage)
            self.assertEqual(staged_files(), [])

            # 5. Mid-burst opt-out: opt back in at epoch 2, stage 4 items; when stub receives
            #    toast #1, simulate toggling notifyOnNew off (writing epoch 3 cancel) -> toasts
            #    #2..#4 abort immediately (only 1 toast delivered).
            with open(seen_file, "w") as f:
                json.dump([], f)
            queue_ids["ids"] = [11, 12, 13, 14]
            rc, staged_burst = run_sh(["--stage-notify", sess, "2"], dbus_env1)
            self.assertEqual(rc, 0)
            tok_burst = staged_burst["notify_token"]
            self.assertRegex(tok_burst, r"^[0-9a-f]{32}$")
            p_burst = staged_path(tok_burst, sess, 2)

            def cancel_after_first(idx, _msg):
                if idx == 1:
                    tmp_c = cancel_file + ".testtmp"
                    with open(tmp_c, "w") as cf:
                        json.dump({"session": sess, "epoch": 3}, cf)
                    os.replace(tmp_c, cancel_file)

            s4 = os.path.join(self.tmp.name, "dbus_burst.sock")
            ds4, dt4, rec4, _ = self._start_fake_dbus(s4, on_notify=cancel_after_first)
            rc, burst_res = run_sh(
                ["dispatch-notify", tok_burst, sess, "2"],
                {"DBUS_SESSION_BUS_ADDRESS": "unix:path=" + s4, "OMARCHY_SEERR_CONFIG": "/no/such/cfg.json"},
            )
            dt4.join(timeout=2)
            ds4.close()
            self.assertEqual(rc, 0)
            self.assertEqual(len(rec4), 1, "remaining burst toasts must abort on opt-out")
            self.assertEqual(burst_res["sent"], 1)
            self.assertTrue(burst_res.get("cancelled"))
            self.assertFalse(os.path.exists(p_burst))

            # 6. Normal opt-in delivery at epoch 4 + single-use token replay rejection.
            with open(seen_file, "w") as f:
                json.dump([], f)
            queue_ids["ids"] = [21]
            rc, staged_ok = run_sh(["--stage-notify", sess, "4"], dbus_env1)
            tok_ok = staged_ok["notify_token"]
            p_ok = staged_path(tok_ok, sess, 4)
            s5 = os.path.join(self.tmp.name, "dbus_ok.sock")
            ds5, dt5, rec5, _ = self._start_fake_dbus(s5)
            rc, ok_disp = run_sh(
                ["dispatch-notify", tok_ok, sess, "4"],
                {"DBUS_SESSION_BUS_ADDRESS": "unix:path=" + s5, "OMARCHY_SEERR_CONFIG": "/no/such/cfg.json"},
            )
            dt5.join(timeout=2)
            ds5.close()
            self.assertEqual(rc, 0)
            self.assertEqual(ok_disp["sent"], 1)
            self.assertEqual(len(rec5), 1)
            self.assertEqual(rec5[0]["body"], "requester-21 requested Film 721 (2026)")
            self.assertFalse(os.path.exists(p_ok))

            # Replay with same token sends 0 notifications.
            s6 = os.path.join(self.tmp.name, "dbus_replay.sock")
            ds6, dt6, rec6, _ = self._start_fake_dbus(s6)
            rc, rep_disp = run_sh(
                ["dispatch-notify", tok_ok, sess, "4"],
                {"DBUS_SESSION_BUS_ADDRESS": "unix:path=" + s6},
            )
            ds6.close()
            dt6.join(timeout=2)
            self.assertEqual(rc, 0)
            self.assertEqual(rep_disp["sent"], 0)
            self.assertEqual(rec6, [])

            # 7. Expired staged notification is claimed/discarded and delivers 0 toasts.
            with open(p_ok, "w") as f:
                json.dump(
                    {
                        "token": tok_ok,
                        "session": sess,
                        "epoch": 4,
                        "expires_at": time.time() - 5,
                        "bodies": ["expired item"],
                    },
                    f,
                )
            rc, exp_disp = run_sh(
                ["dispatch-notify", tok_ok, sess, "4"],
                {"DBUS_SESSION_BUS_ADDRESS": "unix:path=" + s6},
            )
            self.assertEqual(rc, 0)
            self.assertEqual(exp_disp["sent"], 0)
            self.assertFalse(os.path.exists(p_ok))

            # 8. Invalid cancel/dispatch/stage args fail pre-IPC/pre-network.
            for bad_args, want_err in (
                (["cancel-notify", "bad-sess", "1"], "invalid notify cancel"),
                (["cancel-notify", sess, "-1"], "invalid notify cancel"),
                (["dispatch-notify", "bad-tok", sess, "1"], "invalid notify dispatch"),
                (["dispatch-notify", tok_ok, "bad-sess", "1"], "invalid notify dispatch"),
                (["dispatch-notify", tok_ok, sess, "nope"], "invalid notify dispatch"),
                (["cancel-notify", sess], "unknown command"),
                (["dispatch-notify", tok_ok, sess], "unknown command"),
                (["--stage-notify", "bad-sess", "1"], "invalid notify stage"),
                (["--stage-notify", sess, "-1"], "invalid notify stage"),
            ):
                extra = {"OMARCHY_SEERR_CONFIG": "/no/such/cfg.json"} if not bad_args[0].startswith("--") else None
                rc_b, res_b = run_sh(bad_args, extra)
                self.assertEqual(rc_b, 1, bad_args)
                self.assertEqual(res_b["error"], want_err, (bad_args, res_b))

            # 9. SIGTERM to backend.sh dispatch-notify while D-Bus is stalled aborts cleanly.
            with open(p_ok, "w") as f:
                json.dump(
                    {
                        "token": tok_ok,
                        "session": sess,
                        "epoch": 4,
                        "expires_at": time.time() + 20,
                        "bodies": ["requester requested Stalled Film (2026)"],
                    },
                    f,
                )
            stall_ev = threading.Event()
            s7 = os.path.join(self.tmp.name, "dbus_stall.sock")
            ds7, dt7, rec7, _ = self._start_fake_dbus(s7, stall_event=stall_ev)
            e_stall = dict(
                base_env,
                DBUS_SESSION_BUS_ADDRESS="unix:path=" + s7,
                OMARCHY_SEERR_CONFIG="/no/such/cfg.json",
            )
            proc = subprocess.Popen(
                [os.path.join(PLUGIN_DIR, "backend.sh"), "dispatch-notify", tok_ok, sess, "4"],
                env=e_stall,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            deadline = time.monotonic() + 3.0
            while not rec7 and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertEqual(len(rec7), 1)
            proc.send_signal(signal.SIGTERM)
            out_s, _ = proc.communicate(timeout=5)
            stall_ev.set()
            dt7.join(timeout=2)
            ds7.close()
            self.assertNotEqual(proc.returncode, 0)
            self.assertFalse(json.loads(out_s.strip())["ok"])
            self.assertFalse(os.path.exists(p_ok))
            self.assertEqual(staged_files(), [])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_notify_cancellation_propagation_fail_closed_and_cancel_persistence_errors(self):
        sess = "abcdef0123456789abcdef0123456789"
        sdir = self._mkdir700("cancel_prop_state", "omarchy-seerr")
        self._set_state_dir(sdir)

        # 1. load_json itself must NEVER swallow NotifyCancelled or PollTimeout.
        orig_read = poll._read_json_at
        try:
            def _raise_cancelled(_dfd, _name):
                raise poll.NotifyCancelled("cancelled")

            poll._read_json_at = _raise_cancelled
            with self.assertRaises(poll.NotifyCancelled):
                poll.load_json(poll.NOTIFY_CANCEL_FILE, {})

            def _raise_timeout(_dfd, _name):
                raise poll.PollTimeout("timed out")

            poll._read_json_at = _raise_timeout
            with self.assertRaises(poll.PollTimeout):
                poll.load_json(poll.NOTIFY_CANCEL_FILE, {})
        finally:
            poll._read_json_at = orig_read

        # 2. Final preference read inside _DbusNotifier.send (under _NotifySendGuard)
        #    must propagate SIGTERM cancellation (and PollTimeout), release LOCK_SH,
        #    and NEVER call _sendall with private details.
        for exc_kind in ("sigterm", "timeout"):
            poll._notify_aborted = False
            tok = poll._stage_notify_payload(sess, 2, ["alice requested Private Movie (2026)"])
            self.assertRegex(tok, r"^[0-9a-f]{32}$")
            sock_path = os.path.join(self.tmp.name, "dbus_final_read_%s.sock" % exc_kind)
            ds, dt, rec, _ = self._start_fake_dbus(sock_path)
            old_dbus = os.environ.get("DBUS_SESSION_BUS_ADDRESS")
            os.environ["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=" + sock_path
            read_calls = {"n": 0}
            orig_read_at = poll._read_json_at
            cancel_basename = os.path.basename(poll.NOTIFY_CANCEL_FILE)

            def _inject_on_final_read(dfd, name):
                if name == cancel_basename:
                    read_calls["n"] += 1
                    # dispatch_notify reads cancel state before claim, after claim,
                    # before connect, before send loop entry, before per-msg check,
                    # on send entry, and inside _NotifySendGuard right before _sendall (7th read).
                    if read_calls["n"] == 7:
                        if exc_kind == "sigterm":
                            os.kill(os.getpid(), signal.SIGTERM)
                        else:
                            raise poll.PollTimeout("poll timed out")
                return orig_read_at(dfd, name)

            poll._read_json_at = _inject_on_final_read
            buf = io.StringIO()
            try:
                with contextlib.redirect_stdout(buf):
                    try:
                        poll.dispatch_notify(tok, sess, "2")
                    except SystemExit as e:
                        exit_code = e.code
            finally:
                poll._read_json_at = orig_read_at
                if old_dbus is None:
                    os.environ.pop("DBUS_SESSION_BUS_ADDRESS", None)
                else:
                    os.environ["DBUS_SESSION_BUS_ADDRESS"] = old_dbus
                ds.close()
                dt.join(timeout=2)

            self.assertGreaterEqual(read_calls["n"], 7, exc_kind)
            self.assertEqual(rec, [], "private details must NEVER be sent when %s hits final preference read" % exc_kind)
            self.assertEqual(exit_code, 0, exc_kind)
            parsed = json.loads(buf.getvalue().strip())
            self.assertEqual(parsed["sent"], 0, exc_kind)
            self.assertTrue(parsed["cancelled"], exc_kind)
            # Lock must be cleanly released on unwind.
            check_lfd = os.open(os.path.join(sdir, poll.NOTIFY_CANCEL_LOCK), os.O_RDWR | os.O_NOFOLLOW)
            try:
                fcntl.flock(check_lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(check_lfd, fcntl.LOCK_UN)
            finally:
                os.close(check_lfd)

        # 3. _is_notify_cancelled fails CLOSED on corrupt, malformed, symlinked, or unsafe state.
        poll._notify_aborted = False
        self.assertTrue(poll._is_notify_cancelled(None, 0))
        self.assertTrue(poll._is_notify_cancelled(sess, None))
        # Missing file in safe dir -> not cancelled.
        self.assertFalse(poll._is_notify_cancelled(sess, 0))

        # Corrupt JSON -> fail closed.
        with open(poll.NOTIFY_CANCEL_FILE, "w") as f:
            f.write("{corrupt")
        self.assertTrue(poll._is_notify_cancelled(sess, 0))

        # Malformed schema -> fail closed.
        with open(poll.NOTIFY_CANCEL_FILE, "w") as f:
            json.dump({"unexpected": 1}, f)
        self.assertTrue(poll._is_notify_cancelled(sess, 0))
        os.unlink(poll.NOTIFY_CANCEL_FILE)

        # Symlinked notify_cancel.json -> fail closed.
        outside = os.path.join(self.tmp.name, "outside_cancel.json")
        with open(outside, "w") as f:
            json.dump({"session": "1111111111111111", "epoch": 0}, f)
        os.symlink(outside, poll.NOTIFY_CANCEL_FILE)
        self.assertTrue(poll._is_notify_cancelled(sess, 0))
        os.unlink(poll.NOTIFY_CANCEL_FILE)

        # World-writable STATE_DIR -> fail closed (even when cancel file is absent).
        os.chmod(sdir, 0o777)
        try:
            self.assertTrue(poll._is_notify_cancelled(sess, 0))
            self.assertEqual(poll._stage_notify_payload(sess, 0, ["secret"]), "")
        finally:
            os.chmod(sdir, 0o700)

        # 4. cancel-notify MUST surface failures to persist the opt-out marker (non-zero exit, ok=false).
        def run_cancel(state_home):
            e = dict(os.environ, XDG_STATE_HOME=state_home, OMARCHY_SEERR_CONFIG="/no/such/cfg.json")
            p = subprocess.run(
                [os.path.join(PLUGIN_DIR, "backend.sh"), "cancel-notify", sess, "5"],
                env=e,
                capture_output=True,
                text=True,
                timeout=10,
            )
            return p.returncode, json.loads(p.stdout)

        # 4a. Read-only state dir.
        ro_home = self._mkdir700("ro_cancel_home")
        ro_state = os.path.join(ro_home, "omarchy-seerr")
        os.makedirs(ro_state, mode=0o700)
        os.chmod(ro_state, 0o500)
        try:
            rc_ro, out_ro = run_cancel(ro_home)
            self.assertEqual(rc_ro, 1)
            self.assertFalse(out_ro["ok"])
            self.assertEqual(out_ro["error"], "notify cancel failed")
        finally:
            os.chmod(ro_state, 0o700)

        # 4b. World-writable state dir.
        ww_home = self._mkdir700("ww_cancel_home")
        ww_state = os.path.join(ww_home, "omarchy-seerr")
        os.makedirs(ww_state, mode=0o700)
        os.chmod(ww_state, 0o777)
        try:
            rc_ww, out_ww = run_cancel(ww_home)
            self.assertEqual(rc_ww, 1)
            self.assertFalse(out_ww["ok"])
            self.assertEqual(out_ww["error"], "notify cancel failed")
        finally:
            os.chmod(ww_state, 0o700)

        # 4c. Symlinked XDG_STATE_HOME.
        real_home = self._mkdir700("sym_cancel_real")
        link_home = os.path.join(self.tmp.name, "sym_cancel_link")
        os.symlink(real_home, link_home)
        rc_sym, out_sym = run_cancel(link_home)
        self.assertEqual(rc_sym, 1)
        self.assertFalse(out_sym["ok"])
        self.assertEqual(out_sym["error"], "notify cancel failed")

        # 4d. Directory planted at notify_cancel.json (os.replace fails with IsADirectoryError).
        dir_home = self._mkdir700("dir_cancel_home")
        dir_state = os.path.join(dir_home, "omarchy-seerr")
        os.makedirs(os.path.join(dir_state, "notify_cancel.json"), mode=0o700)
        rc_dir, out_dir = run_cancel(dir_home)
        self.assertEqual(rc_dir, 1)
        self.assertFalse(out_dir["ok"])
        self.assertEqual(out_dir["error"], "notify cancel failed")

    def test_staged_notify_atomic_claim_and_session_epoch_isolation(self):
        sdir = self._mkdir700("atomic_claim_state", "omarchy-seerr")
        self._set_state_dir(sdir)
        sess_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        sess_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

        # 1. Concurrent atomic claim: 8 threads race on the exact same (token, session, epoch).
        #    Exactly ONE worker may claim the payload; zero .claim files left behind.
        tok_race = poll._stage_notify_payload(sess_a, 0, ["bob requested Shared Film (2026)"])
        self.assertRegex(tok_race, r"^[0-9a-f]{32}$")
        n_workers = 8
        barrier = threading.Barrier(n_workers)
        claimed = []
        lock = threading.Lock()

        def _claim_worker():
            barrier.wait()
            res = poll._claim_staged_notify(tok_race, sess_a, 0)
            with lock:
                claimed.append(res)

        threads = [threading.Thread(target=_claim_worker) for _ in range(n_workers)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5)

        winners = [c for c in claimed if c is not None]
        self.assertEqual(len(winners), 1, "exactly one worker must claim a staged notification")
        self.assertEqual(winners[0]["token"], tok_race)
        self.assertEqual(winners[0]["session"], sess_a)
        self.assertEqual(winners[0]["epoch"], 0)
        self.assertEqual([n for n in os.listdir(sdir) if n != poll.NOTIFY_CANCEL_LOCK], [])
        self.assertEqual(stat.S_IMODE(os.lstat(os.path.join(sdir, poll.NOTIFY_CANCEL_LOCK)).st_mode), 0o600)

        # 2. End-to-end concurrent dispatch-notify subprocesses: only ONE delivers over D-Bus.
        tok_proc = poll._stage_notify_payload(sess_a, 1, ["carol requested Concurrent Film (2026)"])
        sock_c = os.path.join(self.tmp.name, "dbus_concurrent.sock")
        dsc, dtc, rec_c, _ = self._start_fake_dbus(sock_c)
        env_c = dict(
            os.environ,
            XDG_STATE_HOME=os.path.dirname(sdir),
            DBUS_SESSION_BUS_ADDRESS="unix:path=" + sock_c,
            OMARCHY_SEERR_CONFIG="/no/such/cfg.json",
        )
        procs = [
            subprocess.Popen(
                [os.path.join(PLUGIN_DIR, "backend.sh"), "dispatch-notify", tok_proc, sess_a, "1"],
                env=env_c,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            for _ in range(5)
        ]
        results = []
        for p in procs:
            out_p, _ = p.communicate(timeout=10)
            self.assertEqual(p.returncode, 0)
            results.append(json.loads(out_p.strip()))
        dsc.close()
        dtc.join(timeout=2)
        self.assertEqual(sum(r["sent"] for r in results), 1)
        self.assertEqual(len(rec_c), 1)
        self.assertEqual([n for n in os.listdir(sdir) if n != poll.NOTIFY_CANCEL_LOCK], [])

        # 3. Session + epoch binding & multi-worker isolation:
        #    Stage three deliveries simultaneously across two sessions and epochs.
        tok_a0 = poll._stage_notify_payload(sess_a, 0, ["u1 requested A0 (2026)"])
        tok_a2 = poll._stage_notify_payload(sess_a, 2, ["u2 requested A2 (2026)"])
        tok_b5 = poll._stage_notify_payload(sess_b, 5, ["u3 requested B5 (2026)"])
        p_a0 = os.path.join(sdir, poll._staged_notify_name(tok_a0, sess_a, 0))
        p_a2 = os.path.join(sdir, poll._staged_notify_name(tok_a2, sess_a, 2))
        p_b5 = os.path.join(sdir, poll._staged_notify_name(tok_b5, sess_b, 5))
        self.assertTrue(os.path.exists(p_a0))
        self.assertTrue(os.path.exists(p_a2))
        self.assertTrue(os.path.exists(p_b5))

        # Wrong session or wrong epoch cannot consume OR discard tok_a0.
        s_iso = os.path.join(self.tmp.name, "dbus_iso.sock")
        ds_iso, dt_iso, rec_iso, _ = self._start_fake_dbus(s_iso, max_conns=2)
        env_iso = dict(
            os.environ,
            XDG_STATE_HOME=os.path.dirname(sdir),
            DBUS_SESSION_BUS_ADDRESS="unix:path=" + s_iso,
            OMARCHY_SEERR_CONFIG="/no/such/cfg.json",
        )
        for wrong_args in (
            ["dispatch-notify", tok_a0, sess_a, "1"],
            ["dispatch-notify", tok_a0, sess_b, "0"],
        ):
            p = subprocess.run(
                [os.path.join(PLUGIN_DIR, "backend.sh"), *wrong_args],
                env=env_iso,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(p.returncode, 0)
            self.assertEqual(json.loads(p.stdout)["sent"], 0)
            self.assertTrue(os.path.exists(p_a0), "wrong session/epoch must not discard staged delivery")

        # Tampered inner payload (session/epoch mismatch inside file) is rejected on dispatch.
        tok_tamp = "1234567890abcdef1234567890abcdef"
        p_tamp = os.path.join(sdir, poll._staged_notify_name(tok_tamp, sess_b, 9))
        with open(p_tamp, "w") as f:
            json.dump(
                {
                    "token": tok_tamp,
                    "session": sess_a,  # mismatched session
                    "epoch": 9,
                    "expires_at": time.time() + 20,
                    "bodies": ["should never send"],
                },
                f,
            )
        p = subprocess.run(
            [os.path.join(PLUGIN_DIR, "backend.sh"), "dispatch-notify", tok_tamp, sess_b, "9"],
            env=env_iso,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(p.returncode, 0)
        self.assertEqual(json.loads(p.stdout)["sent"], 0)
        self.assertFalse(os.path.exists(p_tamp))

        # Cancelling sess_a at epoch 1 removes ONLY (sess_a, epoch 0);
        # (sess_a, epoch 2) and (sess_b, epoch 5) remain intact and deliverable!
        p = subprocess.run(
            [os.path.join(PLUGIN_DIR, "backend.sh"), "cancel-notify", sess_a, "1"],
            env=env_iso,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(p.returncode, 0)
        self.assertTrue(json.loads(p.stdout)["ok"])
        self.assertFalse(os.path.exists(p_a0))
        self.assertTrue(os.path.exists(p_a2), "cancel at epoch 1 must not discard epoch 2")
        self.assertTrue(os.path.exists(p_b5), "cancel for session A must not discard session B")

        # Both remaining deliveries dispatch cleanly without interfering.
        for tok, s, ep in ((tok_a2, sess_a, "2"), (tok_b5, sess_b, "5")):
            p = subprocess.run(
                [os.path.join(PLUGIN_DIR, "backend.sh"), "dispatch-notify", tok, s, ep],
                env=env_iso,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(p.returncode, 0)
            self.assertEqual(json.loads(p.stdout)["sent"], 1)

        ds_iso.close()
        dt_iso.join(timeout=2)
        self.assertEqual(
            sorted(m["body"] for m in rec_iso),
            ["u2 requested A2 (2026)", "u3 requested B5 (2026)"],
        )

    def test_cancel_notify_serialized_lock_merge_and_hardening(self):
        sdir = self._mkdir700("cancel_lock_state", "omarchy-seerr")
        self._set_state_dir(sdir)
        state_home = os.path.dirname(sdir)
        base_env = dict(
            os.environ,
            XDG_STATE_HOME=state_home,
            OMARCHY_SEERR_CONFIG="/no/such/cfg.json",
        )
        sessions = [("%032x" % (i + 1)) for i in range(8)]

        # 1. Overlapping multi-process cancel-notify race across sessions and out-of-order epochs.
        work_items = [
            (sessions[0], "1"),
            (sessions[1], "2"),
            (sessions[0], "5"),
            (sessions[2], "4"),
            (sessions[3], "6"),
            (sessions[0], "3"),
            (sessions[4], "8"),
            (sessions[5], "10"),
            (sessions[0], "9"),
            (sessions[6], "12"),
            (sessions[7], "14"),
            (sessions[0], "2"),
        ]
        procs = [
            subprocess.Popen(
                [os.path.join(PLUGIN_DIR, "backend.sh"), "cancel-notify", s, ep],
                env=base_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            for s, ep in work_items
        ]
        for p in procs:
            out_p, err_p = p.communicate(timeout=15)
            self.assertEqual(p.returncode, 0, err_p)
            self.assertTrue(json.loads(out_p.strip())["ok"])

        with open(poll.NOTIFY_CANCEL_FILE) as f:
            marker = json.load(f)
        self.assertEqual(set(marker["sessions"].keys()), set(sessions))
        self.assertEqual(marker["sessions"][sessions[0]], 9)
        self.assertEqual(marker["sessions"][sessions[1]], 2)
        self.assertEqual(marker["sessions"][sessions[2]], 4)
        self.assertEqual(marker["sessions"][sessions[3]], 6)
        self.assertEqual(marker["sessions"][sessions[4]], 8)
        self.assertEqual(marker["sessions"][sessions[5]], 10)
        self.assertEqual(marker["sessions"][sessions[6]], 12)
        self.assertEqual(marker["sessions"][sessions[7]], 14)

        # 2a. LOCK_SH in _is_notify_cancelled synchronizes with an active LOCK_EX updater.
        lock_path = os.path.join(sdir, poll.NOTIFY_CANCEL_LOCK)
        lfd = os.open(lock_path, os.O_RDWR | os.O_NOFOLLOW)
        try:
            fcntl.flock(lfd, fcntl.LOCK_EX)
            reader_res = []
            reader_ready = threading.Event()

            def _reader():
                reader_ready.set()
                res = poll._is_notify_cancelled(sessions[0], 11)
                reader_res.append((time.monotonic(), res))

            rt = threading.Thread(target=_reader)
            rt.start()
            reader_ready.wait(timeout=2)
            time.sleep(0.08)
            self.assertEqual(reader_res, [], "_is_notify_cancelled must wait while LOCK_EX writer holds lock")

            marker["sessions"][sessions[0]] = 11
            marker["session"] = sessions[0]
            marker["epoch"] = 11
            tmp_m = poll.NOTIFY_CANCEL_FILE + ".locktest.tmp"
            with open(tmp_m, "w") as f:
                json.dump(marker, f)
            os.replace(tmp_m, poll.NOTIFY_CANCEL_FILE)
            release_ts = time.monotonic()
            fcntl.flock(lfd, fcntl.LOCK_UN)
            rt.join(timeout=5)
            self.assertEqual(len(reader_res), 1)
            self.assertTrue(reader_res[0][1])
            self.assertGreaterEqual(reader_res[0][0], release_ts - 0.005)
        finally:
            try:
                fcntl.flock(lfd, fcntl.LOCK_UN)
            except OSError:
                pass
            os.close(lfd)

        # 2b. Overlapping cancel-notify calls right after a delivery is claimed never erase the opt-out.
        sdir2 = self._mkdir700("cancel_claimed_race", "omarchy-seerr")
        self._set_state_dir(sdir2)
        env2 = dict(base_env, XDG_STATE_HOME=os.path.dirname(sdir2))
        sess_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        sess_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        tok_a = poll._stage_notify_payload(sess_a, 0, ["alice requested Claimed Film (2026)"])
        self.assertRegex(tok_a, r"^[0-9a-f]{32}$")

        sock_r = os.path.join(self.tmp.name, "dbus_cancel_race.sock")
        dsr, dtr, rec_r, _ = self._start_fake_dbus(sock_r)
        old_dbus = os.environ.get("DBUS_SESSION_BUS_ADDRESS")
        os.environ["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=" + sock_r
        orig_claim = poll._claim_staged_notify
        poll._notify_aborted = False

        def _claim_then_overlap_cancel(token, session, epoch):
            claimed = orig_claim(token, session, epoch)
            c_procs = [
                subprocess.Popen(
                    [os.path.join(PLUGIN_DIR, "backend.sh"), "cancel-notify", sess_a, "1"],
                    env=env2,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                ),
                subprocess.Popen(
                    [os.path.join(PLUGIN_DIR, "backend.sh"), "cancel-notify", sess_b, "5"],
                    env=env2,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                ),
            ]
            for cp in c_procs:
                co, ce = cp.communicate(timeout=10)
                self.assertEqual(cp.returncode, 0, ce)
                self.assertTrue(json.loads(co.strip())["ok"])
            return claimed

        buf = io.StringIO()
        exit_code = None
        poll._claim_staged_notify = _claim_then_overlap_cancel
        try:
            with contextlib.redirect_stdout(buf):
                try:
                    poll.dispatch_notify(tok_a, sess_a, "0")
                except SystemExit as e:
                    exit_code = e.code
        finally:
            poll._claim_staged_notify = orig_claim
            if old_dbus is None:
                os.environ.pop("DBUS_SESSION_BUS_ADDRESS", None)
            else:
                os.environ["DBUS_SESSION_BUS_ADDRESS"] = old_dbus
            dsr.close()
            dtr.join(timeout=2)

        self.assertEqual(exit_code, 0)
        disp_out = json.loads(buf.getvalue().strip())
        self.assertEqual(disp_out["sent"], 0)
        self.assertTrue(disp_out["cancelled"])
        self.assertEqual(rec_r, [])
        with open(poll.NOTIFY_CANCEL_FILE) as f:
            merged_r = json.load(f)
        self.assertEqual(merged_r["sessions"][sess_a], 1)
        self.assertEqual(merged_r["sessions"][sess_b], 5)

        # 3. Fail closed on corrupt, malformed, or symlinked existing notify_cancel.json (never overwrite).
        sess_c = "cccccccccccccccccccccccccccccccc"
        for bad_kind in ("corrupt", "malformed", "symlink"):
            bd = self._mkdir700("bad_cancel_%s" % bad_kind, "omarchy-seerr")
            b_env = dict(base_env, XDG_STATE_HOME=os.path.dirname(bd))
            cf = os.path.join(bd, "notify_cancel.json")
            out_target = os.path.join(self.tmp.name, "cancel_outside_%s.json" % bad_kind)
            if bad_kind == "corrupt":
                with open(cf, "w") as f:
                    f.write("{corrupt")
            elif bad_kind == "malformed":
                with open(cf, "w") as f:
                    json.dump({"unexpected": 1}, f)
            else:
                with open(out_target, "w") as f:
                    json.dump({"session": sess_a, "epoch": 1}, f)
                os.symlink(out_target, cf)

            p = subprocess.run(
                [os.path.join(PLUGIN_DIR, "backend.sh"), "cancel-notify", sess_c, "1"],
                env=b_env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(p.returncode, 1, bad_kind)
            self.assertEqual(json.loads(p.stdout)["error"], "notify cancel failed", bad_kind)
            if bad_kind == "symlink":
                self.assertTrue(os.path.islink(cf))
                with open(out_target) as f:
                    self.assertEqual(json.load(f), {"session": sess_a, "epoch": 1})
            elif bad_kind == "corrupt":
                with open(cf) as f:
                    self.assertEqual(f.read(), "{corrupt")
            else:
                with open(cf) as f:
                    self.assertEqual(json.load(f), {"unexpected": 1})

        # 4. Unsafe lockfile (symlink, dir, FIFO, world-writable) + lock timeout deadline.
        for lock_kind in ("symlink", "dir", "fifo", "mode0666"):
            ld = self._mkdir700("bad_lock_%s" % lock_kind, "omarchy-seerr")
            self._set_state_dir(ld)
            l_env = dict(base_env, XDG_STATE_HOME=os.path.dirname(ld))
            lp = os.path.join(ld, poll.NOTIFY_CANCEL_LOCK)
            victim = os.path.join(self.tmp.name, "lock_victim_%s" % lock_kind)
            if lock_kind == "symlink":
                with open(victim, "w") as f:
                    f.write("keep me")
                os.symlink(victim, lp)
            elif lock_kind == "dir":
                os.makedirs(lp, mode=0o700)
            elif lock_kind == "fifo":
                os.mkfifo(lp, 0o600)
            else:
                fd_w = os.open(lp, os.O_WRONLY | os.O_CREAT, 0o666)
                os.close(fd_w)
                os.chmod(lp, 0o666)

            p = subprocess.run(
                [os.path.join(PLUGIN_DIR, "backend.sh"), "cancel-notify", sess_c, "1"],
                env=l_env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(p.returncode, 1, lock_kind)
            self.assertEqual(json.loads(p.stdout)["error"], "notify cancel failed", lock_kind)
            self.assertTrue(poll._is_notify_cancelled(sess_c, 0), lock_kind)
            if lock_kind == "symlink":
                with open(victim) as f:
                    self.assertEqual(f.read(), "keep me")

        dl_dir = self._mkdir700("lock_deadline_state", "omarchy-seerr")
        self._set_state_dir(dl_dir)
        dl_lock = os.path.join(dl_dir, poll.NOTIFY_CANCEL_LOCK)
        hfd = os.open(dl_lock, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(hfd, fcntl.LOCK_EX)
            orig_notify_dl = poll.NOTIFY_DEADLINE_SEC
            poll.NOTIFY_DEADLINE_SEC = 0.2
            t0 = time.monotonic()
            buf_dl = io.StringIO()
            dl_code = None
            try:
                with contextlib.redirect_stdout(buf_dl):
                    try:
                        poll.cancel_notify(sess_c, "1")
                    except SystemExit as e:
                        dl_code = e.code
            finally:
                poll.NOTIFY_DEADLINE_SEC = orig_notify_dl
            elapsed = time.monotonic() - t0
            self.assertEqual(dl_code, 1)
            self.assertLess(elapsed, 1.0)
            self.assertEqual(json.loads(buf_dl.getvalue().strip())["error"], "notify cancel failed")
            self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))
        finally:
            try:
                fcntl.flock(hfd, fcntl.LOCK_UN)
            except OSError:
                pass
            os.close(hfd)

        # 5. True MRU ordering + active-staged-session preservation at MAX_CANCEL_SESSIONS cap.
        mru_dir = self._mkdir700("mru_cancel_state", "omarchy-seerr")
        self._set_state_dir(mru_dir)
        s1, s2, s3, s4, s5 = sessions[:5]
        orig_cap = poll.MAX_CANCEL_SESSIONS
        poll.MAX_CANCEL_SESSIONS = 3
        try:
            def _call_cancel(sess_arg, ep_arg):
                with contextlib.redirect_stdout(io.StringIO()):
                    try:
                        poll.cancel_notify(sess_arg, ep_arg)
                    except SystemExit as e:
                        self.assertEqual(e.code, 0)

            for args in ((s1, "1"), (s2, "1"), (s3, "1"), (s1, "2"), (s4, "1")):
                _call_cancel(*args)
            with open(poll.NOTIFY_CANCEL_FILE) as f:
                mru_data = json.load(f)
            self.assertEqual(list(mru_data["sessions"].keys()), [s3, s1, s4])
            self.assertEqual(mru_data["sessions"][s1], 2)

            # Active staged delivery prevents eviction even past MAX_CANCEL_SESSIONS.
            os.unlink(poll.NOTIFY_CANCEL_FILE)
            _call_cancel(s2, "0")
            tok_s2 = poll._stage_notify_payload(s2, 1, ["keep active session opt-out"])
            self.assertRegex(tok_s2, r"^[0-9a-f]{32}$")
            for args in ((s3, "1"), (s4, "1"), (s5, "1")):
                _call_cancel(*args)
            with open(poll.NOTIFY_CANCEL_FILE) as f:
                act_data = json.load(f)
            self.assertIn(s2, act_data["sessions"])
            self.assertEqual(len(act_data["sessions"]), 3)
        finally:
            poll.MAX_CANCEL_SESSIONS = orig_cap

        # 6. backend.sh poll ignores inherited NOTIFY=1 / STAGE_NOTIFY=1 env vars.
        env_iso_dir = self._mkdir700("env_iso_state", "omarchy-seerr")
        self._set_state_dir(env_iso_dir)
        poll.save_json(poll.SEEN_FILE, [])

        class PendingOnceHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/api/v1/request/count":
                    _send_json(self, 200, {"pending": 1})
                elif self.path.startswith("/api/v1/request?"):
                    _send_json(self, 200, {
                        "results": [{
                            "id": 77,
                            "type": "movie",
                            "createdAt": "2026-10-01T00:00:00.000Z",
                            "media": {"tmdbId": 500, "mediaType": "movie"},
                            "requestedBy": {"displayName": "user1"},
                        }]
                    })
                elif self.path == "/api/v1/movie/500":
                    _send_json(self, 200, {"title": "Env Test Film", "releaseDate": "2026-01-01"})
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, *args):
                pass

        srv_env, port_env = _start_tls_http_server(PendingOnceHandler, self._cert, self._key)
        cfg_env = os.path.join(self.tmp.name, "env_iso_cfg.json")
        with open(cfg_env, "w") as f:
            json.dump({"url": "https://127.0.0.1:%d" % port_env, "api_key": "k-env"}, f)
        os.chmod(cfg_env, 0o600)
        sock_env = os.path.join(self.tmp.name, "dbus_env_iso.sock")
        dse, dte, rec_env, _ = self._start_fake_dbus(sock_env)
        try:
            leaked_env = dict(
                os.environ,
                XDG_STATE_HOME=os.path.dirname(env_iso_dir),
                OMARCHY_SEERR_CONFIG=cfg_env,
                DBUS_SESSION_BUS_ADDRESS="unix:path=" + sock_env,
                NOTIFY="1",
                STAGE_NOTIFY="1",
                NOTIFY_SESSION=sess_a,
                NOTIFY_EPOCH="0",
            )
            p_env = subprocess.run(
                [os.path.join(PLUGIN_DIR, "backend.sh"), "poll"],
                env=leaked_env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(p_env.returncode, 0, p_env.stderr)
            res_env = json.loads(p_env.stdout.strip())
            self.assertTrue(res_env["ok"])
            self.assertNotIn("notify_token", res_env)
            self.assertEqual(rec_env, [])
        finally:
            dse.close()
            dte.join(timeout=2)
            srv_env.shutdown()
            srv_env.server_close()

    def test_dispatch_holds_cancel_lock_across_check_and_dbus_send(self):
        sess = "dddddddddddddddddddddddddddddddd"

        # 1. Exact check-to-send race on a fresh state dir (even when .notify_cancel.lock
        #    did not exist beforehand): dispatch-notify creates and holds LOCK_SH across
        #    the final opt-out check AND the D-Bus Notify send/reply, so a concurrent
        #    cancel-notify helper blocks on LOCK_EX and CANNOT record opt-out until
        #    the in-flight notification has finished (and any further notifications in
        #    a multi-toast burst are then blocked).
        sdir = self._mkdir700("send_guard_race", "omarchy-seerr")
        self._set_state_dir(sdir)
        base_env = dict(
            os.environ,
            XDG_STATE_HOME=os.path.dirname(sdir),
            OMARCHY_SEERR_CONFIG="/no/such/cfg.json",
        )
        tok = poll._stage_notify_payload(
            sess,
            0,
            [
                "alice requested Private Film 1 (2026)",
                "bob requested Private Film 2 (2026)",
                "carol requested Private Film 3 (2026)",
            ],
        )
        self.assertRegex(tok, r"^[0-9a-f]{32}$")
        lock_path = os.path.join(sdir, poll.NOTIFY_CANCEL_LOCK)
        # Remove the lockfile to prove dispatch-notify creates it itself before locking.
        os.unlink(lock_path)
        self.assertFalse(os.path.exists(lock_path))

        sock_p = os.path.join(self.tmp.name, "dbus_send_guard.sock")
        ds, dt, rec, _ = self._start_fake_dbus(sock_p)
        old_dbus = os.environ.get("DBUS_SESSION_BUS_ADDRESS")
        os.environ["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=" + sock_p
        orig_sendall = poll._DbusNotifier._sendall
        cancel_proc = {"p": None}
        lock_verified = {"held": False, "cancel_blocked": False, "marker_absent_mid_send": False}

        def _hooked_sendall(notifier_self, data, call_deadline):
            if b"org.freedesktop.Notifications" in data and cancel_proc["p"] is None:
                # Lockfile MUST exist (mode 0600) and be held under LOCK_SH right now.
                st = os.lstat(lock_path)
                self.assertEqual(stat.S_IMODE(st.st_mode), 0o600)
                probe_fd = os.open(lock_path, os.O_RDWR | os.O_NOFOLLOW)
                try:
                    try:
                        fcntl.flock(probe_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except BlockingIOError:
                        lock_verified["held"] = True
                    else:
                        fcntl.flock(probe_fd, fcntl.LOCK_UN)
                        raise AssertionError("LOCK_SH was not held across _sendall")
                finally:
                    os.close(probe_fd)

                # Launch a real separate cancel-notify helper AFTER the final check
                # and BEFORE the Notify bytes leave the socket.
                p_c = subprocess.Popen(
                    [os.path.join(PLUGIN_DIR, "backend.sh"), "cancel-notify", sess, "0"],
                    env=base_env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                cancel_proc["p"] = p_c
                time.sleep(0.15)
                # cancel-notify MUST still be blocked waiting on LOCK_EX and must NOT
                # have persisted notify_cancel.json while _sendall is in progress.
                lock_verified["cancel_blocked"] = p_c.poll() is None
                lock_verified["marker_absent_mid_send"] = not os.path.exists(poll.NOTIFY_CANCEL_FILE)
            return orig_sendall(notifier_self, data, call_deadline)

        # Ensure cancel-notify has completed its LOCK_EX write right after toast #1
        # releases LOCK_SH before toast #2 enters its check, so burst cancellation is deterministic.
        orig_read_reply = poll._DbusNotifier._read_reply
        notify_replies = {"n": 0}

        def _hooked_read_reply(notifier_self, expected_serial, call_deadline):
            res = orig_read_reply(notifier_self, expected_serial, call_deadline)
            if cancel_proc["p"] is not None:
                notify_replies["n"] += 1
            return res

        orig_send = poll._DbusNotifier.send

        def _hooked_send(notifier_self, body, should_continue=None, send_guard=None):
            res = orig_send(notifier_self, body, should_continue=should_continue, send_guard=send_guard)
            if cancel_proc["p"] is not None and notify_replies["n"] == 1:
                out_c, err_c = cancel_proc["p"].communicate(timeout=10)
                self.assertEqual(cancel_proc["p"].returncode, 0, err_c)
                self.assertTrue(json.loads(out_c.strip())["ok"])
            return res

        poll._notify_aborted = False
        poll._DbusNotifier._sendall = _hooked_sendall
        poll._DbusNotifier._read_reply = _hooked_read_reply
        poll._DbusNotifier.send = _hooked_send
        buf = io.StringIO()
        exit_code = None
        try:
            with contextlib.redirect_stdout(buf):
                try:
                    poll.dispatch_notify(tok, sess, "0")
                except SystemExit as e:
                    exit_code = e.code
        finally:
            poll._DbusNotifier._sendall = orig_sendall
            poll._DbusNotifier._read_reply = orig_read_reply
            poll._DbusNotifier.send = orig_send
            if cancel_proc["p"] is not None and cancel_proc["p"].poll() is None:
                cancel_proc["p"].kill()
                cancel_proc["p"].wait(timeout=2)
            if old_dbus is None:
                os.environ.pop("DBUS_SESSION_BUS_ADDRESS", None)
            else:
                os.environ["DBUS_SESSION_BUS_ADDRESS"] = old_dbus
            ds.close()
            dt.join(timeout=2)

        self.assertTrue(lock_verified["held"], "LOCK_SH must be held during D-Bus Notify _sendall")
        self.assertTrue(lock_verified["cancel_blocked"], "cancel-notify must block while Notify send holds LOCK_SH")
        self.assertTrue(lock_verified["marker_absent_mid_send"], "opt-out marker must not be recorded mid-send")
        self.assertEqual(exit_code, 0)
        disp_res = json.loads(buf.getvalue().strip())
        self.assertEqual(disp_res["sent"], 1)
        self.assertTrue(disp_res["cancelled"])
        self.assertEqual([m["body"] for m in rec], ["alice requested Private Film 1 (2026)"])

        # 2. If cancel-notify wins LOCK_EX right before _NotifySendGuard acquires LOCK_SH
        #    (after D-Bus connect already succeeded), dispatch-notify waits for LOCK_SH,
        #    observes the opt-out marker, and sends ZERO notifications.
        sdir2 = self._mkdir700("send_guard_writer_first", "omarchy-seerr")
        self._set_state_dir(sdir2)
        tok2 = poll._stage_notify_payload(sess, 1, ["dave requested Secret Film (2026)"])
        self.assertRegex(tok2, r"^[0-9a-f]{32}$")
        lock_path2 = os.path.join(sdir2, poll.NOTIFY_CANCEL_LOCK)
        sock_p2 = os.path.join(self.tmp.name, "dbus_writer_first.sock")
        ds2, dt2, rec2, _ = self._start_fake_dbus(sock_p2)
        old_dbus = os.environ.get("DBUS_SESSION_BUS_ADDRESS")
        os.environ["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=" + sock_p2
        orig_guard_enter = poll._NotifySendGuard.__enter__
        writer_thread = {"t": None}

        def _race_writer_before_guard(guard_self):
            if writer_thread["t"] is None:
                wfd = os.open(lock_path2, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
                fcntl.flock(wfd, fcntl.LOCK_EX)

                def _write_and_release():
                    try:
                        time.sleep(0.1)
                        marker_data = {"session": sess, "epoch": 1, "sessions": {sess: 1}}
                        tmp_f = poll.NOTIFY_CANCEL_FILE + ".race.tmp"
                        with open(tmp_f, "w") as f:
                            json.dump(marker_data, f)
                        os.replace(tmp_f, poll.NOTIFY_CANCEL_FILE)
                    finally:
                        fcntl.flock(wfd, fcntl.LOCK_UN)
                        os.close(wfd)

                wt = threading.Thread(target=_write_and_release)
                wt.start()
                writer_thread["t"] = wt
            return orig_guard_enter(guard_self)

        poll._notify_aborted = False
        poll._NotifySendGuard.__enter__ = _race_writer_before_guard
        buf2 = io.StringIO()
        exit_code2 = None
        try:
            with contextlib.redirect_stdout(buf2):
                try:
                    poll.dispatch_notify(tok2, sess, "1")
                except SystemExit as e:
                    exit_code2 = e.code
        finally:
            poll._NotifySendGuard.__enter__ = orig_guard_enter
            if writer_thread["t"] is not None:
                writer_thread["t"].join(timeout=5)
            if old_dbus is None:
                os.environ.pop("DBUS_SESSION_BUS_ADDRESS", None)
            else:
                os.environ["DBUS_SESSION_BUS_ADDRESS"] = old_dbus
            ds2.close()
            dt2.join(timeout=2)

        self.assertEqual(exit_code2, 0)
        disp_res2 = json.loads(buf2.getvalue().strip())
        self.assertEqual(disp_res2["sent"], 0)
        self.assertTrue(disp_res2["cancelled"])
        self.assertEqual(rec2, [], "private details must NEVER be sent when cancel-notify wins LOCK_EX first")

        # 3. Fail closed if .notify_cancel.lock is replaced with a symlink or STATE_DIR
        #    becomes read-only without a lockfile right before _NotifySendGuard enters.
        for bad_mode in ("lock_symlink", "ro_dir_no_lock"):
            sdir3 = self._mkdir700("send_guard_%s" % bad_mode, "omarchy-seerr")
            self._set_state_dir(sdir3)
            tok3 = poll._stage_notify_payload(sess, 2, ["eve requested FailClosed Film (2026)"])
            self.assertRegex(tok3, r"^[0-9a-f]{32}$")
            lock_path3 = os.path.join(sdir3, poll.NOTIFY_CANCEL_LOCK)
            sock_p3 = os.path.join(self.tmp.name, "dbus_fc_%s.sock" % bad_mode)
            ds3, dt3, rec3, _ = self._start_fake_dbus(sock_p3)
            old_dbus = os.environ.get("DBUS_SESSION_BUS_ADDRESS")
            os.environ["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=" + sock_p3
            orig_claim3 = poll._claim_staged_notify
            victim3 = os.path.join(self.tmp.name, "guard_victim_%s" % bad_mode)
            with open(victim3, "w") as f:
                f.write("untouched")

            def _tamper_after_claim(token, session, epoch):
                claimed = orig_claim3(token, session, epoch)
                if os.path.exists(lock_path3):
                    os.unlink(lock_path3)
                if bad_mode == "lock_symlink":
                    os.symlink(victim3, lock_path3)
                else:
                    os.chmod(sdir3, 0o500)
                return claimed

            poll._notify_aborted = False
            poll._claim_staged_notify = _tamper_after_claim
            buf3 = io.StringIO()
            exit_code3 = None
            try:
                with contextlib.redirect_stdout(buf3):
                    try:
                        poll.dispatch_notify(tok3, sess, "2")
                    except SystemExit as e:
                        exit_code3 = e.code
            finally:
                poll._claim_staged_notify = orig_claim3
                os.chmod(sdir3, 0o700)
                if old_dbus is None:
                    os.environ.pop("DBUS_SESSION_BUS_ADDRESS", None)
                else:
                    os.environ["DBUS_SESSION_BUS_ADDRESS"] = old_dbus
                ds3.close()
                dt3.join(timeout=2)

            self.assertEqual(exit_code3, 0, bad_mode)
            disp_res3 = json.loads(buf3.getvalue().strip())
            self.assertEqual(disp_res3["sent"], 0, bad_mode)
            self.assertTrue(disp_res3["cancelled"], bad_mode)
            self.assertEqual(rec3, [], bad_mode)
            with open(victim3) as f:
                self.assertEqual(f.read(), "untouched", bad_mode)

        # 4. _stage_notify_payload holds LOCK_SH across check + write, so a concurrent
        #    LOCK_EX opt-out prevents the staged file from ever being written to disk.
        sdir4 = self._mkdir700("stage_guard_race", "omarchy-seerr")
        self._set_state_dir(sdir4)
        lock_path4 = os.path.join(sdir4, poll.NOTIFY_CANCEL_LOCK)
        lfd4 = os.open(lock_path4, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(lfd4, fcntl.LOCK_EX)
            stage_out = []
            stage_started = threading.Event()

            def _stage_worker():
                stage_started.set()
                stage_out.append(poll._stage_notify_payload(sess, 3, ["frank requested Staged Film (2026)"]))

            st_thr = threading.Thread(target=_stage_worker)
            st_thr.start()
            stage_started.wait(timeout=2)
            time.sleep(0.08)
            self.assertEqual(stage_out, [], "_stage_notify_payload must wait while LOCK_EX writer holds lock")

            tmp4 = poll.NOTIFY_CANCEL_FILE + ".stage.tmp"
            with open(tmp4, "w") as f:
                json.dump({"session": sess, "epoch": 3, "sessions": {sess: 3}}, f)
            os.replace(tmp4, poll.NOTIFY_CANCEL_FILE)
            fcntl.flock(lfd4, fcntl.LOCK_UN)
            st_thr.join(timeout=5)
            self.assertEqual(stage_out, [""])
            staged_left = [n for n in os.listdir(sdir4) if n.startswith("pending_notify.")]
            self.assertEqual(staged_left, [])
        finally:
            try:
                fcntl.flock(lfd4, fcntl.LOCK_UN)
            except OSError:
                pass
            os.close(lfd4)

    def test_web_base_poster_fields_titles_cap_and_seen_hardening(self):
        # _validate_web_base unit checks (https:// only; plain HTTP rejected even on loopback)
        self.assertEqual(poll._validate_web_base("https://seerr.example.com/"), "https://seerr.example.com")
        self.assertEqual(poll._validate_web_base("https://127.0.0.1:5055"), "https://127.0.0.1:5055")
        self.assertEqual(poll._validate_web_base("https://localhost:5055"), "https://localhost:5055")
        for bad_wb in (
            "javascript:alert(1)",
            "file:///etc/passwd",
            "http://127.0.0.1:5055",
            "http://localhost:5055",
            "http://[::1]:5055",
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

        srv, port = _start_tls_http_server(MetaHandler, self._cert, self._key)

        notified_ids = []
        orig_notify = poll.notify
        poll.notify = lambda items: notified_ids.extend(it["id"] for it in items)
        try:
            poll.URL = "https://127.0.0.1:%d" % port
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
            self.assertNotIn("approvable", item1)
            self.assertNotIn("request_hash", item1)
            # Evil cached poster is stripped.
            self.assertEqual(item2["poster"], "")
            self.assertNotIn("approvable", item2)
            self.assertNotIn("request_hash", item2)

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
        # Verify Readiness.js MAX_POLL_OVERRUN_MS > SeerrService.qml pollTimeoutMs & notifyTimeoutMs
        with open(os.path.join(PLUGIN_DIR, "Readiness.js")) as f:
            readiness_src = f.read()
        with open(os.path.join(PLUGIN_DIR, "SeerrService.qml")) as f:
            svc_src = f.read()

        m_overrun = re.search(r"MAX_POLL_OVERRUN_MS\s*=\s*(\d+)", readiness_src)
        m_poll_tmo = re.search(r"readonly property int pollTimeoutMs:\s*(\d+)", svc_src)
        m_notify_tmo = re.search(r"readonly property int notifyTimeoutMs:\s*(\d+)", svc_src)
        m_poster_tmo = re.search(r"readonly property int posterTimeoutMs:\s*(\d+)", svc_src)
        self.assertIsNotNone(m_overrun)
        self.assertIsNotNone(m_poll_tmo)
        self.assertIsNotNone(m_notify_tmo)
        self.assertIsNotNone(m_poster_tmo)
        overrun = int(m_overrun.group(1))
        poll_tmo = int(m_poll_tmo.group(1))
        notify_tmo = int(m_notify_tmo.group(1))
        poster_tmo = int(m_poster_tmo.group(1))
        self.assertGreaterEqual(overrun, 25000)
        self.assertGreater(overrun, poll_tmo)
        self.assertGreater(overrun, notify_tmo)
        self.assertGreater(overrun, poster_tmo)
        self.assertGreater(poll_tmo, 18000)
        self.assertGreater(notify_tmo, 18000)
        self.assertGreater(poster_tmo, 18000)

        self.assertNotIn('"--notify"', svc_src)
        for present_svc in (
            '"--stage-notify"',
            '"dispatch-notify"',
            '"cancel-notify"',
            '"fetch-posters"',
            "onNotifyOnNewChanged",
            "onPostersEnabledChanged",
            "svc.notifyOnNew && svc.pollNotifyEpoch === svc.notifyEpoch",
            "notifyProc.running = false",
            "posterProc.running = false",
            "notifyWatchdog",
            "cancelWatchdog",
            "posterWatchdog",
            "posterFailed",
            "posterSyncPasses",
            "maxPosterPasses",
            "svc.posterFiles = ({})",
            "function cleanPosterFile(",
            "function posterFileFor(",
            "function markMissingPostersFailed(",
            "function syncPosters(",
        ):
            self.assertIn(present_svc, svc_src)

        for absent_svc in (
            "actionWatchdog",
            "actionTimeoutMs",
            "function act",
            "function approve",
            "function decline",
            "cleanOriginId",
            "cleanRequestHash",
            "busyId",
            "failedId",
            "actionError",
        ):
            self.assertNotIn(absent_svc, svc_src)

        with open(os.path.join(PLUGIN_DIR, "Panel.qml")) as f:
            panel_src = f.read()
        self.assertIn("!!root.settings.notifyOnNew", panel_src)
        for absent_panel in ("seerr.approve", "seerr.decline", "canApprove", "actionError", "busyId", "failedId"):
            self.assertNotIn(absent_panel, panel_src)
        self.assertIn('tooltipText: "Review in Seerr"', panel_src)
        self.assertIn("visible: row.validWebUrl", panel_src)
        self.assertIn("Qt.openUrlExternally(modelData.web_url)", panel_src)
        self.assertIn("if (/^https:\\/\\//i.test(modelData.web_url))", panel_src)
        # Posters must never be fetched while the popup is closed, must be opt-in,
        # and QML Image must ONLY load validated local cache files (never remote URLs).
        self.assertIn("postersEnabled: root.opened && root.showPosters", panel_src)
        self.assertIn("model: root.opened ? seerr.requests : []", panel_src)
        self.assertIn("active: root.opened && root.showPosters && row.validPosterFile", panel_src)
        self.assertIn("source: (root.opened && root.showPosters && row.validPosterFile) ? row.posterFile : \"\"", panel_src)
        self.assertIn("? !!root.settings.showPosters : false", panel_src)
        self.assertNotIn("source: row.validPoster ? modelData.poster", panel_src)
        self.assertNotIn("? modelData.poster :", panel_src)
        self.assertNotIn("https://image.tmdb.org", panel_src)

        with open(os.path.join(PLUGIN_DIR, "manifest.json")) as f:
            manifest = json.load(f)
        self.assertNotIn("approves or declines", manifest["description"].lower())
        self.assertNotIn("approves or declines", manifest["barWidget"]["description"].lower())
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
        self.assertIn("fetch-posters", readme)
        self.assertIn("pending_posters.json", readme)
        self.assertIn("posters/", readme)
        self.assertIn("256 KiB", readme)
        self.assertIn("100 entries", readme)
        self.assertIn("16 MiB", readme)
        self.assertIn("pending_notify.<hash>.json", readme)
        self.assertIn("notify_cancel.json", readme)
        self.assertIn(".notify_cancel.lock", readme)
        self.assertIn("notify cancel failed", readme)
        self.assertNotIn("./backend.sh approve", readme)
        self.assertNotIn("./backend.sh decline", readme)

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
const okCacheUri = "file:///tmp/state/omarchy-seerr/posters/0123456789abcdef0123456789abcdef.jpg";
assert.equal(cleanPosterFile(okCacheUri), okCacheUri);
assert.equal(cleanPosterFile("file:///tmp/state/omarchy-seerr/posters/0123456789abcdef0123456789abcdef.png"), "file:///tmp/state/omarchy-seerr/posters/0123456789abcdef0123456789abcdef.png");
assert.equal(cleanPosterFile("file:///tmp/state/omarchy-seerr/posters/0123456789abcdef0123456789abcdef.webp"), "file:///tmp/state/omarchy-seerr/posters/0123456789abcdef0123456789abcdef.webp");
assert.equal(cleanPosterFile("https://image.tmdb.org/t/p/w185/abc_12.jpg"), "");
assert.equal(cleanPosterFile("http://127.0.0.1/omarchy-seerr/posters/0123456789abcdef0123456789abcdef.jpg"), "");
assert.equal(cleanPosterFile("file:///etc/passwd"), "");
assert.equal(cleanPosterFile("file:///tmp/state/omarchy-seerr/posters/0123456789abcdef0123456789abcdef.svg"), "");
assert.equal(cleanPosterFile("file:///tmp/state/omarchy-seerr/posters/../0123456789abcdef0123456789abcdef.jpg"), "");
assert.equal(cleanPosterFile("file:///tmp/state/omarchy-seerr/posters/%2e%2e/0123456789abcdef0123456789abcdef.jpg"), "");
assert.equal(cleanPosterFile("file:///tmp/state/omarchy-seerr/posters/0123456789abcdef0123456789abcdef.jpg?x=1"), "");
assert.equal(cleanPosterFile("file:///tmp/state/omarchy-seerr/posters/0123456789abcdef0123456789abcdef.jpg#frag"), "");
assert.equal(cleanPosterFile("file:///tmp/state/omarchy-seerr/posters/not-hex.jpg"), "");
assert.equal(cleanWebUrl("https://seerr.example/movie/1"), "https://seerr.example/movie/1");
assert.equal(cleanWebUrl("http://127.0.0.1:5055/movie/1"), "");
assert.equal(cleanWebUrl("javascript:alert(1)"), "");
assert.equal(cleanWebUrl("file:///etc/passwd"), "");
assert.equal(cleanEndpoint("lan"), "lan");
assert.equal(cleanEndpoint("public"), "public");
assert.equal(cleanEndpoint("other"), "");
assert.equal(cleanNotifyToken("0123456789abcdef0123456789abcdef"), "0123456789abcdef0123456789abcdef");
assert.equal(cleanNotifyToken("bad-token"), "");
assert.equal(cleanNotifyToken("0123456789ABCDEF0123456789ABCDEF"), "");
assert.match(makeSessionId(), /^[0-9a-f]{32}$/);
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
    requested_by: "U".repeat(150),
    created_at: "C".repeat(60),
    web_url: "javascript:void(0)"
  }
]);
assert.equal(items.length, 1);
assert.equal(items[0].id, 5);
assert.equal(items[0].type, "movie");
assert.equal(items[0].title.length, 200);
assert.equal(items[0].year.length, 10);
assert.equal(items[0].poster, "");
assert.equal(items[0].seasons.length, 80);
assert.equal(items[0].is4k, true);
assert.equal("approvable" in items[0], false);
assert.equal("request_hash" in items[0], false);
assert.equal("endpoint" in items[0], false);
assert.equal("origin_id" in items[0], false);
assert.equal(items[0].requested_by.length, 100);
assert.equal(items[0].created_at.length, 40);
assert.equal(items[0].web_url, "");
const okItems = sanitizeItems([{ id: 6, title: "ok", web_url: "https://seerr.example/movie/6" }]);
assert.equal(okItems[0].is4k, false);
assert.equal(okItems[0].web_url, "https://seerr.example/movie/6");
"""
        )
        res = subprocess.run(["node", "-e", node_test], capture_output=True, text=True, timeout=5)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_config_file_ownership_and_private_permissions_validated_on_open(self):
        hits = []

        class StubSeerr(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append((self.path, self.headers.get("X-Api-Key", "")))
                if self.path == "/api/v1/request/count":
                    _send_json(self, 200, {"pending": 0})
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, *args):
                pass

        srv, port = _start_tls_http_server(StubSeerr, self._cert, self._key)
        cfg = os.path.join(self.tmp.name, "perm_cfg.json")
        cfg_data = {"url": "https://127.0.0.1:%d" % port, "api_key": "admin-secret", "public_url": ""}
        base_env = dict(os.environ, OMARCHY_SEERR_CONFIG=cfg, XDG_STATE_HOME=self.state_home)
        try:
            # 1. Every non-private / group / other / executable / special-bit mode
            #    must be refused before reading or sending the key.
            with open(cfg, "w") as f:
                json.dump(cfg_data, f)
            for bad_mode in (0o644, 0o640, 0o604, 0o660, 0o620, 0o602, 0o601, 0o700, 0o444, 0o440, 0o1600, 0o2600):
                hits.clear()
                os.chmod(cfg, bad_mode)
                proc = subprocess.run(
                    [os.path.join(PLUGIN_DIR, "backend.sh"), "poll"],
                    env=base_env,
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(proc.returncode, 1, oct(bad_mode))
                payload = json.loads(proc.stdout.strip())
                self.assertFalse(payload["ok"], oct(bad_mode))
                self.assertEqual(payload["error"], "unsafe config permissions", oct(bad_mode))
                self.assertEqual(hits, [], "key must never be used for mode %s" % oct(bad_mode))

            # 2. Private owner-only modes (0600 and 0400) are accepted.
            for good_mode in (0o600, 0o400):
                hits.clear()
                os.chmod(cfg, good_mode)
                try:
                    proc = subprocess.run(
                        [os.path.join(PLUGIN_DIR, "backend.sh"), "poll"],
                        env=base_env,
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                finally:
                    os.chmod(cfg, 0o600)
                self.assertEqual(proc.returncode, 0, (oct(good_mode), proc.stdout, proc.stderr))
                payload = json.loads(proc.stdout.strip())
                self.assertTrue(payload["ok"], oct(good_mode))
                self.assertTrue(any(k == "admin-secret" for _, k in hits), oct(good_mode))

            # 3. Symlink target is validated on the opened file descriptor.
            link = os.path.join(self.tmp.name, "perm_cfg_link.json")
            os.symlink(cfg, link)
            link_env = dict(base_env, OMARCHY_SEERR_CONFIG=link)
            hits.clear()
            os.chmod(cfg, 0o644)
            proc_lbad = subprocess.run(
                [os.path.join(PLUGIN_DIR, "backend.sh"), "poll"],
                env=link_env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(proc_lbad.returncode, 1)
            self.assertEqual(json.loads(proc_lbad.stdout.strip())["error"], "unsafe config permissions")
            self.assertEqual(hits, [])

            os.chmod(cfg, 0o600)
            proc_lok = subprocess.run(
                [os.path.join(PLUGIN_DIR, "backend.sh"), "poll"],
                env=link_env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(proc_lok.returncode, 0, proc_lok.stdout)
            self.assertTrue(json.loads(proc_lok.stdout.strip())["ok"])

            # 4. Ownership mismatch is rejected even when mode is strictly 0600.
            site_uid = os.path.join(self.tmp.name, "site_uid")
            os.makedirs(site_uid, exist_ok=True)
            with open(os.path.join(site_uid, "sitecustomize.py"), "w") as f:
                f.write("import os\n_orig = os.geteuid\nos.geteuid = lambda: _orig() + 1\n")
            hits.clear()
            uid_env = dict(base_env, PYTHONPATH=site_uid)
            proc_uid = subprocess.run(
                [os.path.join(PLUGIN_DIR, "backend.sh"), "poll"],
                env=uid_env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(proc_uid.returncode, 1)
            self.assertEqual(json.loads(proc_uid.stdout.strip())["error"], "unsafe config permissions")
            self.assertEqual(hits, [])

            # 5. Validation happens via os.fstat on the opened fd, never pre-open os.stat/os.lstat.
            site_nostat = os.path.join(self.tmp.name, "site_nostat")
            os.makedirs(site_nostat, exist_ok=True)
            with open(os.path.join(site_nostat, "sitecustomize.py"), "w") as f:
                f.write(
                    "import os\n"
                    "TARGET = os.environ['SEERR_NOSTAT_TARGET']\n"
                    "_orig_stat = os.stat\n"
                    "_orig_lstat = os.lstat\n"
                    "def _guard(fn):\n"
                    "    def wrapped(p, *a, **kw):\n"
                    "        if isinstance(p, (str, bytes, os.PathLike)) and os.fspath(p) == TARGET:\n"
                    "            raise AssertionError('must validate via fstat on opened fd')\n"
                    "        return fn(p, *a, **kw)\n"
                    "    return wrapped\n"
                    "os.stat = _guard(_orig_stat)\n"
                    "os.lstat = _guard(_orig_lstat)\n"
                )
            hits.clear()
            nostat_env = dict(base_env, PYTHONPATH=site_nostat, SEERR_NOSTAT_TARGET=cfg)
            proc_nostat = subprocess.run(
                [os.path.join(PLUGIN_DIR, "backend.sh"), "poll"],
                env=nostat_env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(proc_nostat.returncode, 0, proc_nostat.stdout + proc_nostat.stderr)
            self.assertTrue(json.loads(proc_nostat.stdout.strip())["ok"])

            # 6. Non-user-owned system file is rejected as unsafe config permissions.
            if os.geteuid() != 0 and os.access("/etc/hosts", os.R_OK):
                etc_env = dict(base_env, OMARCHY_SEERR_CONFIG="/etc/hosts")
                proc_etc = subprocess.run(
                    [os.path.join(PLUGIN_DIR, "backend.sh"), "poll"],
                    env=etc_env,
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(proc_etc.returncode, 1)
                self.assertEqual(json.loads(proc_etc.stdout.strip())["error"], "unsafe config permissions")

            # 7. Unreadable 0000 file still fails as bad config without touching the network.
            if os.geteuid() != 0:
                hits.clear()
                os.chmod(cfg, 0o000)
                try:
                    proc_unr = subprocess.run(
                        [os.path.join(PLUGIN_DIR, "backend.sh"), "poll"],
                        env=base_env,
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                finally:
                    os.chmod(cfg, 0o600)
                self.assertEqual(proc_unr.returncode, 1)
                self.assertEqual(json.loads(proc_unr.stdout.strip())["error"], "bad config")
                self.assertEqual(hits, [])

            # 8. QML surfaces unsafe config permissions immediately with actionable guidance.
            with open(os.path.join(PLUGIN_DIR, "SeerrService.qml"), "r", encoding="utf-8") as f:
                svc_qml = f.read()
            with open(os.path.join(PLUGIN_DIR, "Panel.qml"), "r", encoding="utf-8") as f:
                panel_qml = f.read()
            self.assertIn('svc.error === "unsafe config permissions"', svc_qml)
            self.assertIn('seerr.error === "unsafe config permissions"', panel_qml)
            self.assertIn("chmod 600 ~/.config/omarchy-seerr/config.json", panel_qml)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_poster_fetch_bounded_size_dimensions_tls_and_cache(self):
        def _png_chunk(ctype, payload):
            return (
                struct.pack(">I4s", len(payload), ctype)
                + payload
                + struct.pack(">I", zlib.crc32(ctype + payload) & 0xFFFFFFFF)
            )

        def _make_png(
            w,
            h,
            *,
            interlace=0,
            bad_crc=False,
            add_actl=False,
            add_fctl=False,
            extra_chunks=None,
            zlib_bomb=False,
            trailing=b"",
        ):
            ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, interlace)
            ihdr_chunk = _png_chunk(b"IHDR", ihdr)
            if bad_crc:
                ihdr_chunk = ihdr_chunk[:-1] + bytes([ihdr_chunk[-1] ^ 0xFF])
            parts = [b"\x89PNG\r\n\x1a\n", ihdr_chunk]
            if extra_chunks:
                for ctype, payload in extra_chunks:
                    parts.append(_png_chunk(ctype, payload))
            if add_actl:
                parts.append(_png_chunk(b"acTL", struct.pack(">II", 2, 0)))
            if add_fctl:
                parts.append(_png_chunk(b"fcTL", b"\x00" * 26))
            if w > 1024 or h > 1024:
                scan_bytes = b"\x00\x00\x00\x00"
            else:
                expected = poll._png_expected_scanline_bytes(w, h, 2, 8, interlace)
                scan_bytes = b"\x00" * (expected + (32 if zlib_bomb else 0))
            parts.append(_png_chunk(b"IDAT", zlib.compress(scan_bytes)))
            parts.append(_png_chunk(b"IEND", b""))
            return b"".join(parts) + trailing

        def _make_jpeg(
            w,
            h,
            *,
            marker=0xC0,
            app_payload=b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00",
            com_payload=None,
            extra_sof=None,
            add_dri=False,
            bad_samp=False,
            add_dnl=False,
            trailing=b"",
        ):
            parts = [b"\xff\xd8"]
            if app_payload:
                parts.append(b"\xff\xe0" + struct.pack(">H", 2 + len(app_payload)) + app_payload)
            if com_payload:
                parts.append(b"\xff\xfe" + struct.pack(">H", 2 + len(com_payload)) + com_payload)
            samp = 0x55 if bad_samp else 0x11
            sof_body = struct.pack(">BHHB", 8, h, w, 3) + bytes([1, samp, 0, 2, 0x11, 0, 3, 0x11, 0])
            parts.append(bytes([0xFF, marker]) + struct.pack(">H", 2 + len(sof_body)) + sof_body)
            if extra_sof is not None:
                ew, eh = extra_sof
                sof2 = struct.pack(">BHHB", 8, eh, ew, 3) + b"\x01\x11\x00\x02\x11\x00\x03\x11\x00"
                parts.append(b"\xff\xc0" + struct.pack(">H", 2 + len(sof2)) + sof2)
            if add_dnl:
                parts.append(b"\xff\xdc\x00\x04\x00\x10")
            if add_dri:
                parts.append(b"\xff\xdd\x00\x04\x00\x01")
            sos_body = b"\x03\x01\x00\x02\x00\x03\x00\x00\x3f\x00"
            parts.append(b"\xff\xda" + struct.pack(">H", 2 + len(sos_body)) + sos_body)
            if add_dri:
                parts.append(b"\x12\xff\x00\x34\xff\xd0\x56")
            else:
                parts.append(b"\xff\x00\x11")
            parts.append(b"\xff\xd9")
            return b"".join(parts) + trailing

        def _riff_chunk(fcc, payload):
            pad = b"\x00" if (len(payload) & 1) else b""
            return fcc + struct.pack("<I", len(payload)) + payload + pad

        def _make_webp_vp8(w, h, *, keyframe=True, exif=None, nonzero_pad=False, trailing=b""):
            first_byte = 0x00 if keyframe else 0x01
            vp8 = bytes((first_byte, 0x00, 0x00)) + b"\x9d\x01\x2a" + struct.pack("<HH", w & 0x3FFF, h & 0x3FFF) + b"\x00\x00"
            body = bytearray(b"WEBP")
            body.extend(_riff_chunk(b"VP8 ", vp8))
            if exif is not None:
                chunk = _riff_chunk(b"EXIF", exif)
                if nonzero_pad and (len(exif) & 1):
                    chunk = chunk[:-1] + b"\x7f"
                body.extend(chunk)
            return b"RIFF" + struct.pack("<I", len(body)) + bytes(body) + trailing

        def _make_webp_vp8l(w, h, *, version=0, iccp=None):
            bits = ((w - 1) & 0x3FFF) | (((h - 1) & 0x3FFF) << 14) | ((version & 0x7) << 29)
            vp8l = b"\x2f" + struct.pack("<I", bits) + b"\x00"
            body = bytearray(b"WEBP")
            if iccp is not None:
                body.extend(_riff_chunk(b"ICCP", iccp))
            body.extend(_riff_chunk(b"VP8L", vp8l))
            return b"RIFF" + struct.pack("<I", len(body)) + bytes(body)

        def _make_webp_vp8x(
            w,
            h,
            *,
            animated=False,
            alpha=False,
            reserved_flag=0,
            reserved_bytes=b"\x00\x00\x00",
            inner_dims=None,
            add_anmf=False,
            exif=None,
        ):
            flags = (0x02 if animated else 0x00) | (0x10 if alpha else 0x00) | reserved_flag
            wm1 = w - 1
            hm1 = h - 1
            vp8x = (
                bytes([flags])
                + reserved_bytes
                + bytes([wm1 & 0xFF, (wm1 >> 8) & 0xFF, (wm1 >> 16) & 0xFF])
                + bytes([hm1 & 0xFF, (hm1 >> 8) & 0xFF, (hm1 >> 16) & 0xFF])
            )
            iw, ih = inner_dims if inner_dims is not None else (w, h)
            body = bytearray(b"WEBP")
            body.extend(_riff_chunk(b"VP8X", vp8x))
            if exif is not None:
                body.extend(_riff_chunk(b"EXIF", exif))
            if add_anmf:
                body.extend(_riff_chunk(b"ANMF", b"\x00" * 16))
            if alpha:
                body.extend(_riff_chunk(b"ALPH", b"\x00\x01\x02"))
                vp8 = b"\x00\x00\x00\x9d\x01\x2a" + struct.pack("<HH", iw & 0x3FFF, ih & 0x3FFF) + b"\x00\x00"
                body.extend(_riff_chunk(b"VP8 ", vp8))
            else:
                bits = ((iw - 1) & 0x3FFF) | (((ih - 1) & 0x3FFF) << 14)
                vp8l = b"\x2f" + struct.pack("<I", bits) + b"\x00"
                body.extend(_riff_chunk(b"VP8L", vp8l))
            return b"RIFF" + struct.pack("<I", len(body)) + bytes(body)

        # 1. Pure-Python image sanitizer unit tests (formats, metadata stripping, bombs).
        valid_jpg = _make_jpeg(185, 278, app_payload=None)
        jpg_with_meta = _make_jpeg(185, 278, com_payload=b"strip-me-jpeg", add_dri=True)
        valid_prog_jpg = _make_jpeg(185, 278, marker=0xC2, app_payload=None)
        valid_png = _make_png(185, 278)
        png_with_meta = _make_png(
            185,
            278,
            extra_chunks=[(b"tEXt", b"Comment\x00strip-me-png"), (b"iCCP", b"fake-icc\x00\x00\x78\x9c")],
        )
        valid_png_adam7 = _make_png(185, 278, interlace=1)
        valid_vp8 = _make_webp_vp8(185, 278)
        vp8_with_exif = _make_webp_vp8(185, 278, exif=b"strip-me-webp")  # odd length tests padding
        valid_vp8l = _make_webp_vp8l(185, 278)
        vp8l_with_iccp = _make_webp_vp8l(185, 278, iccp=b"strip-iccp")
        vp8x_alpha_meta = _make_webp_vp8x(185, 278, alpha=True, exif=b"strip-vp8x")

        self.assertEqual(poll._validate_poster_image(valid_jpg), "jpg")
        san_jpg = poll._sanitize_poster_image(jpg_with_meta)
        self.assertIsNotNone(san_jpg)
        self.assertEqual(san_jpg[0], "jpg")
        self.assertNotIn(b"JFIF", san_jpg[1])
        self.assertNotIn(b"strip-me-jpeg", san_jpg[1])
        self.assertIn(b"\xff\xd0", san_jpg[1])
        self.assertEqual(poll._sanitize_poster_image(san_jpg[1]), san_jpg)  # idempotent
        self.assertEqual(poll._validate_poster_image(valid_prog_jpg), "jpg")

        san_png = poll._sanitize_poster_image(png_with_meta)
        self.assertEqual(san_png, ("png", valid_png))
        self.assertNotIn(b"strip-me-png", san_png[1])
        self.assertNotIn(b"iCCP", san_png[1])
        self.assertEqual(poll._validate_poster_image(valid_png_adam7), "png")

        self.assertEqual(poll._sanitize_poster_image(vp8_with_exif), ("webp", valid_vp8))
        self.assertEqual(poll._sanitize_poster_image(vp8l_with_iccp), ("webp", valid_vp8l))
        san_vp8x = poll._sanitize_poster_image(vp8x_alpha_meta)
        self.assertIsNotNone(san_vp8x)
        self.assertEqual(san_vp8x[0], "webp")
        self.assertNotIn(b"strip-vp8x", san_vp8x[1])
        self.assertEqual(poll._sanitize_poster_image(san_vp8x[1]), san_vp8x)

        for bad_name, bad_blob in (
            ("empty", b""),
            ("html", b"<html><body>nope</body></html>"),
            ("svg", b'<svg xmlns="http://www.w3.org/2000/svg" width="100" height="100"></svg>'),
            ("gif", b"GIF89a\x01\x00\x01\x00\x00\x00\x00;"),
            ("png_bomb_dims", _make_png(20000, 20000)),
            ("png_over_pixel_budget", _make_png(1024, 1024)),
            ("png_zlib_bomb", _make_png(32, 32, zlib_bomb=True)),
            ("png_bad_crc", _make_png(32, 32, bad_crc=True)),
            ("png_apng_actl", _make_png(32, 32, add_actl=True)),
            ("png_apng_fctl", _make_png(32, 32, add_fctl=True)),
            ("png_trailing_bytes", _make_png(32, 32, trailing=b"junk")),
            ("jpeg_oversized_dims", _make_jpeg(2048, 2048)),
            ("jpeg_mismatched_sof", _make_jpeg(185, 278, extra_sof=(400, 400))),
            ("jpeg_arithmetic", _make_jpeg(185, 278, marker=0xC9)),
            ("jpeg_dnl", _make_jpeg(185, 278, add_dnl=True)),
            ("jpeg_bad_samp", _make_jpeg(185, 278, bad_samp=True)),
            ("jpeg_trailing", _make_jpeg(185, 278, trailing=b"\x00")),
            ("jpeg_truncated", b"\xff\xd8\xff\xc0\x00\x08"),
            ("webp_vp8_oversized", _make_webp_vp8(2048, 2048)),
            ("webp_vp8_nonkey", _make_webp_vp8(185, 278, keyframe=False)),
            ("webp_vp8_nonzero_pad", _make_webp_vp8(185, 278, exif=b"odd", nonzero_pad=True)),
            ("webp_vp8_trailing", _make_webp_vp8(185, 278, trailing=b"x")),
            ("webp_vp8l_oversized", _make_webp_vp8l(2048, 2048)),
            ("webp_vp8l_nonzero_ver", _make_webp_vp8l(185, 278, version=1)),
            ("webp_vp8x_animated", _make_webp_vp8x(185, 278, animated=True)),
            ("webp_vp8x_anmf", _make_webp_vp8x(185, 278, add_anmf=True)),
            ("webp_vp8x_reserved_flag", _make_webp_vp8x(185, 278, reserved_flag=0x01)),
            ("webp_vp8x_reserved_bytes", _make_webp_vp8x(185, 278, reserved_bytes=b"\x00\x01\x00")),
            ("webp_vp8x_canvas_mismatch", _make_webp_vp8x(185, 278, inner_dims=(100, 100))),
            ("webp_vp8x_oversized", _make_webp_vp8x(2048, 2048)),
            ("over_byte_cap", valid_jpg + b"\x00" * (poll.MAX_POSTER_BYTES + 1)),
        ):
            self.assertIsNone(poll._sanitize_poster_image(bad_blob), bad_name)

        # 2. End-to-end TLS CDN server testing byte caps, CT/CE headers, metadata stripping,
        #    redirects, no API key, cache re-validation, SIGTERM, LRU eviction, and deadlines.
        cdn_hits = []
        redirect_target_hits = []
        streamed_bytes_written = [0]
        oversized_cl_body_written = [False]
        trickle_release = threading.Event()
        slow_started = threading.Event()
        expected_clean_jpg = poll._sanitize_poster_image(jpg_with_meta)[1]
        expected_clean_png = poll._sanitize_poster_image(png_with_meta)[1]

        class PosterCDNHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):
                cdn_hits.append((self.path, self.headers.get("X-Api-Key")))
                if self.path == "/t/p/w185/good_jpg.jpg":
                    self.send_response(200)
                    self.send_header("Content-Type", "image/jpeg")
                    self.send_header("Content-Length", str(len(jpg_with_meta)))
                    self.end_headers()
                    self.wfile.write(jpg_with_meta)
                elif self.path == "/t/p/w185/good_png.png":
                    self.send_response(200)
                    self.send_header("Content-Type", "image/png")
                    self.send_header("Content-Length", str(len(png_with_meta)))
                    self.end_headers()
                    self.wfile.write(png_with_meta)
                elif self.path == "/t/p/w185/good_webp.webp":
                    self.send_response(200)
                    self.send_header("Content-Type", "image/webp")
                    self.send_header("Content-Length", str(len(vp8l_with_iccp)))
                    self.end_headers()
                    self.wfile.write(vp8l_with_iccp)
                elif self.path == "/t/p/w185/oversized_cl.jpg":
                    huge_len = poll.MAX_POSTER_BYTES + 1024 * 1024
                    self.send_response(200)
                    self.send_header("Content-Type", "image/jpeg")
                    self.send_header("Content-Length", str(huge_len))
                    self.end_headers()
                    try:
                        self.wfile.write(b"A" * 65536)
                        oversized_cl_body_written[0] = True
                    except OSError:
                        pass
                elif self.path == "/t/p/w185/oversized_stream.jpg":
                    # No Content-Length: stream 2 MiB; client must abort near MAX_POSTER_BYTES.
                    self.send_response(200)
                    self.send_header("Content-Type", "image/jpeg")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    chunk = b"\xff\xd8" + b"\x00" * 16382
                    for _ in range(128):
                        try:
                            self.wfile.write(chunk)
                            self.wfile.flush()
                            streamed_bytes_written[0] += len(chunk)
                            time.sleep(0.002)
                        except OSError:
                            break
                elif self.path == "/t/p/w185/bomb.png":
                    bomb = _make_png(20000, 20000)
                    self.send_response(200)
                    self.send_header("Content-Type", "image/png")
                    self.send_header("Content-Length", str(len(bomb)))
                    self.end_headers()
                    self.wfile.write(bomb)
                elif self.path == "/t/p/w185/svg_fake.jpg":
                    svg = b'<svg xmlns="http://www.w3.org/2000/svg"></svg>'
                    self.send_response(200)
                    self.send_header("Content-Type", "image/jpeg")
                    self.send_header("Content-Length", str(len(svg)))
                    self.end_headers()
                    self.wfile.write(svg)
                elif self.path == "/t/p/w185/svg_ct.png":
                    self.send_response(200)
                    self.send_header("Content-Type", "image/svg+xml")
                    self.send_header("Content-Length", str(len(valid_png)))
                    self.end_headers()
                    self.wfile.write(valid_png)
                elif self.path == "/t/p/w185/html_ct.jpg":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(valid_jpg)))
                    self.end_headers()
                    self.wfile.write(valid_jpg)
                elif self.path == "/t/p/w185/gzip_enc.jpg":
                    self.send_response(200)
                    self.send_header("Content-Type", "image/jpeg")
                    self.send_header("Content-Encoding", "gzip")
                    self.send_header("Content-Length", str(len(valid_jpg)))
                    self.end_headers()
                    self.wfile.write(valid_jpg)
                elif self.path == "/t/p/w185/redir.jpg":
                    self.send_response(302)
                    self.send_header("Location", "/t/p/w185/redir_target.jpg")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                elif self.path == "/t/p/w185/redir_target.jpg":
                    redirect_target_hits.append(self.path)
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(valid_jpg)))
                    self.end_headers()
                    self.wfile.write(valid_jpg)
                elif self.path == "/t/p/w185/slow.jpg":
                    self.send_response(200)
                    self.send_header("Content-Type", "image/jpeg")
                    self.send_header("Content-Length", str(len(valid_jpg)))
                    self.end_headers()
                    try:
                        self.wfile.write(valid_jpg[:8])
                        self.wfile.flush()
                        slow_started.set()
                        trickle_release.wait(timeout=5.0)
                    except OSError:
                        pass
                elif self.path.startswith("/t/p/w185/evict_"):
                    self.send_response(200)
                    self.send_header("Content-Type", "image/jpeg")
                    self.send_header("Content-Length", str(len(valid_jpg)))
                    self.end_headers()
                    self.wfile.write(valid_jpg)
                else:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()

            def log_message(self, *args):
                pass

        class SeerrStub(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/api/v1/request/count":
                    _send_json(self, 200, {"pending": 1})
                elif self.path.startswith("/api/v1/request?"):
                    _send_json(self, 200, {
                        "results": [
                            {
                                "id": 101,
                                "type": "movie",
                                "createdAt": "2026-01-01T00:00:00Z",
                                "media": {"tmdbId": 5001, "mediaType": "movie"},
                                "requestedBy": {"displayName": "tester"},
                            }
                        ]
                    })
                elif self.path == "/api/v1/movie/5001":
                    _send_json(self, 200, {
                        "title": "Sample Film",
                        "releaseDate": "2026-01-01",
                        "posterPath": "/good_jpg.jpg",
                    })
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, *args):
                pass

        cdn_srv, cdn_port = _start_tls_http_server(PosterCDNHandler, self._cert, self._key)
        seerr_srv, seerr_port = _start_tls_http_server(SeerrStub, self._cert, self._key)
        rogue_srv, rogue_port = _start_tls_http_server(PosterCDNHandler, self._rogue_cert, self._rogue_key)
        try:
            poll.POSTER_FETCH_BASE = "https://127.0.0.1:%d/t/p/w185" % cdn_port
            poll.URL = "https://127.0.0.1:%d" % seerr_port

            # Background poll writes pending_posters.json and makes ZERO CDN requests.
            code, res = self._run_main()
            self.assertEqual(code, 0)
            self.assertTrue(res["ok"])
            self.assertEqual(cdn_hits, [])
            self.assertEqual(poll.load_json(poll.PENDING_POSTERS_FILE, None), ["/good_jpg.jpg"])

            # Now queue valid (with metadata to strip) + hostile posters and run fetch-posters.
            hostile_rel = [
                "/oversized_cl.jpg",
                "/oversized_stream.jpg",
                "/bomb.png",
                "/svg_fake.jpg",
                "/svg_ct.png",
                "/html_ct.jpg",
                "/gzip_enc.jpg",
                "/redir.jpg",
            ]
            test_paths = [
                "/good_jpg.jpg",
                "/good_png.png",
                "/good_webp.webp",
            ] + hostile_rel + ["/../traversal.jpg"]
            poll.save_json(poll.PENDING_POSTERS_FILE, test_paths)
            code_fp, res_fp = self._run_main(["fetch-posters"])
            self.assertEqual(code_fp, 0)
            self.assertTrue(res_fp["ok"])
            self.assertTrue(res_fp["complete"])
            self.assertEqual(
                set(res_fp["failed"]),
                {poll.POSTER_BASE + rel for rel in hostile_rel},
            )

            posters_map = res_fp["posters"]
            expected_good = {
                poll.POSTER_BASE + "/good_jpg.jpg": ("jpg", expected_clean_jpg),
                poll.POSTER_BASE + "/good_png.png": ("png", expected_clean_png),
                poll.POSTER_BASE + "/good_webp.webp": ("webp", valid_vp8l),
            }
            self.assertEqual(set(posters_map.keys()), set(expected_good.keys()))
            self.assertEqual(redirect_target_hits, [])
            for path_hit, sent_key in cdn_hits:
                self.assertIsNone(sent_key, "API key leaked to CDN on %s" % path_hit)
            self.assertLess(streamed_bytes_written[0], 1024 * 1024)

            # Verify directory/file permissions, URI contract, and sanitized bytes on disk.
            posters_dir = os.path.join(poll.STATE_DIR, "posters")
            self.assertEqual(stat.S_IMODE(os.stat(posters_dir).st_mode), 0o700)
            uri_re = re.compile(r"^file:///[^\x00-\x1f\x7f?#\\]+/omarchy-seerr/posters/[0-9a-f]{32}\.(jpg|png|webp)$")
            for url_key, (ext, expected_bytes) in expected_good.items():
                uri = posters_map[url_key]
                self.assertRegex(uri, uri_re)
                self.assertTrue(uri.endswith("." + ext))
                local_path = urllib.parse.unquote(urllib.parse.urlsplit(uri).path)
                self.assertTrue(os.path.isfile(local_path))
                self.assertEqual(stat.S_IMODE(os.stat(local_path).st_mode), 0o600)
                with open(local_path, "rb") as f:
                    self.assertEqual(f.read(), expected_bytes)

            self.assertEqual(len(os.listdir(posters_dir)), 3)

            # 3. Cache hit makes ZERO CDN requests.
            cdn_hits.clear()
            poll.save_json(poll.PENDING_POSTERS_FILE, ["/good_jpg.jpg", "/good_png.png", "/good_webp.webp"])
            code_hit, res_hit = self._run_main(["fetch-posters"])
            self.assertEqual(code_hit, 0)
            self.assertTrue(res_hit["ok"])
            self.assertTrue(res_hit["complete"])
            self.assertEqual(res_hit["failed"], [])
            self.assertEqual(set(res_hit["posters"].keys()), set(expected_good.keys()))
            self.assertEqual(cdn_hits, [])

            # 4. Tampered cache file (broad mode 0644 OR unstripped metadata at 0600) is rejected & purged.
            jpg_uri = res_hit["posters"][poll.POSTER_BASE + "/good_jpg.jpg"]
            jpg_path = urllib.parse.unquote(urllib.parse.urlsplit(jpg_uri).path)
            os.chmod(jpg_path, 0o644)
            poll.save_json(poll.PENDING_POSTERS_FILE, ["/good_jpg.jpg"])
            poll.POSTER_FETCH_BASE = "https://127.0.0.1:1/t/p/w185"
            code_bad_perm, res_bad_perm = self._run_main(["fetch-posters"])
            self.assertEqual(code_bad_perm, 0)
            self.assertEqual(res_bad_perm["posters"], {})
            self.assertEqual(res_bad_perm["failed"], [poll.POSTER_BASE + "/good_jpg.jpg"])
            self.assertFalse(os.path.exists(jpg_path))

            # Unstripped JPEG planted at 0600 inside cache dir must be rejected & purged verbatim check.
            with open(jpg_path, "wb") as f:
                f.write(jpg_with_meta)
            os.chmod(jpg_path, 0o600)
            code_unstripped, res_unstripped = self._run_main(["fetch-posters"])
            self.assertEqual(code_unstripped, 0)
            self.assertEqual(res_unstripped["posters"], {})
            self.assertFalse(os.path.exists(jpg_path))

            # Plain HTTP POSTER_FETCH_BASE is refused.
            poll.POSTER_FETCH_BASE = "http://127.0.0.1:%d/t/p/w185" % cdn_port
            code_http, res_http = self._run_main(["fetch-posters"])
            self.assertEqual(code_http, 0)
            self.assertEqual(res_http["posters"], {})
            self.assertTrue(res_http["complete"])
            self.assertEqual(res_http["failed"], [poll.POSTER_BASE + "/good_jpg.jpg"])

            # Untrusted TLS certificate is refused.
            poll.POSTER_FETCH_BASE = "https://127.0.0.1:%d/t/p/w185" % rogue_port
            code_tls, res_tls = self._run_main(["fetch-posters"])
            self.assertEqual(code_tls, 0)
            self.assertEqual(res_tls["posters"], {})
            self.assertTrue(res_tls["complete"])

            # 5. Slow trickle poster is bounded by POSTER_DEADLINE_SEC (complete=False) while keeping cache hits.
            poll.POSTER_FETCH_BASE = "https://127.0.0.1:%d/t/p/w185" % cdn_port
            poll.POSTER_DEADLINE_SEC = 0.6
            poll.POSTER_TIMEOUT = 0.6
            poll.save_json(poll.PENDING_POSTERS_FILE, ["/good_png.png", "/slow.jpg"])
            t0 = time.monotonic()
            code_slow, res_slow = self._run_main(["fetch-posters"])
            elapsed = time.monotonic() - t0
            self.assertEqual(code_slow, 0)
            self.assertTrue(res_slow["ok"])
            self.assertFalse(res_slow["complete"])
            self.assertLess(elapsed, 2.0)
            self.assertIn(poll.POSTER_BASE + "/good_png.png", res_slow["posters"])
            self.assertNotIn(poll.POSTER_BASE + "/slow.jpg", res_slow["posters"])

            # 6. SIGTERM cancellation exits cleanly without leaving .tmp files (both modes).
            for managed_flag in ("0", "1"):
                slow_started.clear()
                trickle_release.clear()
                poll.save_json(poll.PENDING_POSTERS_FILE, ["/slow.jpg"])
                term_env = dict(
                    os.environ,
                    XDG_STATE_HOME=self.state_home,
                    OMARCHY_SEERR_CONFIG="/no/such/cfg.json",
                    PYTHONPATH=PLUGIN_DIR,
                    SEERR_MANAGED_TIMEOUT=managed_flag,
                    SEERR_TEST_CDN_BASE="https://127.0.0.1:%d/t/p/w185" % cdn_port,
                )
                proc = subprocess.Popen(
                    [
                        sys.executable,
                        "-B",
                        "-c",
                        (
                            "import os, sys, poll; "
                            "poll.POSTER_FETCH_BASE = os.environ['SEERR_TEST_CDN_BASE']; "
                            "sys.argv = ['poll.py', 'fetch-posters']; "
                            "poll.main()"
                        ),
                    ],
                    env=term_env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                try:
                    self.assertTrue(slow_started.wait(timeout=3.0))
                    proc.terminate()
                    out_term, err_term = proc.communicate(timeout=5.0)
                    self.assertEqual(proc.returncode, 143, (managed_flag, out_term, err_term))
                    if managed_flag == "1":
                        self.assertEqual(out_term.strip(), "")
                    else:
                        term_json = json.loads(out_term.strip())
                        self.assertFalse(term_json["ok"])
                        self.assertEqual(term_json["error"], "cancelled")
                    self.assertEqual([n for n in os.listdir(posters_dir) if ".tmp" in n], [])
                finally:
                    trickle_release.set()
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait()

            # 7. Cache eviction respects BOTH MAX_POSTER_CACHE and MAX_POSTER_CACHE_BYTES (LRU).
            poll.POSTER_DEADLINE_SEC = 5.0
            poll.POSTER_TIMEOUT = 2.0
            poll.MAX_POSTER_CACHE = 3
            poll.MAX_POSTER_CACHE_BYTES = 1024 * 1024
            poll.save_json(
                poll.PENDING_POSTERS_FILE,
                ["/evict_1.jpg", "/evict_2.jpg", "/evict_3.jpg"],
            )
            code_ev, res_ev = self._run_main(["fetch-posters"])
            self.assertEqual(code_ev, 0)
            self.assertTrue(res_ev["ok"])
            self.assertEqual(len(res_ev["posters"]), 3)
            self.assertLessEqual(len(os.listdir(posters_dir)), 3)

            # Byte budget eviction: keep active entry and newer LRU entries, evict oldest.
            for fname in list(os.listdir(posters_dir)):
                os.unlink(os.path.join(posters_dir, fname))
            poll.MAX_POSTER_CACHE = 10
            one_size = len(valid_jpg)
            poll.MAX_POSTER_CACHE_BYTES = one_size * 2
            poll.save_json(poll.PENDING_POSTERS_FILE, ["/evict_1.jpg", "/evict_2.jpg"])
            code_b1, res_b1 = self._run_main(["fetch-posters"])
            self.assertEqual(code_b1, 0)
            p1 = urllib.parse.unquote(urllib.parse.urlsplit(res_b1["posters"][poll.POSTER_BASE + "/evict_1.jpg"]).path)
            p2 = urllib.parse.unquote(urllib.parse.urlsplit(res_b1["posters"][poll.POSTER_BASE + "/evict_2.jpg"]).path)
            os.utime(p1, (1000.0, 1000.0))  # make evict_1 oldest
            os.utime(p2, (2000.0, 2000.0))
            poll.save_json(poll.PENDING_POSTERS_FILE, ["/evict_3.jpg"])
            code_b2, res_b2 = self._run_main(["fetch-posters"])
            self.assertEqual(code_b2, 0)
            self.assertTrue(res_b2["ok"])
            self.assertFalse(os.path.exists(p1))
            self.assertTrue(os.path.exists(p2))
            self.assertLessEqual(
                sum(os.path.getsize(os.path.join(posters_dir, n)) for n in os.listdir(posters_dir)),
                poll.MAX_POSTER_CACHE_BYTES,
            )
        finally:
            trickle_release.set()
            cdn_srv.shutdown()
            cdn_srv.server_close()
            seerr_srv.shutdown()
            seerr_srv.server_close()
            rogue_srv.shutdown()
            rogue_srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
