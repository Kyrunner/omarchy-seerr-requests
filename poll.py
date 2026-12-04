#!/usr/bin/env python3
"""Poll Seerr for requests awaiting approval; emit one JSON line.

Invoked only by backend.sh, which supplies credentials through the environment
so the API key never lands in a process argument list (visible in `ps` to every
user on the box).

Two tiers, because the badge and the list have very different costs:

  /api/v1/request/count   tiny, always polled, and it is the whole badge
  /api/v1/request?...     fetched only when something is actually pending

A request object carries media.tmdbId but no title, so each pending item needs a
follow-up detail call. That is one extra call per *pending* item, not per request
in the database, and resolved titles are cached by tmdbId -- a request sitting
pending all day is resolved once rather than once per poll.

Two addresses. `url` is the LAN endpoint and is always tried first; `public_url`
is reached only when the LAN one fails, so the widget keeps working away from
home without sending an all-day poll across the public edge while at home. The
approve/decline actions live here too, so they take the same road as the poll.
"""

import hashlib
import html
import http.client
import io
import ipaddress
import json
import math
import os
import re
import select
import signal
import socket
import ssl
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

URL = os.environ.get("SEERR_URL", "").rstrip("/")
PUBLIC_URL = os.environ.get("SEERR_PUBLIC_URL", "").rstrip("/")
API_KEY = os.environ.get("SEERR_API_KEY", "")
WEB_BASE = os.environ.get("SEERR_WEB_BASE", URL).rstrip("/")
NOTIFY = os.environ.get("SEERR_NOTIFY") == "1"

STATE_DIR = os.path.join(
    os.environ.get("XDG_STATE_HOME") or os.path.expanduser("~/.local/state"),
    "omarchy-seerr",
)
SEEN_FILE = os.path.join(STATE_DIR, "seen.json")
TITLES_FILE = os.path.join(STATE_DIR, "titles.json")
ENDPOINT_FILE = os.path.join(STATE_DIR, "endpoint.json")

# Long enough that moving around the house does not thrash the choice, short
# enough that coming home restores the LAN path without intervention.
PUBLIC_STICKY_SEC = 600
LAN_TIMEOUT = 2.5
PUBLIC_TIMEOUT = 10

# Enough to cover any queue a person would still call a queue. Beyond this the
# count is still exact -- only the rendered list is capped, and `truncated` says so.
MAX_ITEMS = 50
POSTER_BASE = "https://image.tmdb.org/t/p/w185"

# Whole-operation wall-clock budgets (monotonic seconds) and notification bounds.
# Keeps a slow, stalled, or hostile server (or a wedged notification daemon)
# from occupying the single poll or action worker across refresh intervals.
POLL_DEADLINE_SEC = 14.0
ACTION_DEADLINE_SEC = 12.0
NOTIFY_TIMEOUT = 5.0
MAX_NOTIFICATIONS = 5

# A reply is read up to this many bytes and no further. The largest real one is a
# page of MAX_ITEMS requests, a few hundred KB; anything past this is not Seerr.
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_STATE_BYTES = 1 * 1024 * 1024
MAX_TITLES_CACHE = 500

# Bounds for strings emitted to QML and notify-send.
MAX_TITLE_LEN = 200
MAX_REQUESTER_LEN = 100
MAX_SEASONS_LEN = 80
MAX_SEASONS_SCAN = 1000
MAX_YEAR_LEN = 10
MAX_CREATED_AT_LEN = 40
MAX_NOTIFY_BODY_LEN = 300

_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]+")
_POSTER_PATH_RE = re.compile(r"/[A-Za-z0-9_.-]{1,128}")
_POSTER_URL_RE = re.compile(r"^https://image\.tmdb\.org/t/p/w185/[A-Za-z0-9_.-]{1,128}$")
_ORIGIN_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_REQUEST_HASH_RE = re.compile(r"^[0-9a-f]{32}$")

# Seerr Permission bitflags (server/lib/permissions.ts) used to identify
# requesters allowed to modify request server/profile/rootFolder via PUT.
_PERM_ADMIN = 2
_PERM_MANAGE_REQUESTS = 16
_PERM_REQUEST_ADVANCED = 8192


def die(msg):
    _disarm_alarm()
    print(json.dumps({"ok": False, "error": msg, "pending": 0, "requests": []}))
    sys.exit(1)


class AuthError(Exception):
    """Bad credentials. Deliberately never triggers endpoint failover: retrying a
    wrong key against a public edge is how you get banned by your own rate
    limiter."""


class EndpointRefused(Exception):
    """The endpoint is not one the key may be sent to, or its reply is not one we
    will parse. The message is what the widget shows."""


class PollTimeout(Exception):
    """The whole-operation deadline expired before completion."""


_deadline = None


def _on_alarm(_signum, _frame):
    raise PollTimeout("poll timed out")


def _disarm_alarm():
    if threading.current_thread() is threading.main_thread() and hasattr(signal, "setitimer"):
        try:
            signal.setitimer(signal.ITIMER_REAL, 0)
        except (OSError, ValueError):
            pass


def _start_deadline(seconds=None):
    """Start (or reset) the monotonic whole-operation deadline and OS SIGALRM."""
    global _deadline
    limit = POLL_DEADLINE_SEC if seconds is None else seconds
    if limit is None:
        _deadline = None
        _disarm_alarm()
        return
    _deadline = time.monotonic() + limit
    if (
        threading.current_thread() is threading.main_thread()
        and hasattr(signal, "setitimer")
        and hasattr(signal, "SIGALRM")
    ):
        signal.signal(signal.SIGALRM, _on_alarm)
        signal.setitimer(signal.ITIMER_REAL, max(0.01, float(limit)))


def _remaining():
    """Seconds left before the active deadline, or None if no deadline is set."""
    if _deadline is None:
        return None
    return _deadline - time.monotonic()


def _effective_timeout(timeout):
    """Clamp a per-call socket timeout to the remaining whole-operation budget."""
    rem = _remaining()
    if rem is None:
        return timeout
    if rem <= 0:
        raise PollTimeout("poll timed out")
    return rem if timeout is None else min(timeout, rem)


def _compute_req_deadline(timeout):
    """Return a single monotonic deadline bounded by both per-call timeout and _deadline."""
    now = time.monotonic()
    call_dl = None if timeout is None else (now + timeout)
    if _deadline is None:
        return call_dl
    if _deadline <= now:
        raise PollTimeout("poll timed out")
    return _deadline if call_dl is None else min(_deadline, call_dl)


def _raise_deadline_timeout():
    rem_global = _remaining()
    if rem_global is not None and rem_global <= 0:
        raise PollTimeout("poll timed out")
    raise socket.timeout("timed out")


def _step_remaining(req_deadline):
    """Remaining seconds for an individual I/O step against req_deadline and _deadline."""
    now = time.monotonic()
    if _deadline is not None and _deadline <= now:
        raise PollTimeout("poll timed out")
    if req_deadline is None:
        return None
    rem = req_deadline - now
    if rem <= 0:
        _raise_deadline_timeout()
    return rem


# Plain HTTP is permitted only for loopback (127.0.0.0/8 and ::1/128). Private
# LAN ranges (RFC 1918, link-local, CGNAT, IPv6 ULA) are intentionally excluded:
# an unattended poll or LAN re-probe on another network could otherwise send the
# reusable API key in cleartext to a different device sharing that private IP.
_LOOPBACK_NETS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
)

_HTTP_LOOPBACK_MSG = "url must be https unless it is a loopback address"


def _is_loopback_ip(addr):
    """True when addr is a loopback IP address (127.0.0.0/8 or ::1)."""
    try:
        ip = ipaddress.ip_address(addr.split("%", 1)[0]) if isinstance(addr, str) else addr
    except ValueError:
        return False
    if getattr(ip, "ipv4_mapped", None) is not None:
        ip = ip.ipv4_mapped
    return any(ip.version == net.version and ip in net for net in _LOOPBACK_NETS)


def _is_literal_ip(host):
    if not isinstance(host, str) or not host:
        return False
    h = host.strip("[]").split("%", 1)[0]
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def _resolve_with_deadline(host, port, deadline):
    """Resolve (host, port) without exceeding a monotonic deadline.

    Literal IPs use the synchronous AI_NUMERICHOST fast-path; hostnames resolve
    in a daemon thread joined with the remaining budget so a hung resolver
    cannot stretch past the deadline.
    """
    rem = _step_remaining(deadline)
    if _is_literal_ip(host):
        return socket.getaddrinfo(
            host, port, 0, socket.SOCK_STREAM, 0, socket.AI_NUMERICHOST
        )

    box = []
    err = []

    def _worker():
        try:
            box.append(socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM))
        except BaseException as exc:
            err.append(exc)

    t = threading.Thread(target=_worker, daemon=True)
    t.start()
    t.join(timeout=rem)
    if t.is_alive():
        _raise_deadline_timeout()
    if err:
        raise err[0]
    return box[0] if box else []


class _DeadlineRawIO(io.RawIOBase):
    """RawIOBase wrapper clamping every socket read to a single monotonic deadline."""

    def __init__(self, raw, sock, deadline):
        self._raw = raw
        self._sock = sock
        self._deadline = deadline

    def readable(self):
        return True

    def fileno(self):
        return self._raw.fileno()

    def readinto(self, b):
        rem = _step_remaining(self._deadline)
        if rem is not None:
            self._sock.settimeout(rem)
        try:
            return self._raw.readinto(b)
        except (socket.timeout, TimeoutError):
            _raise_deadline_timeout()

    def close(self):
        try:
            self._raw.close()
        finally:
            super().close()


class _DeadlineSocket:
    """Socket proxy enforcing one monotonic deadline across sends, headers, and body."""

    def __init__(self, sock, deadline):
        self._sock = sock
        self._deadline = deadline

    def sendall(self, data, flags=0):
        view = memoryview(data).cast("B")
        sent = 0
        total = len(view)
        while sent < total:
            rem = _step_remaining(self._deadline)
            if rem is not None:
                self._sock.settimeout(rem)
            try:
                n = self._sock.send(view[sent:], flags) if flags else self._sock.send(view[sent:])
            except (socket.timeout, TimeoutError):
                _raise_deadline_timeout()
            if n <= 0:
                raise OSError("socket connection broken")
            sent += n

    def makefile(self, mode="rb", buffering=None, *args, **kwargs):
        raw = self._sock.makefile("rb", buffering=0)
        wrapped = _DeadlineRawIO(raw, self._sock, self._deadline)
        if buffering == 0:
            return wrapped
        bufsize = io.DEFAULT_BUFFER_SIZE if (buffering is None or buffering < 0) else buffering
        return io.BufferedReader(wrapped, buffer_size=bufsize)

    def close(self):
        return self._sock.close()

    def __getattr__(self, name):
        return getattr(self._sock, name)


def _connect_sock(infos, req_deadline, source_address, loopback_only=False):
    last_err = None
    for af, socktype, proto, _canonname, sockaddr in infos:
        sock = None
        try:
            rem = _step_remaining(req_deadline)
            sock = socket.socket(af, socktype, proto)
            if rem is not None:
                sock.settimeout(rem)
            if source_address:
                sock.bind(source_address)
            sock.connect(sockaddr)
            if loopback_only and not _is_loopback_ip(sock.getpeername()[0]):
                raise EndpointRefused(_HTTP_LOOPBACK_MSG)
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            return sock
        except (EndpointRefused, PollTimeout):
            if sock is not None:
                sock.close()
            raise
        except (socket.timeout, TimeoutError) as e:
            last_err = e
            if sock is not None:
                sock.close()
            rem_global = _remaining()
            if rem_global is not None and rem_global <= 0:
                raise PollTimeout("poll timed out")
            if req_deadline is not None and req_deadline <= time.monotonic():
                raise
        except OSError as e:
            last_err = e
            if sock is not None:
                sock.close()
    if last_err is not None:
        raise last_err
    if loopback_only:
        raise EndpointRefused(_HTTP_LOOPBACK_MSG)
    raise OSError("could not connect")


class _LoopbackHTTPConnection(http.client.HTTPConnection):
    """Plain HTTP connection restricted strictly to loopback IP addresses.

    Resolves the host once within the active deadline, requires every returned
    IP to be loopback, connects directly to that verified sockaddr (eliminating
    DNS-rebinding TOCTOU), checks getpeername() before returning, and wraps the
    socket so sends, response headers, and response bodies all share one
    monotonic deadline.
    """

    def connect(self):
        if self._tunnel_host:
            raise EndpointRefused("http proxy tunnel is not allowed")
        base_tmo = None if self.timeout is socket._GLOBAL_DEFAULT_TIMEOUT else self.timeout
        req_deadline = _compute_req_deadline(base_tmo)
        infos = _resolve_with_deadline(self.host, self.port, req_deadline)
        if not infos or not all(_is_loopback_ip(info[4][0]) for info in infos):
            raise EndpointRefused(_HTTP_LOOPBACK_MSG)
        sock = _connect_sock(infos, req_deadline, self.source_address, loopback_only=True)
        self.sock = _DeadlineSocket(sock, req_deadline)


class _LoopbackHTTPHandler(urllib.request.HTTPHandler):
    """Enforce the loopback-only boundary and no-proxy rule on plain HTTP."""

    def http_open(self, req):
        if req.has_proxy() or getattr(req, "_tunnel_host", None):
            raise EndpointRefused("http cannot use a proxy")
        return self.do_open(_LoopbackHTTPConnection, req)


_TLS_CACHE = (None, None)


def _tls_context():
    """Verified TLS 1.2+ context using the system trust store (or SSL_CERT_FILE/DIR)."""
    global _TLS_CACHE
    key = (os.environ.get("SSL_CERT_FILE"), os.environ.get("SSL_CERT_DIR"))
    if _TLS_CACHE[0] != key or _TLS_CACHE[1] is None:
        ctx = ssl.create_default_context()
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        _TLS_CACHE = (key, ctx)
    return _TLS_CACHE[1]


class _DeadlineHTTPSConnection(http.client.HTTPSConnection):
    """Verified HTTPS connection enforcing one monotonic deadline across DNS,
    TCP connect, TLS handshake, request send, response headers, and body reads."""

    def connect(self):
        if self._tunnel_host:
            raise EndpointRefused("https proxy tunnel is not allowed")
        base_tmo = None if self.timeout is socket._GLOBAL_DEFAULT_TIMEOUT else self.timeout
        req_deadline = _compute_req_deadline(base_tmo)
        infos = _resolve_with_deadline(self.host, self.port, req_deadline)
        if not infos:
            raise OSError("could not resolve host")
        sock = _connect_sock(infos, req_deadline, self.source_address, loopback_only=False)
        tls_sock = None
        try:
            tls_sock = self._context.wrap_socket(
                sock, server_hostname=self.host, do_handshake_on_connect=False
            )
            tls_sock.setblocking(False)
            while True:
                rem = _step_remaining(req_deadline)
                try:
                    tls_sock.do_handshake()
                    break
                except ssl.SSLWantReadError:
                    r, _, _ = select.select([tls_sock], [], [], rem)
                    if not r:
                        _raise_deadline_timeout()
                except ssl.SSLWantWriteError:
                    _, w, _ = select.select([], [tls_sock], [], rem)
                    if not w:
                        _raise_deadline_timeout()
            rem = _step_remaining(req_deadline)
            tls_sock.settimeout(rem)
        except Exception:
            if tls_sock is not None:
                try:
                    tls_sock.close()
                except OSError:
                    pass
            else:
                try:
                    sock.close()
                except OSError:
                    pass
            raise
        self.sock = _DeadlineSocket(tls_sock, req_deadline)


class _VerifiedHTTPSHandler(urllib.request.HTTPSHandler):
    """Enforce verified TLS (CA chain + hostname check) and no-proxy on HTTPS."""

    def https_open(self, req):
        if req.has_proxy() or getattr(req, "_tunnel_host", None):
            raise EndpointRefused("https cannot use a proxy")
        return self.do_open(
            _DeadlineHTTPSConnection, req, context=_tls_context()
        )


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """urllib copies request headers onto a redirected request, so following a 3xx
    would replay X-Api-Key to wherever Location points. Returning None makes the
    redirect surface as an HTTPError instead."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    _LoopbackHTTPHandler,
    _VerifiedHTTPSHandler,
    _NoRedirects,
)


def _has_ctrl_or_space(s):
    return any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in s)


def _validate_url(which, base):
    if not isinstance(base, str) or not base or _has_ctrl_or_space(base):
        raise EndpointRefused(
            "public_url must be https" if which == "public" else _HTTP_LOOPBACK_MSG
        )
    try:
        parts = urllib.parse.urlsplit(base)
        port = parts.port
    except ValueError:
        raise EndpointRefused("invalid url")
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise EndpointRefused(
            "public_url must be https" if which == "public" else _HTTP_LOOPBACK_MSG
        )
    if parts.username is not None or parts.password is not None:
        raise EndpointRefused("url must not contain credentials")
    if parts.query or parts.fragment:
        raise EndpointRefused("url must not contain query or fragment")
    if port is not None and not (1 <= port <= 65535):
        raise EndpointRefused("invalid url")
    if which == "public" and parts.scheme != "https":
        raise EndpointRefused("public_url must be https")
    if parts.scheme == "http":
        try:
            ip = ipaddress.ip_address(parts.hostname.split("%", 1)[0])
        except ValueError:
            ip = None
        if ip is not None and not _is_loopback_ip(ip):
            raise EndpointRefused(_HTTP_LOOPBACK_MSG)


def _validate_web_base(base):
    """Return base if it is a safe https:// or loopback http:// browser URL, else ''."""
    if not isinstance(base, str):
        return ""
    s = base.strip().rstrip("/")
    if not s or _has_ctrl_or_space(s):
        return ""
    try:
        parts = urllib.parse.urlsplit(s)
        port = parts.port
    except ValueError:
        return ""
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return ""
    if parts.username is not None or parts.password is not None:
        return ""
    if parts.query or parts.fragment:
        return ""
    if port is not None and not (1 <= port <= 65535):
        return ""
    if parts.scheme == "http":
        host = parts.hostname.lower()
        if host != "localhost" and not _is_loopback_ip(host):
            return ""
    return s


def _sanitize_text(val, max_len):
    if not isinstance(val, str):
        return ""
    cleaned = _CTRL_RE.sub(" ", val).strip()
    return cleaned[:max_len]


def _safe_poster_url(poster_path):
    if not isinstance(poster_path, str):
        return ""
    if ".." in poster_path or not _POSTER_PATH_RE.fullmatch(poster_path):
        return ""
    return POSTER_BASE + poster_path


def _validate_poster_url(url):
    if not isinstance(url, str) or ".." in url:
        return ""
    return url if _POSTER_URL_RE.fullmatch(url) else ""


def _read_bounded(resp, timeout):
    """Read up to MAX_RESPONSE_BYTES within the remaining operation deadline.

    Uses read1() so each iteration performs at most one socket recv() and
    re-clamps the socket timeout against the monotonic deadline, preventing a
    trickle/slowloris server from stretching one response past the budget.
    """
    read_fn = getattr(resp, "read1", resp.read)
    raw_fp = getattr(resp, "fp", None)
    sock = getattr(getattr(raw_fp, "raw", None), "_sock", None)
    chunks = []
    total = 0
    while True:
        eff = _effective_timeout(timeout)
        if sock is not None:
            try:
                sock.settimeout(eff)
            except OSError:
                pass
        try:
            chunk = read_fn(min(65536, MAX_RESPONSE_BYTES + 1 - total))
        except (socket.timeout, TimeoutError):
            rem = _remaining()
            if rem is not None and rem <= 0:
                raise PollTimeout("poll timed out")
            raise
        if not chunk:
            break
        total += len(chunk)
        if total > MAX_RESPONSE_BYTES:
            raise EndpointRefused("response too large")
        chunks.append(chunk)
    return b"".join(chunks)


def _call(which, base, path, method, timeout):
    # Validate the configured base URL before appending API path/query: all
    # unattended non-loopback requests require verified HTTPS, plain HTTP is
    # allowed only for loopback, and userinfo/query/fragment/control chars on
    # the configured base are refused before X-Api-Key is ever sent.
    _validate_url(which, base)
    url = base + path
    eff = _effective_timeout(timeout)
    req = urllib.request.Request(
        url,
        method=method,
        headers={"X-Api-Key": API_KEY, "Accept": "application/json"},
    )
    try:
        with _OPENER.open(req, timeout=eff) as r:
            if r.geturl() != url:
                raise EndpointRefused("redirected")
            if not (200 <= r.status < 300):
                raise EndpointRefused("http %d" % r.status)
            cl = r.headers.get("Content-Length") if getattr(r, "headers", None) is not None else None
            if cl is not None:
                try:
                    if int(cl.strip()) > MAX_RESPONSE_BYTES:
                        raise EndpointRefused("response too large")
                except ValueError:
                    pass
            raw_bytes = _read_bounded(r, eff)
            try:
                raw = raw_bytes.decode("utf-8")
                return json.loads(raw) if raw.strip() else {}
            except (UnicodeDecodeError, json.JSONDecodeError):
                raise EndpointRefused("invalid response")
    except urllib.error.HTTPError as e:
        try:
            if e.code in (401, 403):
                raise AuthError("auth failed")
            raise
        finally:
            try:
                e.close()
            except Exception:
                pass
    except (socket.timeout, TimeoutError):
        rem = _remaining()
        if rem is not None and rem <= 0:
            raise PollTimeout("poll timed out")
        raise
    except urllib.error.URLError as e:
        rem = _remaining()
        if rem is not None and rem <= 0 and isinstance(e.reason, (socket.timeout, TimeoutError)):
            raise PollTimeout("poll timed out")
        raise


# Once an endpoint has answered in this process, every later call uses it
# directly. A poll is one count call plus a detail call per pending item, and
# the LAN timeout should be paid at most once per poll, not once per item.
_chosen = None
_LAST_ENDPOINT = None
_LAST_ORIGIN_ID = None


def _canonical_origin(base):
    """Canonicalize a configured base URL into an origin + base-path string."""
    if not isinstance(base, str) or not base.strip():
        return ""
    try:
        parts = urllib.parse.urlsplit(base.strip().rstrip("/"))
        port = parts.port
    except ValueError:
        return ""
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return ""
    scheme = parts.scheme.lower()
    host = parts.hostname.lower()
    if port is None:
        port = 443 if scheme == "https" else 80
    if ":" in host:
        host = "[%s]" % host
    path = parts.path.rstrip("/")
    return "%s://%s:%d%s" % (scheme, host, port, path)


def _origin_id(base):
    """Opaque 32-hex SHA-256 digest of a configured endpoint's canonical origin."""
    canon = _canonical_origin(base)
    if not canon:
        return ""
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()[:32]


def _configured_endpoint(which):
    if which == "lan":
        return ("lan", URL, LAN_TIMEOUT) if URL else None
    if which == "public":
        return ("public", PUBLIC_URL, PUBLIC_TIMEOUT) if PUBLIC_URL else None
    return None


def _sticky_public_valid(state, now=None, expected_origin_id=None):
    if not isinstance(state, dict) or state.get("which") != "public":
        return False
    if expected_origin_id:
        saved_origin = state.get("origin_id")
        if saved_origin is not None and saved_origin != expected_origin_id:
            return False
    raw_since = state.get("since")
    if isinstance(raw_since, bool) or not isinstance(raw_since, (int, float)):
        return False
    since = float(raw_since)
    if not math.isfinite(since):
        return False
    cur = time.time() if now is None else now
    age = cur - since
    return 0 <= age < PUBLIC_STICKY_SEC


def api(path, method="GET", endpoint=None, origin_id=None):
    """Call Seerr with a single bounded iterative pass over unique endpoints.

    Read-only GET calls try [public, lan] when a valid sticky-public state
    exists, otherwise [lan, public]. Each unique endpoint is attempted at most
    once per call, so an unwritable endpoint.json can never cause recursion.

    State-changing methods (such as POST) require both an explicit endpoint
    ("lan" or "public") and a matching 32-hex origin_id, never choose a
    destination from current configuration or cached endpoint.json state, and
    never fail over or retry against another configured origin.
    """
    global _chosen, _LAST_ENDPOINT, _LAST_ORIGIN_ID
    method_upper = method.upper() if isinstance(method, str) else ""

    if method_upper != "GET" or endpoint is not None or origin_id is not None:
        if endpoint is None and origin_id is None:
            raise EndpointRefused("missing endpoint origin")
        if endpoint not in ("lan", "public"):
            raise EndpointRefused("invalid endpoint")
        if method_upper != "GET" or origin_id is not None:
            if origin_id is None:
                raise EndpointRefused("missing endpoint origin")
            if not isinstance(origin_id, str) or not _ORIGIN_ID_RE.fullmatch(origin_id):
                raise EndpointRefused("invalid origin")
        cand = _configured_endpoint(endpoint)
        if cand is None:
            raise EndpointRefused("endpoint not configured")
        which, base, tmo = cand
        actual_origin = _origin_id(base)
        if origin_id is not None and (not actual_origin or actual_origin != origin_id):
            raise EndpointRefused("endpoint changed")
        result = _call(which, base, path, method, tmo)
        _chosen = (which, base, tmo)
        _LAST_ENDPOINT = which
        _LAST_ORIGIN_ID = actual_origin
        return result

    if _chosen:
        _LAST_ENDPOINT = _chosen[0]
        _LAST_ORIGIN_ID = _origin_id(_chosen[1])
        return _call(_chosen[0], _chosen[1], path, method, _chosen[2])

    state = load_json(ENDPOINT_FILE, {})
    if not isinstance(state, dict):
        state = {}
    pub_origin = _origin_id(PUBLIC_URL) if PUBLIC_URL else ""
    sticky_public = bool(PUBLIC_URL) and _sticky_public_valid(
        state, expected_origin_id=pub_origin or None
    )

    candidates = []
    if sticky_public:
        candidates.append(("public", PUBLIC_URL, PUBLIC_TIMEOUT))
        if URL and URL != PUBLIC_URL:
            candidates.append(("lan", URL, LAN_TIMEOUT))
    else:
        if URL:
            candidates.append(("lan", URL, LAN_TIMEOUT))
        if PUBLIC_URL and PUBLIC_URL != URL:
            candidates.append(("public", PUBLIC_URL, PUBLIC_TIMEOUT))

    if not candidates:
        raise RuntimeError("no endpoint configured")

    last = None
    for which, base, tmo in candidates:
        try:
            result = _call(which, base, path, method, tmo)
            _chosen = (which, base, tmo)
            _LAST_ENDPOINT = which
            _LAST_ORIGIN_ID = _origin_id(base)
            if (
                which != state.get("which")
                or which == "public"
                or state.get("origin_id") != _LAST_ORIGIN_ID
            ):
                save_json(
                    ENDPOINT_FILE,
                    {"which": which, "since": time.time(), "origin_id": _LAST_ORIGIN_ID},
                )
            return result
        except (AuthError, PollTimeout, EndpointRefused):
            raise      # policy, auth, or deadline failure; do not fail over
        except Exception as e:
            last = e

    if sticky_public:
        save_json(ENDPOINT_FILE, {})

    raise last or RuntimeError("no endpoint configured")


def current_endpoint():
    if _LAST_ENDPOINT:
        return _LAST_ENDPOINT
    if _chosen:
        return _chosen[0]
    state = load_json(ENDPOINT_FILE, {})
    if isinstance(state, dict) and state.get("which") in ("lan", "public"):
        return state["which"]
    return "lan"


def current_origin_id():
    if _LAST_ORIGIN_ID:
        return _LAST_ORIGIN_ID
    if _chosen:
        return _origin_id(_chosen[1])
    cand = _configured_endpoint(current_endpoint())
    return _origin_id(cand[1]) if cand else ""


def api_or_die(path):
    """Only the calls the whole poll depends on go through here."""
    try:
        return api(path)
    except AuthError:
        die("auth failed")
    except PollTimeout:
        die("poll timed out")
    except EndpointRefused as e:
        die(str(e))
    except urllib.error.HTTPError as e:
        die("http %d" % e.code)
    except urllib.error.URLError as e:
        if isinstance(e.reason, ssl.SSLError):
            die("tls verify failed")
        die("unreachable")
    except ssl.SSLError:
        die("tls verify failed")
    except Exception:
        die("unreachable")


def _open_dir_at(parent_fd, name, create):
    """Open one path component relative to its parent's descriptor.

    O_NOFOLLOW makes a symlink at this component an error rather than a
    redirect; creating with mkdir(dir_fd=...) means a missing component is made
    inside the directory we already hold, not wherever the path now points.
    """
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        return os.open(name, flags, dir_fd=parent_fd)
    except FileNotFoundError:
        if not create:
            raise
        try:
            os.mkdir(name, 0o700, dir_fd=parent_fd)
        except FileExistsError:
            pass  # raced with another run of ourselves; the open below re-checks it
        return os.open(name, flags, dir_fd=parent_fd)


def _check_ancestor(fd):
    """A directory above the state directory must be one nobody else can swap
    our path out of: owned by root or by us, and not writable by others --
    unless it is root-owned and sticky (/tmp), where others may add entries
    but cannot rename or remove ours.
    """
    st = os.fstat(fd)
    if st.st_uid not in (0, os.getuid()):
        raise PermissionError("a directory above the state directory is not ours")
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        if not (st.st_uid == 0 and st.st_mode & stat.S_ISVTX):
            raise PermissionError("a directory above the state directory is writable by others")


def _state_dir_fd(create=True):
    """A descriptor for the state directory, or an exception.

    The directory is reached by walking its absolute path one component at a
    time from "/", each opened O_NOFOLLOW relative to the descriptor of the one
    before and owner-checked before the walk continues. No component is ever
    looked up by path, so a symlink swapped in anywhere along it -- including
    ~/.local/state itself -- is refused instead of followed, and nothing can be
    renamed out from under a directory we have already checked.

    Every state read and write then goes through the returned descriptor, so
    the state directory cannot be swapped between this check and its use.
    """
    path = os.path.abspath(STATE_DIR)
    parts = [p for p in path.split(os.sep) if p]
    if not parts:
        raise PermissionError("state directory cannot be /")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        _check_ancestor(fd)
        for i, name in enumerate(parts):
            if name in (".", ".."):
                raise PermissionError("state path is not normalised")
            last = i == len(parts) - 1
            nfd = _open_dir_at(fd, name, create=create)
            os.close(fd)
            fd = nfd
            if not last:
                _check_ancestor(fd)
        st = os.fstat(fd)
        if st.st_uid != os.getuid():
            raise PermissionError("state directory is not ours")
        if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            # Anyone who can write here can plant the file we are about to open.
            raise PermissionError("state directory is writable by others")
    except Exception:
        os.close(fd)
        raise
    return fd


def load_json(path, default):
    dfd = None
    fd = None
    try:
        dfd = _state_dir_fd(create=False)
        flags = os.O_RDONLY | os.O_NOFOLLOW
        if hasattr(os, "O_NONBLOCK"):
            flags |= os.O_NONBLOCK
        fd = os.open(os.path.basename(path), flags, dir_fd=dfd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return default
        if st.st_uid != os.getuid():
            return default
        if st.st_size > MAX_STATE_BYTES:
            return default
        f = os.fdopen(fd, "r", encoding="utf-8")
        fd = None
        with f:
            raw = f.read(MAX_STATE_BYTES + 1)
            if len(raw.encode("utf-8")) > MAX_STATE_BYTES:
                return default
            return json.loads(raw)
    except Exception:
        return default
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if dfd is not None:
            os.close(dfd)


def save_json(path, data):
    """Write via a temp file so a crash mid-write cannot leave unparseable state
    that would re-notify the whole queue on the next run.

    The temp name is random and created with O_EXCL, so a file already sitting
    at that name is a failure rather than something to write through; O_NOFOLLOW
    means a symlink there is never followed. Returns True on success, False
    otherwise.
    """
    name = os.path.basename(path)
    dfd = None
    tmp = None
    try:
        dfd = _state_dir_fd(create=True)
        tmp = ".%s.%s.tmp" % (name, os.urandom(8).hex())
        fd = os.open(
            tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dfd
        )
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
        tmp = None
        return True
    except Exception:
        return False  # state is a convenience; losing it must never break the poll
    finally:
        if dfd is not None:
            if tmp is not None:
                try:
                    os.unlink(tmp, dir_fd=dfd)
                except OSError:
                    pass
            os.close(dfd)


def _load_titles_cache():
    raw = load_json(TITLES_FILE, {})
    if not isinstance(raw, dict):
        return {}
    clean = {}
    for k, v in raw.items():
        if not isinstance(k, str) or not isinstance(v, dict):
            continue
        title = _sanitize_text(v.get("title"), MAX_TITLE_LEN)
        if not title:
            continue
        clean[k] = {
            "title": title,
            "year": _sanitize_text(v.get("year"), MAX_YEAR_LEN),
            "poster": _validate_poster_url(v.get("poster")),
            "resolved": bool(v.get("resolved", True)),
        }
        if len(clean) >= MAX_TITLES_CACHE:
            break
    return clean


def resolve_title(media_type, tmdb_id, titles):
    """Title/year/poster for one item, from cache when possible.

    Cached entries are treated as permanent and bounded at MAX_TITLES_CACHE:
    a film's title, year and poster path do not change, and a stale poster is a
    far smaller cost than a detail call per pending item per minute.
    """
    key = "%s:%s" % (media_type, tmdb_id)
    cached = titles.get(key)
    if isinstance(cached, dict) and isinstance(cached.get("title"), str) and cached["title"]:
        return {
            "title": _sanitize_text(cached["title"], MAX_TITLE_LEN) or ("TMDB %s" % tmdb_id),
            "year": _sanitize_text(cached.get("year"), MAX_YEAR_LEN),
            "poster": _validate_poster_url(cached.get("poster")),
            "resolved": bool(cached.get("resolved", True)),
        }

    rem = _remaining()
    if rem is not None and rem <= 0:
        _disarm_alarm()
        return {"title": "TMDB %s" % tmdb_id, "year": "", "poster": "", "resolved": False}

    kind = "tv" if media_type == "tv" else "movie"
    try:
        d = api("/api/v1/%s/%d" % (kind, tmdb_id))
    except Exception:
        # A detail lookup that fails or hits the poll deadline must not sink the
        # whole poll -- the request still needs approving, and the id is enough
        # to act on.
        rem_after = _remaining()
        if rem_after is not None and rem_after <= 0.05:
            _disarm_alarm()
        return {"title": "TMDB %s" % tmdb_id, "year": "", "poster": "", "resolved": False}
    if not isinstance(d, dict):
        return {"title": "TMDB %s" % tmdb_id, "year": "", "poster": "", "resolved": False}

    date = d.get("releaseDate") or d.get("firstAirDate") or ""
    raw_title = d.get("title") or d.get("name") or ""
    title = _sanitize_text(raw_title, MAX_TITLE_LEN) or ("TMDB %s" % tmdb_id)
    year = _sanitize_text(str(date)[:4] if isinstance(date, str) else "", MAX_YEAR_LEN)
    poster = _safe_poster_url(d.get("posterPath"))
    entry = {
        "title": title,
        "year": year,
        "poster": poster,
        "resolved": True,
    }
    if key not in titles:
        while len(titles) >= MAX_TITLES_CACHE:
            titles.pop(next(iter(titles)))
    titles[key] = entry
    return entry


def canonical_seasons(seasons):
    """Canonical representation of all requested seasons (never truncated at MAX_ITEMS)."""
    if seasons is None:
        return {"kind": "none", "numbers": [], "raw_count": 0, "malformed": False}
    if not isinstance(seasons, list):
        return {"kind": "other", "numbers": [], "raw_count": 0, "malformed": True}
    nums = set()
    malformed = len(seasons) > MAX_SEASONS_SCAN
    for s in seasons[:MAX_SEASONS_SCAN]:
        if isinstance(s, dict):
            n = s.get("seasonNumber")
            if isinstance(n, int) and not isinstance(n, bool) and n >= 0:
                nums.add(n)
                continue
        malformed = True
    return {
        "kind": "list",
        "numbers": sorted(nums),
        "raw_count": len(seasons),
        "malformed": malformed,
    }


def format_season_label(seasons):
    """Format canonical seasons and return (label, completely_represented)."""
    info = canonical_seasons(seasons)
    nums = info["numbers"]
    if not nums:
        return "", not info["malformed"]
    parts = []
    start = end = nums[0]
    for n in nums[1:]:
        if n == end + 1:
            end = n
        else:
            if end - start >= 2:
                parts.append("S%d-S%d" % (start, end))
            elif end > start:
                parts.append("S%d, S%d" % (start, end))
            else:
                parts.append("S%d" % start)
            start = end = n
    if end - start >= 2:
        parts.append("S%d-S%d" % (start, end))
    elif end > start:
        parts.append("S%d, S%d" % (start, end))
    else:
        parts.append("S%d" % start)
    formatted = _CTRL_RE.sub(" ", ", ".join(parts)).strip()
    fits = len(formatted) <= MAX_SEASONS_LEN
    if not fits:
        label = (formatted[: MAX_SEASONS_LEN - 1].rstrip(", ") + "…") if MAX_SEASONS_LEN > 1 else formatted[:1]
    else:
        label = formatted
    return label, (fits and not info["malformed"])


def season_label(seasons):
    """[{seasonNumber:2},{seasonNumber:3}] -> 'S2, S3'; runs >=3 collapse to S1-S3."""
    return format_season_label(seasons)[0]


def request_fingerprint(r):
    """32-hex SHA-256 digest of request scope and identity shown to the approver."""
    if not isinstance(r, dict):
        r = {}
    media = r.get("media") if isinstance(r.get("media"), dict) else {}
    by = r.get("requestedBy") if isinstance(r.get("requestedBy"), dict) else {}
    raw_type = media.get("mediaType") or r.get("type") or "movie"
    media_type = "tv" if raw_type == "tv" else "movie"
    tmdb_raw = media.get("tmdbId")
    tmdb_id = tmdb_raw if (isinstance(tmdb_raw, int) and not isinstance(tmdb_raw, bool)) else None
    req_id = r.get("id")
    req_status = r.get("status")
    by_id = by.get("id")
    by_name = by.get("displayName") or by.get("username") or ""
    payload = {
        "id": req_id if (isinstance(req_id, int) and not isinstance(req_id, bool)) else None,
        "status": req_status if (isinstance(req_status, int) and not isinstance(req_status, bool)) else None,
        "type": media_type,
        "tmdb_id": tmdb_id,
        "is4k": bool(r.get("is4k", False)),
        "seasons": canonical_seasons(r.get("seasons")),
        "requested_by_id": by_id if (isinstance(by_id, int) and not isinstance(by_id, bool)) else None,
        "requested_by_name": by_name if isinstance(by_name, str) else "",
        "updated_at": r.get("updatedAt") if isinstance(r.get("updatedAt"), str) else "",
        "profile_id": r.get("profileId"),
        "server_id": r.get("serverId"),
        "root_folder": r.get("rootFolder") if isinstance(r.get("rootFolder"), str) else "",
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:32]


def _approval_block_reason(r):
    """Return a refusal reason when a pending request may be mutated via Seerr PUT.

    Seerr's POST /api/v1/request/<id>/approve has no conditional/If-Match check.
    Leave TV requests (whose seasons can be edited before approval), non-movie/
    unusual-season requests, and movie requests from REQUEST_ADVANCED users to
    Seerr's native web review flow.
    """
    if not isinstance(r, dict):
        return "request must be approved in Seerr"
    media = r.get("media") if isinstance(r.get("media"), dict) else {}
    req_type = r.get("type")
    media_type = media.get("mediaType")
    if req_type == "tv" or media_type == "tv":
        return "tv requests must be approved in Seerr"
    if req_type != "movie" or media_type not in (None, "", "movie"):
        return "request must be approved in Seerr"
    s_info = canonical_seasons(r.get("seasons"))
    if s_info["malformed"] or s_info["raw_count"] > 0 or s_info["numbers"]:
        return "request must be approved in Seerr"
    by = r.get("requestedBy") if isinstance(r.get("requestedBy"), dict) else {}
    perms = by.get("permissions")
    if (
        isinstance(perms, int)
        and not isinstance(perms, bool)
        and (perms & _PERM_REQUEST_ADVANCED)
        and not (perms & (_PERM_ADMIN | _PERM_MANAGE_REQUESTS))
    ):
        return "mutable requests must be approved in Seerr"
    return None


def _format_notify_body(text):
    """Strip control chars/newlines, escape markup, and cap to MAX_NOTIFY_BODY_LEN."""
    clean = _sanitize_text(text, MAX_NOTIFY_BODY_LEN)
    escaped = html.escape(clean, quote=False)
    if len(escaped) <= MAX_NOTIFY_BODY_LEN:
        return escaped
    out = []
    length = 0
    for ch in clean:
        part = html.escape(ch, quote=False)
        if length + len(part) > MAX_NOTIFY_BODY_LEN:
            break
        out.append(part)
        length += len(part)
    return "".join(out)


def _send_notification(body):
    rem = _remaining()
    if rem is not None and rem <= 0:
        return False
    timeout = NOTIFY_TIMEOUT if rem is None else min(NOTIFY_TIMEOUT, rem)
    safe_body = _format_notify_body(body)
    try:
        subprocess.run(
            ["notify-send", "-a", "Seerr", "-u", "normal", "--", "Request needs approval", safe_body],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, PollTimeout):
        return False
    except Exception:
        pass  # a missing or broken notify-send must not break the poll
    return True


def notify(items):
    if not items:
        return
    # Cap per-poll notifications so a burst (or a server returning many items)
    # cannot flood the notification daemon or stall the poll worker.
    if len(items) > MAX_NOTIFICATIONS:
        shown = items[:MAX_NOTIFICATIONS - 1]
        extra = len(items) - len(shown)
    else:
        shown = items
        extra = 0

    for it in shown:
        body = "%s requested %s" % (it["requested_by"], it["title"])
        if it["year"]:
            body += " (%s)" % it["year"]
        if it["seasons"]:
            body += " — %s" % it["seasons"]
        if not _send_notification(body):
            return

    if extra:
        noun = "request" if extra == 1 else "requests"
        _send_notification("%d more %s need approval" % (extra, noun))


def act(verb, req_id, endpoint=None, origin_id=None, request_hash=None):
    """Approve or decline one request after verifying live state matches request_hash."""
    def out(obj, code):
        _disarm_alarm()
        print(json.dumps(obj, separators=(",", ":")))
        sys.exit(code)

    if verb not in ("approve", "decline"):
        out({"ok": False, "error": "unknown command"}, 1)
    if (
        not isinstance(req_id, str)
        or not req_id
        or not req_id.isascii()
        or not req_id.isdigit()
        or int(req_id) <= 0
    ):
        out({"ok": False, "error": "bad request id"}, 1)
    if endpoint is None and origin_id is None:
        out({"ok": False, "error": "missing endpoint origin"}, 1)
    if endpoint not in ("lan", "public"):
        out({"ok": False, "error": "invalid endpoint"}, 1)
    if origin_id is None:
        out({"ok": False, "error": "missing endpoint origin"}, 1)
    if not isinstance(origin_id, str) or not _ORIGIN_ID_RE.fullmatch(origin_id):
        out({"ok": False, "error": "invalid origin"}, 1)
    if request_hash is None:
        out({"ok": False, "error": "missing request fingerprint"}, 1)
    if not isinstance(request_hash, str) or not _REQUEST_HASH_RE.fullmatch(request_hash):
        out({"ok": False, "error": "invalid request fingerprint"}, 1)

    expected_id = int(req_id)
    _start_deadline(ACTION_DEADLINE_SEC)
    try:
        # Re-fetch the live pending request on the pinned origin right before acting
        # so edits (e.g. added/removed seasons via PUT /api/v1/request/:id) abort
        # cleanly instead of approving scopes the reviewer never saw.
        live = api(
            "/api/v1/request/%d" % expected_id,
            method="GET",
            endpoint=endpoint,
            origin_id=origin_id,
        )
        if not isinstance(live, dict) or not live or live.get("error"):
            out({"ok": False, "error": "invalid response"}, 1)
        live_id = live.get("id")
        if isinstance(live_id, bool) or not isinstance(live_id, int) or live_id != expected_id:
            out({"ok": False, "error": "invalid response"}, 1)
        live_status = live.get("status")
        if isinstance(live_status, bool) or not isinstance(live_status, int) or live_status != 1:
            out({"ok": False, "error": "request changed"}, 1)
        if request_fingerprint(live) != request_hash:
            out({"ok": False, "error": "request changed"}, 1)
        live_media = live.get("media") if isinstance(live.get("media"), dict) else {}
        raw_live_type = live_media.get("mediaType") or live.get("type") or "movie"
        live_type = "tv" if raw_live_type == "tv" else "movie"
        if verb == "approve":
            block_reason = _approval_block_reason(live)
            if block_reason is not None:
                out({"ok": False, "error": block_reason}, 1)

        res = api(
            "/api/v1/request/%d/%s" % (expected_id, verb),
            method="POST",
            endpoint=endpoint,
            origin_id=origin_id,
        )
    except AuthError:
        out({"ok": False, "error": "auth failed"}, 1)
    except PollTimeout:
        out({"ok": False, "error": "timed out"}, 1)
    except EndpointRefused as e:
        out({"ok": False, "error": str(e)}, 1)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            out({"ok": False, "error": "request %d is gone" % expected_id}, 1)
        out({"ok": False, "error": "http %d" % e.code}, 1)
    except urllib.error.URLError as e:
        if isinstance(e.reason, ssl.SSLError):
            out({"ok": False, "error": "tls verify failed"}, 1)
        out({"ok": False, "error": "unreachable"}, 1)
    except ssl.SSLError:
        out({"ok": False, "error": "tls verify failed"}, 1)
    except Exception:
        out({"ok": False, "error": "unreachable"}, 1)
    finally:
        _disarm_alarm()

    if not isinstance(res, dict) or not res:
        out({"ok": False, "error": "invalid response"}, 1)
    if res.get("error"):
        err_msg = _sanitize_text(str(res.get("error")), 120) or "failed"
        out({"ok": False, "error": err_msg}, 1)
    got_id = res.get("id")
    if isinstance(got_id, bool) or not isinstance(got_id, int) or got_id != expected_id:
        out({"ok": False, "error": "invalid response"}, 1)
    got_status = res.get("status")
    expected_status = 2 if verb == "approve" else 3
    if (
        isinstance(got_status, bool)
        or not isinstance(got_status, int)
        or got_status != expected_status
    ):
        out({"ok": False, "error": "invalid response"}, 1)

    if verb == "approve":
        # Detect a concurrent edit landing between pre-flight GET and POST.
        live_seasons = canonical_seasons(live.get("seasons"))
        if "seasons" in res:
            if canonical_seasons(res.get("seasons")) != live_seasons:
                out({"ok": False, "error": "approved request changed"}, 1)
        elif live_type == "tv" and live_seasons["raw_count"] > 0:
            out({"ok": False, "error": "invalid response"}, 1)
        if "is4k" in res and bool(res.get("is4k")) != bool(live.get("is4k", False)):
            out({"ok": False, "error": "approved request changed"}, 1)
        res_media = res.get("media")
        if isinstance(res_media, dict) and isinstance(live_media, dict):
            res_tmdb = res_media.get("tmdbId")
            live_tmdb = live_media.get("tmdbId")
            if (
                isinstance(res_tmdb, int) and not isinstance(res_tmdb, bool)
                and isinstance(live_tmdb, int) and not isinstance(live_tmdb, bool)
                and res_tmdb != live_tmdb
            ):
                out({"ok": False, "error": "approved request changed"}, 1)
            res_mt = res_media.get("mediaType")
            live_mt = live_media.get("mediaType")
            if isinstance(res_mt, str) and isinstance(live_mt, str) and res_mt != live_mt:
                out({"ok": False, "error": "approved request changed"}, 1)

    out({"ok": True, "id": expected_id, "action": verb}, 0)


def main():
    global _LAST_ENDPOINT, _LAST_ORIGIN_ID
    if not URL or not API_KEY:
        die("not configured")

    _LAST_ENDPOINT = None
    _LAST_ORIGIN_ID = None

    if len(sys.argv) > 1 and sys.argv[1] in ("approve", "decline"):
        if len(sys.argv) > 6:
            print(json.dumps({"ok": False, "error": "unknown command"}, separators=(",", ":")))
            sys.exit(1)
        act(
            sys.argv[1],
            sys.argv[2] if len(sys.argv) > 2 else "",
            sys.argv[3] if len(sys.argv) > 3 and sys.argv[3] != "" else None,
            sys.argv[4] if len(sys.argv) > 4 and sys.argv[4] != "" else None,
            sys.argv[5] if len(sys.argv) > 5 and sys.argv[5] != "" else None,
        )

    _start_deadline(POLL_DEADLINE_SEC)
    try:
        counts = api_or_die("/api/v1/request/count")
        if not isinstance(counts, dict) or "pending" not in counts:
            die("invalid response")
        raw_pending = counts.get("pending")
        if isinstance(raw_pending, bool) or not isinstance(raw_pending, int) or raw_pending < 0:
            die("invalid response")
        pending = raw_pending

        if pending == 0:
            # Prune so a request approved elsewhere cannot re-notify if it somehow
            # returns to pending, and so the file tracks the queue rather than growing.
            save_json(SEEN_FILE, [])
            _disarm_alarm()
            print(json.dumps({"ok": True, "pending": 0, "requests": [], "truncated": False,
                              "endpoint": current_endpoint(),
                              "origin_id": current_origin_id()}))
            return

        data = api_or_die("/api/v1/request?filter=pending&sort=added&take=%d" % MAX_ITEMS)
        if not isinstance(data, dict) or not isinstance(data.get("results"), list):
            die("invalid response")
        raw_results = data["results"]
        # Enforce MAX_ITEMS before processing: a server ignoring `take` must never
        # trigger unbounded detail lookups, notifications, or UI rows.
        over_limit = len(raw_results) > MAX_ITEMS
        pending = max(pending, len(raw_results))
        results = [r for r in raw_results[:MAX_ITEMS] if isinstance(r, dict)]

        safe_web_base = _validate_web_base(WEB_BASE)
        titles = _load_titles_cache()
        titles_dirty = False
        out = []

        for r in results:
            raw_id = r.get("id")
            if isinstance(raw_id, bool) or not isinstance(raw_id, int) or raw_id <= 0:
                continue

            media = r.get("media")
            if not isinstance(media, dict):
                media = {}
            tmdb_id = media.get("tmdbId")
            raw_type = media.get("mediaType") or r.get("type") or "movie"
            media_type = "tv" if raw_type == "tv" else "movie"
            by = r.get("requestedBy")
            if not isinstance(by, dict):
                by = {}

            try:
                tmdb_num = int(tmdb_id) if tmdb_id is not None and not isinstance(tmdb_id, bool) else 0
            except (TypeError, ValueError):
                tmdb_num = 0

            if tmdb_num > 0:
                key = "%s:%s" % (media_type, tmdb_num)
                had_key = key in titles
                info = resolve_title(media_type, tmdb_num, titles)
                if not had_key and key in titles:
                    titles_dirty = True
                web = "%s/%s/%d" % (safe_web_base, media_type, tmdb_num) if safe_web_base else ""
            else:
                info = {"title": "Unknown item", "year": "", "poster": "", "resolved": False}
                web = "%s/requests" % safe_web_base if safe_web_base else ""

            requester = _sanitize_text(
                by.get("displayName") or by.get("username") or "", MAX_REQUESTER_LEN
            ) or "someone"
            created_at = _sanitize_text(r.get("createdAt") or "", MAX_CREATED_AT_LEN)

            seasons_text, _seasons_complete = format_season_label(r.get("seasons"))

            out.append({
                "id": raw_id,
                "type": media_type,
                "title": _sanitize_text(info["title"], MAX_TITLE_LEN) or ("Request #%d" % raw_id),
                "year": _sanitize_text(info["year"], MAX_YEAR_LEN),
                "poster": _validate_poster_url(info["poster"]),
                "seasons": seasons_text,
                "is4k": bool(r.get("is4k", False)),
                "approvable": _approval_block_reason(r) is None,
                "request_hash": request_fingerprint(r),
                "requested_by": requester,
                "created_at": created_at,
                "web_url": web,
            })

        if titles_dirty:
            save_json(TITLES_FILE, titles)

        ids = [o["id"] for o in out]
        seen_raw = load_json(SEEN_FILE, None)

        if seen_raw is None:
            # First run: adopt the existing backlog silently. Toasting a queue that
            # has been sitting there for days is noise, not news.
            save_json(SEEN_FILE, ids)
        else:
            if isinstance(seen_raw, list):
                seen = {x for x in seen_raw if isinstance(x, int) and not isinstance(x, bool)}
            else:
                seen = set()
            fresh = [o for o in out if o["id"] not in seen]
            # The seen-set is always updated, even with notifications off, so turning
            # them on later announces what arrives next -- not the whole backlog.
            save_json(SEEN_FILE, ids)
            if fresh and NOTIFY:
                notify(fresh)

        _disarm_alarm()
        print(json.dumps({
            "ok": True,
            "pending": pending,
            "requests": out,
            "truncated": pending > len(out) or over_limit,
            "endpoint": current_endpoint(),
            "origin_id": current_origin_id(),
        }))
    except PollTimeout:
        die("poll timed out")
    finally:
        _disarm_alarm()


if __name__ == "__main__":
    if os.environ.get("SEERR_MANAGED_TIMEOUT") != "1" and hasattr(signal, "SIGTERM"):
        def _on_sigterm(_signum, _frame):
            _disarm_alarm()
            print(json.dumps({"ok": False, "error": "timed out", "pending": 0, "requests": []}, separators=(",", ":")))
            sys.exit(124)
        signal.signal(signal.SIGTERM, _on_sigterm)
    main()
