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

Two addresses. `url` is the primary API endpoint and is always tried first;
`public_url` is an optional, explicit API fallback reached only when `url`
fails (never inferred from `web_base`, which is strictly for browser links), so
the widget keeps working away from home without sending an all-day poll across
the public edge while at home. This plugin is strictly read-only (GET-only);
reviewing, approving, or declining requests happens in Seerr's web UI.
"""

import fcntl
import hashlib
import html
import http.client
import io
import ipaddress
import json
import math
import os
import pathlib
import re
import select
import signal
import socket
import ssl
import stat
import struct
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib

URL = os.environ.get("SEERR_URL", "").rstrip("/")
PUBLIC_URL = os.environ.get("SEERR_PUBLIC_URL", "").rstrip("/")
API_KEY = os.environ.get("SEERR_API_KEY", "")
WEB_BASE = os.environ.get("SEERR_WEB_BASE", URL).rstrip("/")
NOTIFY = os.environ.get("SEERR_NOTIFY") == "1"
STAGE_NOTIFY = os.environ.get("SEERR_STAGE_NOTIFY") == "1"
NOTIFY_SESSION = os.environ.get("SEERR_NOTIFY_SESSION", "")
NOTIFY_EPOCH_RAW = os.environ.get("SEERR_NOTIFY_EPOCH", "")

STATE_DIR = os.path.join(
    os.environ.get("XDG_STATE_HOME") or os.path.expanduser("~/.local/state"),
    "omarchy-seerr",
)
SEEN_FILE = os.path.join(STATE_DIR, "seen.json")
TITLES_FILE = os.path.join(STATE_DIR, "titles.json")
ENDPOINT_FILE = os.path.join(STATE_DIR, "endpoint.json")
NOTIFY_CANCEL_FILE = os.path.join(STATE_DIR, "notify_cancel.json")
NOTIFY_CANCEL_LOCK = ".notify_cancel.lock"
PENDING_POSTERS_FILE = os.path.join(STATE_DIR, "pending_posters.json")

# Long enough that moving around the house does not thrash the choice, short
# enough that coming home restores the LAN path without intervention.
PUBLIC_STICKY_SEC = 600
LAN_TIMEOUT = 2.5
PUBLIC_TIMEOUT = 10

# Enough to cover any queue a person would still call a queue. Beyond this the
# count is still exact -- only the rendered list is capped, and `truncated` says so.
MAX_ITEMS = 50
POSTER_BASE = "https://image.tmdb.org/t/p/w185"
POSTER_FETCH_BASE = POSTER_BASE

# Whole-operation wall-clock budgets (monotonic seconds) and notification bounds.
# Keeps a slow, stalled, or hostile server (or a wedged notification daemon)
# from occupying the poll worker across refresh intervals.
POLL_DEADLINE_SEC = 14.0
NOTIFY_DEADLINE_SEC = 10.0
POSTER_DEADLINE_SEC = 12.0
POSTER_TIMEOUT = 4.0
NOTIFY_TIMEOUT = 5.0
PENDING_NOTIFY_TTL_SEC = 30.0
MAX_NOTIFICATIONS = 5

# A reply is read up to this many bytes and no further. The largest real one is a
# page of MAX_ITEMS requests, a few hundred KB; anything past this is not Seerr.
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_STATE_BYTES = 1 * 1024 * 1024
MAX_TITLES_CACHE = 500
# Poster images are fetched out-of-process with strict byte and pixel caps so
# Qt never buffers unbounded remote CDN responses in shell memory.
MAX_POSTER_BYTES = 256 * 1024
MAX_POSTER_DIM = 1024
MAX_POSTER_PIXELS = 512 * 1024
MAX_POSTER_CACHE = 100
MAX_POSTER_CACHE_BYTES = 16 * 1024 * 1024
POSTER_TMP_STALE_SEC = 60.0
_ALLOWED_POSTER_CTYPES = frozenset({
    "image/jpeg",
    "image/jpg",
    "image/png",
    "image/webp",
    "application/octet-stream",
})

# Bounds for strings emitted to QML and desktop notifications.
MAX_TITLE_LEN = 200
MAX_REQUESTER_LEN = 100
MAX_SEASONS_LEN = 80
MAX_SEASONS_SCAN = 1000
MAX_YEAR_LEN = 10
MAX_CREATED_AT_LEN = 40
MAX_NOTIFY_BODY_LEN = 300
MAX_DBUS_LINE_BYTES = 4096
MAX_DBUS_MSG_BYTES = 64 * 1024
MAX_DBUS_SKIP_MSGS = 64
MAX_CANCEL_SESSIONS = 256
MAX_STAGED_SCAN = 128

_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]+")
_POSTER_PATH_RE = re.compile(r"/[A-Za-z0-9_.-]{1,128}")
_POSTER_URL_RE = re.compile(r"^https://image\.tmdb\.org/t/p/w185/[A-Za-z0-9_.-]{1,128}$")
_POSTER_CACHE_FILE_RE = re.compile(r"^[0-9a-f]{32}\.(jpg|png|webp)$")
_POSTER_CACHE_TMP_RE = re.compile(r"^\.[0-9a-f]{32}\.(jpg|png|webp)\.[0-9a-f]{16}\.tmp$")
_NOTIFY_TOKEN_RE = re.compile(r"^[0-9a-f]{32}$")
_NOTIFY_SESSION_RE = re.compile(r"^[0-9a-f]{16,32}$")
_STAGED_NOTIFY_RE = re.compile(r"^pending_notify\.[0-9a-f]{32}\.json$")
_STAGED_CLAIM_RE = re.compile(r"^\.pending_notify\.[0-9a-f]{32}\.json\.[0-9a-f]{16}\.claim$")

_notify_aborted = False
_poster_aborted = False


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


class NotifyCancelled(BaseException):
    """Notification delivery was cancelled via SIGTERM or opt-out."""


class PosterCancelled(BaseException):
    """Poster fetch was cancelled via SIGTERM."""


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


# Verified HTTPS (TLS 1.2+ with CA chain and hostname verification) is required
# for every Seerr API endpoint, including loopback. Seerr's X-Api-Key grants
# administrator access and a loopback address does not authenticate the listening
# service or tunnel, so plain HTTP is never permitted before sending the key.
_HTTPS_REQUIRED_MSG = "url must be https"
_PUBLIC_HTTPS_REQUIRED_MSG = "public_url must be https"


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


def _connect_sock(infos, req_deadline, source_address):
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
    raise OSError("could not connect")


class _RejectHTTPHandler(urllib.request.HTTPHandler):
    """Refuse all plain HTTP requests; Seerr API keys require verified HTTPS."""

    def http_open(self, req):
        raise EndpointRefused(_HTTPS_REQUIRED_MSG)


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

    def connect(self, should_continue=None):
        if self._tunnel_host:
            raise EndpointRefused("https proxy tunnel is not allowed")
        base_tmo = None if self.timeout is socket._GLOBAL_DEFAULT_TIMEOUT else self.timeout
        req_deadline = _compute_req_deadline(base_tmo)
        infos = _resolve_with_deadline(self.host, self.port, req_deadline)
        if not infos:
            raise OSError("could not resolve host")
        sock = _connect_sock(infos, req_deadline, self.source_address)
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


def _build_https_only_opener():
    """Construct an OpenerDirector permitting only direct, verified HTTPS."""
    opener = urllib.request.OpenerDirector()
    for handler in (
        urllib.request.ProxyHandler({}),
        _RejectHTTPHandler(),
        _VerifiedHTTPSHandler(),
        _NoRedirects(),
        urllib.request.HTTPDefaultErrorHandler(),
        urllib.request.HTTPErrorProcessor(),
        urllib.request.UnknownHandler(),
    ):
        opener.add_handler(handler)
    return opener


_OPENER = _build_https_only_opener()


def _has_ctrl_or_space(s):
    return any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in s)


def _validate_url(which, base):
    https_msg = _PUBLIC_HTTPS_REQUIRED_MSG if which == "public" else _HTTPS_REQUIRED_MSG
    if not isinstance(base, str) or not base or _has_ctrl_or_space(base):
        raise EndpointRefused(https_msg)
    try:
        parts = urllib.parse.urlsplit(base)
        port = parts.port
    except ValueError:
        raise EndpointRefused("invalid url")
    if parts.scheme != "https" or not parts.hostname:
        raise EndpointRefused(https_msg)
    if parts.username is not None or parts.password is not None:
        raise EndpointRefused("url must not contain credentials")
    if parts.query or parts.fragment:
        raise EndpointRefused("url must not contain query or fragment")
    if port is not None and not (1 <= port <= 65535):
        raise EndpointRefused("invalid url")


def _validate_web_base(base):
    """Return base if it is a safe https:// browser URL, else ''."""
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
    if parts.scheme != "https" or not parts.hostname:
        return ""
    if parts.username is not None or parts.password is not None:
        return ""
    if parts.query or parts.fragment:
        return ""
    if port is not None and not (1 <= port <= 65535):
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


def _read_bounded(resp, timeout, max_bytes=None):
    """Read up to max_bytes (default MAX_RESPONSE_BYTES) within the deadline.

    Uses read1() so each iteration performs at most one socket recv() and
    re-clamps the socket timeout against the monotonic deadline, preventing a
    trickle/slowloris server from stretching one response past the budget.
    """
    limit = MAX_RESPONSE_BYTES if max_bytes is None else max_bytes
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
            chunk = read_fn(min(65536, limit + 1 - total))
        except (socket.timeout, TimeoutError):
            rem = _remaining()
            if rem is not None and rem <= 0:
                raise PollTimeout("poll timed out")
            raise
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise EndpointRefused("response too large")
        chunks.append(chunk)
    return b"".join(chunks)


def _call(which, base, path, timeout):
    """Issue one read-only GET call to a validated HTTPS Seerr endpoint."""
    # Validate the configured base URL before appending API path/query: every
    # Seerr API request requires verified HTTPS (TLS 1.2+ with CA chain and
    # hostname verification; plain HTTP is refused even on loopback), and
    # userinfo/query/fragment/control chars on the configured base are refused
    # before X-Api-Key is ever sent.
    _validate_url(which, base)
    url = base + path
    eff = _effective_timeout(timeout)
    req = urllib.request.Request(
        url,
        method="GET",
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


def _canonical_origin(base):
    """Canonicalize a configured base URL into an origin + base-path string."""
    if not isinstance(base, str) or not base.strip():
        return ""
    try:
        parts = urllib.parse.urlsplit(base.strip().rstrip("/"))
        port = parts.port
    except ValueError:
        return ""
    if parts.scheme != "https" or not parts.hostname:
        return ""
    scheme = parts.scheme.lower()
    host = parts.hostname.lower()
    if port is None:
        port = 443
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


def api(path):
    """Call Seerr with a single bounded iterative pass of read-only GET calls.

    Tries [public, lan] when a valid sticky-public state exists, otherwise
    [lan, public]. Each unique endpoint is attempted at most once per call, so
    an unwritable endpoint.json can never cause recursion.
    """
    global _chosen, _LAST_ENDPOINT

    if _chosen:
        _LAST_ENDPOINT = _chosen[0]
        return _call(_chosen[0], _chosen[1], path, _chosen[2])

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
            result = _call(which, base, path, tmo)
            _chosen = (which, base, tmo)
            _LAST_ENDPOINT = which
            cur_origin = _origin_id(base)
            if (
                which != state.get("which")
                or which == "public"
                or state.get("origin_id") != cur_origin
            ):
                save_json(
                    ENDPOINT_FILE,
                    {"which": which, "since": time.time(), "origin_id": cur_origin},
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
    except BaseException:
        os.close(fd)
        raise
    return fd


def _read_json_at(dfd, name):
    """Read and parse a regular, owner-owned, size-bounded JSON file inside dfd."""
    fd = None
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW
        if hasattr(os, "O_NONBLOCK"):
            flags |= os.O_NONBLOCK
        fd = os.open(name, flags, dir_fd=dfd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("state file is not regular")
        if st.st_uid != os.getuid():
            raise PermissionError("state file is not ours")
        if st.st_size > MAX_STATE_BYTES:
            raise ValueError("state file too large")
        f = os.fdopen(fd, "r", encoding="utf-8")
        fd = None
        with f:
            raw = f.read(MAX_STATE_BYTES + 1)
            if len(raw.encode("utf-8")) > MAX_STATE_BYTES:
                raise ValueError("state file too large")
            return json.loads(raw)
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


def _load_json_strict(path):
    """Read a state JSON file inside STATE_DIR without swallowing errors."""
    dfd = _state_dir_fd(create=False)
    try:
        return _read_json_at(dfd, os.path.basename(path))
    finally:
        os.close(dfd)


def load_json(path, default):
    try:
        return _load_json_strict(path)
    except (NotifyCancelled, PollTimeout):
        raise
    except Exception:
        return default


def _save_json_at(dfd, name, data):
    """Atomically write and fsync JSON inside an already-verified directory fd."""
    fd = None
    tmp = None
    try:
        tmp = ".%s.%s.tmp" % (name, os.urandom(8).hex())
        fd = os.open(
            tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dfd
        )
        f = os.fdopen(fd, "w", encoding="utf-8")
        fd = None
        with f:
            json.dump(data, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
        tmp = None
        try:
            os.fsync(dfd)
        except OSError:
            pass
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp is not None:
            try:
                os.unlink(tmp, dir_fd=dfd)
            except OSError:
                pass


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
    try:
        dfd = _state_dir_fd(create=True)
        _save_json_at(dfd, name, data)
        return True
    except (NotifyCancelled, PollTimeout):
        raise
    except Exception:
        return False  # state is a convenience; losing it must never break the poll
    finally:
        if dfd is not None:
            os.close(dfd)


def _unlink_state_file(path):
    """Symlink-safe unlink inside STATE_DIR without creating missing directories."""
    dfd = None
    try:
        dfd = _state_dir_fd(create=False)
        os.unlink(os.path.basename(path), dir_fd=dfd)
    except OSError:
        pass
    finally:
        if dfd is not None:
            try:
                os.close(dfd)
            except OSError:
                pass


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
        # whole poll -- the request is still pending, and the id is enough to
        # open in Seerr.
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


def _parse_notify_session(val):
    if isinstance(val, str) and _NOTIFY_SESSION_RE.fullmatch(val):
        return val
    return None


def _parse_notify_epoch(val):
    if isinstance(val, bool):
        return None
    if isinstance(val, int):
        n = val
    elif isinstance(val, str) and val and val.isascii() and val.isdigit():
        n = int(val)
    else:
        return None
    return n if 0 <= n <= (1 << 53) else None


def _open_cancel_lock(dfd, create):
    """Open NOTIFY_CANCEL_LOCK inside verified dfd without following symlinks or FIFOs."""
    flags = (os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW) if create else (os.O_RDONLY | os.O_NOFOLLOW)
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    lfd = os.open(NOTIFY_CANCEL_LOCK, flags, 0o600, dir_fd=dfd)
    try:
        st = os.fstat(lfd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("notify cancel lock is not regular")
        if st.st_uid != os.getuid():
            raise PermissionError("notify cancel lock is not ours")
        if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise PermissionError("notify cancel lock is writable by others")
    except BaseException:
        try:
            os.close(lfd)
        except OSError:
            pass
        raise
    return lfd


def _flock_with_deadline(lfd, op, check_abort=False):
    """Acquire fcntl.flock(op) bounded by _remaining() and optional abort check."""
    if check_abort and _notify_aborted:
        raise NotifyCancelled("cancelled")
    rem = _remaining()
    if rem is not None and rem <= 0:
        raise PollTimeout("poll timed out")
    try:
        fcntl.flock(lfd, op | fcntl.LOCK_NB)
        return
    except BlockingIOError:
        pass

    # When running on the main thread with our SIGALRM deadline armed, block
    # directly in the kernel so waiters wake immediately on LOCK_UN while still
    # interrupting immediately on SIGALRM (PollTimeout) or SIGTERM (NotifyCancelled).
    if (
        rem is not None
        and threading.current_thread() is threading.main_thread()
        and hasattr(signal, "getitimer")
        and hasattr(signal, "SIGALRM")
        and signal.getsignal(signal.SIGALRM) is _on_alarm
        and signal.getitimer(signal.ITIMER_REAL)[0] > 0
    ):
        if check_abort and _notify_aborted:
            raise NotifyCancelled("cancelled")
        fcntl.flock(lfd, op)
        if check_abort and _notify_aborted:
            try:
                fcntl.flock(lfd, fcntl.LOCK_UN)
            except OSError:
                pass
            raise NotifyCancelled("cancelled")
        return

    delay = 0.002
    while True:
        if check_abort and _notify_aborted:
            raise NotifyCancelled("cancelled")
        rem = _remaining()
        if rem is not None and rem <= 0:
            raise PollTimeout("poll timed out")
        try:
            fcntl.flock(lfd, op | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            if check_abort and _notify_aborted:
                raise NotifyCancelled("cancelled")
            rem = _remaining()
            if rem is not None and rem <= 0:
                raise PollTimeout("poll timed out")
            sleep_for = delay if rem is None else min(delay, rem)
            if sleep_for > 0:
                time.sleep(sleep_for)
            delay = min(delay * 2.0, 0.02)


def _parse_cancel_state(data):
    """Parse validated session -> max-cancelled-epoch map, or None if malformed."""
    if not isinstance(data, dict):
        return None
    sessions = {}
    if "sessions" in data:
        raw_map = data.get("sessions")
        if not isinstance(raw_map, dict) or len(raw_map) > MAX_CANCEL_SESSIONS:
            return None
        for k, v in raw_map.items():
            s = _parse_notify_session(k)
            e = _parse_notify_epoch(v)
            if s is None or e is None:
                return None
            sessions[s] = e
    if "session" in data or "epoch" in data:
        s = _parse_notify_session(data.get("session"))
        e = _parse_notify_epoch(data.get("epoch"))
        if s is None or e is None:
            return None
        prev = sessions.get(s)
        if prev is None or e > prev:
            sessions[s] = e
    if not sessions or len(sessions) > MAX_CANCEL_SESSIONS:
        return None
    return sessions


def _is_notify_cancelled_at(dfd, session, epoch):
    """Check opt-out marker inside verified dfd (caller holds .notify_cancel.lock)."""
    if _notify_aborted:
        raise NotifyCancelled("cancelled")
    if session is None or epoch is None:
        return True
    try:
        data = _read_json_at(dfd, os.path.basename(NOTIFY_CANCEL_FILE))
    except FileNotFoundError:
        if _notify_aborted:
            raise NotifyCancelled("cancelled")
        return False
    except (NotifyCancelled, PollTimeout):
        raise
    except Exception:
        # Unreadable, symlinked, unsafe, or corrupted opt-out state: fail closed
        # so private request details are never sent when preference cannot be verified.
        if _notify_aborted:
            raise NotifyCancelled("cancelled")
        return True
    if _notify_aborted:
        raise NotifyCancelled("cancelled")
    sessions = _parse_cancel_state(data)
    if sessions is None:
        return True
    saved_epoch = sessions.get(session)
    return saved_epoch is not None and saved_epoch >= epoch


def _is_notify_cancelled(session, epoch):
    """True when opted out at or past (session, epoch), or if opt-out state cannot be verified."""
    if _notify_aborted:
        raise NotifyCancelled("cancelled")
    if session is None or epoch is None:
        return True
    dfd = None
    lfd = None
    locked = False
    try:
        try:
            dfd = _state_dir_fd(create=False)
        except FileNotFoundError:
            if _notify_aborted:
                raise NotifyCancelled("cancelled")
            return False
        try:
            lfd = _open_cancel_lock(dfd, create=False)
        except FileNotFoundError:
            lfd = None
        if lfd is not None:
            _flock_with_deadline(lfd, fcntl.LOCK_SH, check_abort=True)
            locked = True
        return _is_notify_cancelled_at(dfd, session, epoch)
    except (NotifyCancelled, PollTimeout):
        raise
    except Exception:
        # Unreadable, symlinked, unsafe, or corrupted opt-out or lock state: fail
        # closed so private request details are never sent when preference cannot be verified.
        if _notify_aborted:
            raise NotifyCancelled("cancelled")
        return True
    finally:
        if lfd is not None:
            if locked:
                try:
                    fcntl.flock(lfd, fcntl.LOCK_UN)
                except OSError:
                    pass
            try:
                os.close(lfd)
            except OSError:
                pass
        if dfd is not None:
            try:
                os.close(dfd)
            except OSError:
                pass


class _NotifySendGuard:
    """Hold LOCK_SH on .notify_cancel.lock across the final opt-out check and D-Bus send.

    Prevents a concurrent cancel-notify helper (LOCK_EX) from recording opt-out
    after the last preference check while dispatch-notify still writes private
    request details to the session D-Bus socket. Fails closed if the state
    directory, lockfile, or opt-out marker cannot be verified.
    """

    def __init__(self, session, epoch, on_blocked=None):
        self.session = session
        self.epoch = epoch
        self.on_blocked = on_blocked
        self.dfd = None
        self.lfd = None
        self.locked = False

    def _release(self):
        lfd = self.lfd
        locked = self.locked
        dfd = self.dfd
        self.lfd = None
        self.locked = False
        self.dfd = None
        try:
            if lfd is not None:
                try:
                    if locked:
                        try:
                            fcntl.flock(lfd, fcntl.LOCK_UN)
                        except OSError:
                            pass
                finally:
                    try:
                        os.close(lfd)
                    except OSError:
                        pass
        finally:
            if dfd is not None:
                try:
                    os.close(dfd)
                except OSError:
                    pass

    def __enter__(self):
        if _notify_aborted:
            raise NotifyCancelled("cancelled")
        if self.session is None or self.epoch is None:
            if self.on_blocked is not None:
                self.on_blocked()
            return False
        try:
            self.dfd = _state_dir_fd(create=False)
            self.lfd = _open_cancel_lock(self.dfd, create=True)
            _flock_with_deadline(self.lfd, fcntl.LOCK_SH, check_abort=True)
            self.locked = True
            if _is_notify_cancelled_at(self.dfd, self.session, self.epoch):
                self._release()
                if self.on_blocked is not None:
                    self.on_blocked()
                return False
            if _notify_aborted:
                raise NotifyCancelled("cancelled")
            return True
        except (NotifyCancelled, PollTimeout):
            self._release()
            raise
        except Exception:
            # Unreadable, symlinked, unsafe, or corrupted state/lock: fail closed.
            self._release()
            if _notify_aborted:
                raise NotifyCancelled("cancelled")
            if self.on_blocked is not None:
                self.on_blocked()
            return False

    def __exit__(self, _exc_type, _exc_val, _exc_tb):
        self._release()
        return False


def _staged_notify_name(token, session, epoch):
    """Filename inside STATE_DIR cryptographically bound to (token, session, epoch)."""
    digest = hashlib.sha256(
        ("%s:%s:%d" % (token, session, epoch)).encode("ascii")
    ).hexdigest()[:32]
    return "pending_notify.%s.json" % digest


def _is_staged_expired(payload, now):
    if not isinstance(payload, dict):
        return True
    exp = payload.get("expires_at")
    return (
        isinstance(exp, bool)
        or not isinstance(exp, (int, float))
        or not math.isfinite(float(exp))
        or now > float(exp)
        or float(exp) > now + PENDING_NOTIFY_TTL_SEC + 5.0
    )


def _stage_notify_payload(session, epoch, bodies):
    """Atomically write a session+epoch-bound staged notification file under LOCK_SH; return token or ''."""
    if not bodies or session is None or epoch is None:
        return ""
    tok = os.urandom(16).hex()
    name = _staged_notify_name(tok, session, epoch)
    staged = {
        "token": tok,
        "session": session,
        "epoch": epoch,
        "expires_at": time.time() + PENDING_NOTIFY_TTL_SEC,
        "bodies": bodies,
    }
    dfd = None
    lfd = None
    locked = False
    try:
        dfd = _state_dir_fd(create=True)
        lfd = _open_cancel_lock(dfd, create=True)
        _flock_with_deadline(lfd, fcntl.LOCK_SH, check_abort=True)
        locked = True
        if _is_notify_cancelled_at(dfd, session, epoch):
            return ""
        _save_json_at(dfd, name, staged)
        return tok
    except (NotifyCancelled, PollTimeout):
        raise
    except Exception:
        return ""
    finally:
        if lfd is not None:
            if locked:
                try:
                    fcntl.flock(lfd, fcntl.LOCK_UN)
                except OSError:
                    pass
            try:
                os.close(lfd)
            except OSError:
                pass
        if dfd is not None:
            try:
                os.close(dfd)
            except OSError:
                pass


def _claim_staged_notify(token, session, epoch):
    """Atomically claim and remove the staged notification bound to (token, session, epoch).

    Uses an atomic in-directory os.rename() to a unique .claim name so at most
    one worker can ever claim a staged delivery. Because the staged filename is
    bound to (token, session, epoch), workers for a different token, session, or
    epoch can neither read nor discard this delivery.
    """
    name = _staged_notify_name(token, session, epoch)
    claim_name = ".%s.%s.claim" % (name, os.urandom(8).hex())
    dfd = None
    claimed = False
    try:
        dfd = _state_dir_fd(create=False)
        try:
            os.rename(name, claim_name, src_dir_fd=dfd, dst_dir_fd=dfd)
        except FileNotFoundError:
            return None
        claimed = True
        payload = _read_json_at(dfd, claim_name)
        try:
            os.unlink(claim_name, dir_fd=dfd)
            claimed = False
        except FileNotFoundError:
            claimed = False
        return payload
    except (NotifyCancelled, PollTimeout):
        raise
    except Exception:
        return None
    finally:
        if dfd is not None:
            if claimed:
                try:
                    os.unlink(claim_name, dir_fd=dfd)
                except OSError:
                    pass
            try:
                os.close(dfd)
            except OSError:
                pass


def _active_staged_sessions_at(dfd):
    """Return bounded set of session IDs with unexpired staged deliveries in dfd."""
    active = set()
    try:
        names = os.listdir(dfd)
    except OSError:
        return active
    now = time.time()
    scanned = 0
    for name in names:
        if not _STAGED_NOTIFY_RE.fullmatch(name):
            continue
        scanned += 1
        if scanned > MAX_STAGED_SCAN:
            break
        try:
            payload = _read_json_at(dfd, name)
        except (NotifyCancelled, PollTimeout):
            raise
        except Exception:
            continue
        if _is_staged_expired(payload, now):
            continue
        s = _parse_notify_session(payload.get("session"))
        if s is not None:
            active.add(s)
    return active


def _prune_staged_notify_at(dfd, cancel_session=None, cancel_epoch=None):
    """Bounded cleanup of expired or cancelled staged notification files inside dfd.

    Never removes valid, unexpired staged files belonging to another session or
    a newer epoch.
    """
    names = os.listdir(dfd)
    now = time.time()
    scanned = 0
    for name in names:
        if _STAGED_CLAIM_RE.fullmatch(name):
            scanned += 1
            if scanned > MAX_STAGED_SCAN:
                break
            try:
                st = os.lstat(name, dir_fd=dfd)
                if stat.S_ISREG(st.st_mode) and (now - st.st_mtime) > (PENDING_NOTIFY_TTL_SEC + 5.0):
                    os.unlink(name, dir_fd=dfd)
            except OSError:
                pass
            continue
        if not _STAGED_NOTIFY_RE.fullmatch(name):
            continue
        scanned += 1
        if scanned > MAX_STAGED_SCAN:
            break
        should_remove = False
        try:
            payload = _read_json_at(dfd, name)
        except FileNotFoundError:
            continue
        except (NotifyCancelled, PollTimeout):
            raise
        except Exception:
            try:
                st = os.lstat(name, dir_fd=dfd)
                if (now - st.st_mtime) > (PENDING_NOTIFY_TTL_SEC + 5.0):
                    should_remove = True
            except OSError:
                pass
        else:
            if _is_staged_expired(payload, now):
                should_remove = True
            elif (
                cancel_session is not None
                and cancel_epoch is not None
                and payload.get("session") == cancel_session
            ):
                staged_ep = _parse_notify_epoch(payload.get("epoch"))
                if staged_ep is not None and staged_ep <= cancel_epoch:
                    should_remove = True
        if should_remove:
            try:
                os.unlink(name, dir_fd=dfd)
            except OSError:
                pass


def _prune_staged_notify(cancel_session=None, cancel_epoch=None):
    """Best-effort bounded cleanup of expired or cancelled staged notification files."""
    dfd = None
    try:
        dfd = _state_dir_fd(create=False)
        _prune_staged_notify_at(dfd, cancel_session=cancel_session, cancel_epoch=cancel_epoch)
    except (NotifyCancelled, PollTimeout):
        raise
    except Exception:
        pass
    finally:
        if dfd is not None:
            try:
                os.close(dfd)
            except OSError:
                pass


def _build_notify_bodies(items):
    """Format up to MAX_NOTIFICATIONS sanitized plain notification body lines."""
    if not items:
        return []
    if len(items) > MAX_NOTIFICATIONS:
        shown = items[: MAX_NOTIFICATIONS - 1]
        extra = len(items) - len(shown)
    else:
        shown = items
        extra = 0

    bodies = []
    for it in shown:
        body = "%s requested %s" % (it["requested_by"], it["title"])
        if it["year"]:
            body += " (%s)" % it["year"]
        if it["seasons"]:
            body += " — %s" % it["seasons"]
        bodies.append(_sanitize_text(body, MAX_NOTIFY_BODY_LEN))

    if extra:
        noun = "request" if extra == 1 else "requests"
        bodies.append(_sanitize_text("%d more %s need approval" % (extra, noun), MAX_NOTIFY_BODY_LEN))
    return bodies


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


def _dbus_session_addresses():
    """Return candidate AF_UNIX addresses for the user's D-Bus session bus.

    Only local `unix:` transports (`path`, `abstract`, `runtime=yes`) are
    accepted — never TCP, autolaunch, or other transports that could open
    network sockets or spawn helper processes.
    """
    raw = os.environ.get("DBUS_SESSION_BUS_ADDRESS", "").strip()
    xdg_runtime = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    if not raw:
        if xdg_runtime and "\x00" not in xdg_runtime:
            return [os.path.join(xdg_runtime, "bus").encode("utf-8")]
        return []

    addrs = []
    for entry in raw.split(";"):
        entry = entry.strip()
        if not entry or ":" not in entry:
            continue
        transport, rest = entry.split(":", 1)
        if transport != "unix":
            continue
        params = {}
        for part in rest.split(","):
            if "=" not in part:
                continue
            k, v = part.split("=", 1)
            params[k.strip()] = v.strip()
        if "path" in params:
            decoded = urllib.parse.unquote_to_bytes(params["path"])
            if decoded and b"\x00" not in decoded:
                addrs.append(decoded)
        elif "abstract" in params:
            decoded = urllib.parse.unquote_to_bytes(params["abstract"])
            if decoded and b"\x00" not in decoded:
                addrs.append(b"\x00" + decoded)
        elif params.get("runtime") == "yes":
            if xdg_runtime and "\x00" not in xdg_runtime:
                addrs.append(os.path.join(xdg_runtime, "bus").encode("utf-8"))
    return addrs


def _dbus_align(buf, alignment):
    rem = len(buf) % alignment
    if rem:
        buf.extend(b"\x00" * (alignment - rem))


def _dbus_pack_string(buf, text):
    data = text.encode("utf-8")
    _dbus_align(buf, 4)
    buf.extend(struct.pack("<I", len(data)))
    buf.extend(data)
    buf.append(0)


def _dbus_pack_sig(buf, sig):
    data = sig.encode("ascii")
    buf.append(len(data))
    buf.extend(data)
    buf.append(0)


def _dbus_pack_header_field(fields, code, sig, val):
    _dbus_align(fields, 8)
    fields.append(code)
    _dbus_pack_sig(fields, sig)
    if sig in ("s", "o"):
        _dbus_pack_string(fields, val)
    elif sig == "g":
        _dbus_pack_sig(fields, val)
    elif sig == "u":
        _dbus_align(fields, 4)
        fields.extend(struct.pack("<I", val))


def _dbus_build_method_call(serial, destination, path, interface, member, sig="", body=b""):
    fields = bytearray()
    _dbus_pack_header_field(fields, 1, "o", path)
    _dbus_pack_header_field(fields, 2, "s", interface)
    _dbus_pack_header_field(fields, 3, "s", member)
    _dbus_pack_header_field(fields, 6, "s", destination)
    if sig:
        _dbus_pack_header_field(fields, 8, "g", sig)
    header = bytearray(
        struct.pack("<BBBBIII", ord("l"), 1, 0, 1, len(body), serial, len(fields))
    )
    header.extend(fields)
    _dbus_align(header, 8)
    header.extend(body)
    return bytes(header)


def _dbus_pack_notify_body(app_name, summary, body, urgency=1):
    """Encode org.freedesktop.Notifications.Notify args (`susssasa{sv}i`)."""
    buf = bytearray()
    _dbus_pack_string(buf, app_name)      # s: app_name
    _dbus_align(buf, 4)
    buf.extend(struct.pack("<I", 0))      # u: replaces_id
    _dbus_pack_string(buf, "")            # s: app_icon
    _dbus_pack_string(buf, summary)       # s: summary
    _dbus_pack_string(buf, body)          # s: body
    _dbus_align(buf, 4)
    buf.extend(struct.pack("<I", 0))      # as: actions (empty)
    # a{sv}: hints = {"urgency": (y, urgency)}; dict entries align to 8 bytes.
    _dbus_align(buf, 4)
    len_pos = len(buf)
    buf.extend(b"\x00\x00\x00\x00")
    _dbus_align(buf, 8)
    start = len(buf)
    _dbus_pack_string(buf, "urgency")
    buf.extend(b"\x01y\x00")
    buf.append(urgency & 0xFF)
    end = len(buf)
    buf[len_pos : len_pos + 4] = struct.pack("<I", end - start)
    _dbus_align(buf, 4)
    buf.extend(struct.pack("<i", -1))     # i: expire_timeout (-1 = server default)
    return bytes(buf)


def _dbus_parse_reply_serial(endian, fields_bytes):
    """Extract REPLY_SERIAL (header field 5, type `u`) from `a(yv)` bytes."""
    pos = 0
    n = len(fields_bytes)
    while pos < n:
        pos = (pos + 7) & ~7
        if pos + 2 > n:
            break
        code = fields_bytes[pos]
        sig_len = fields_bytes[pos + 1]
        pos += 2
        if pos + sig_len + 1 > n:
            break
        try:
            sig = fields_bytes[pos : pos + sig_len].decode("ascii")
        except UnicodeDecodeError:
            break
        pos += sig_len + 1
        if sig in ("s", "o"):
            pos = (pos + 3) & ~3
            if pos + 4 > n:
                break
            slen = struct.unpack_from(endian + "I", fields_bytes, pos)[0]
            pos += 4 + slen + 1
            if pos > n:
                break
        elif sig == "g":
            if pos + 1 > n:
                break
            glen = fields_bytes[pos]
            pos += 1 + glen + 1
            if pos > n:
                break
        elif sig in ("u", "i", "b", "h"):
            pos = (pos + 3) & ~3
            if pos + 4 > n:
                break
            if code == 5 and sig == "u":
                return struct.unpack_from(endian + "I", fields_bytes, pos)[0]
            pos += 4
        elif sig == "y":
            pos += 1
        elif sig in ("n", "q"):
            pos = (pos + 1) & ~1
            if pos + 2 > n:
                break
            pos += 2
        elif sig in ("x", "t", "d"):
            pos = (pos + 7) & ~7
            if pos + 8 > n:
                break
            pos += 8
        else:
            break
    return None


class _DbusNotifier:
    """Direct D-Bus session-bus client for org.freedesktop.Notifications.

    Sends desktop notifications directly over the user's AF_UNIX session bus
    socket without spawning any external helper process, so requester names
    and media details never appear in process arguments.
    """

    def __init__(self):
        self.sock = None
        self.serial = 0

    def close(self):
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None

    def _op_timeout(self, call_deadline):
        now = time.monotonic()
        rem_call = call_deadline - now
        rem_poll = _remaining()
        rem = rem_call if rem_poll is None else min(rem_call, rem_poll)
        if rem <= 0:
            raise PollTimeout("notification timed out")
        return rem

    def _sendall(self, data, call_deadline):
        view = memoryview(data)
        sent = 0
        while sent < len(view):
            self.sock.settimeout(self._op_timeout(call_deadline))
            n = self.sock.send(view[sent:])
            if n <= 0:
                raise EOFError("D-Bus socket closed")
            sent += n

    def _recv_exact(self, size, call_deadline):
        out = bytearray()
        while len(out) < size:
            self.sock.settimeout(self._op_timeout(call_deadline))
            chunk = self.sock.recv(size - len(out))
            if not chunk:
                raise EOFError("D-Bus socket closed")
            out.extend(chunk)
        return bytes(out)

    def _read_line(self, call_deadline):
        buf = bytearray()
        while len(buf) < MAX_DBUS_LINE_BYTES:
            self.sock.settimeout(self._op_timeout(call_deadline))
            b = self.sock.recv(1)
            if not b:
                raise EOFError("D-Bus socket closed")
            buf.extend(b)
            if buf.endswith(b"\r\n"):
                return bytes(buf[:-2])
        raise ValueError("D-Bus SASL line too long")

    def _read_reply(self, expected_serial, call_deadline):
        for _ in range(MAX_DBUS_SKIP_MSGS):
            hdr = self._recv_exact(16, call_deadline)
            if hdr[0] == ord("l"):
                endian = "<"
            elif hdr[0] == ord("B"):
                endian = ">"
            else:
                raise ValueError("invalid D-Bus endianness")
            msg_type = hdr[1]
            version = hdr[3]
            if version != 1:
                raise ValueError("unsupported D-Bus version")
            body_len, _serial, fields_len = struct.unpack(endian + "III", hdr[4:16])
            if fields_len > MAX_DBUS_MSG_BYTES or body_len > MAX_DBUS_MSG_BYTES:
                raise ValueError("D-Bus message too large")
            pad = (-fields_len) % 8
            fields_bytes = self._recv_exact(fields_len, call_deadline) if fields_len else b""
            if pad:
                self._recv_exact(pad, call_deadline)
            if body_len:
                self._recv_exact(body_len, call_deadline)
            reply_serial = _dbus_parse_reply_serial(endian, fields_bytes)
            if reply_serial == expected_serial:
                return msg_type == 2
        return False

    def _check_peer_uid(self, sock):
        if not hasattr(socket, "SO_PEERCRED"):
            return True
        cred = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("iII"))
        _pid, peer_uid, _gid = struct.unpack("iII", cred)
        return peer_uid == os.geteuid()

    def connect(self, should_continue=None):
        if not hasattr(socket, "AF_UNIX"):
            return False
        call_deadline = time.monotonic() + NOTIFY_TIMEOUT
        uid_hex = str(os.geteuid()).encode("ascii").hex().encode("ascii")
        for addr in _dbus_session_addresses():
            sock = None
            try:
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                sock.settimeout(self._op_timeout(call_deadline))
                sock.connect(addr)
                if not self._check_peer_uid(sock):
                    sock.close()
                    continue
                self.sock = sock
                sock = None
                self._sendall(b"\x00AUTH EXTERNAL " + uid_hex + b"\r\n", call_deadline)
                resp = self._read_line(call_deadline)
                if resp.startswith(b"DATA"):
                    self._sendall(b"DATA\r\n", call_deadline)
                    resp = self._read_line(call_deadline)
                if not resp.startswith(b"OK "):
                    self.close()
                    continue
                self._sendall(b"BEGIN\r\n", call_deadline)
                self.serial = 1
                hello = _dbus_build_method_call(
                    self.serial,
                    "org.freedesktop.DBus",
                    "/org/freedesktop/DBus",
                    "org.freedesktop.DBus",
                    "Hello",
                )
                self._sendall(hello, call_deadline)
                if self._read_reply(self.serial, call_deadline):
                    return True
                self.close()
            except NotifyCancelled:
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
                self.close()
                raise
            except PollTimeout:
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
                self.close()
                if should_continue is not None:
                    raise
                return False
            except (OSError, EOFError, ValueError):
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
                self.close()
                continue
        return False

    def send(self, body, should_continue=None, send_guard=None):
        if self.sock is None:
            return False
        if should_continue is not None and not should_continue():
            return False
        rem = _remaining()
        if rem is not None and rem <= 0:
            return False
        call_deadline = time.monotonic() + NOTIFY_TIMEOUT
        safe_body = _format_notify_body(body)
        try:
            self.serial += 1
            payload = _dbus_pack_notify_body(
                "Seerr", "Request needs approval", safe_body, urgency=1
            )
            msg = _dbus_build_method_call(
                self.serial,
                "org.freedesktop.Notifications",
                "/org/freedesktop/Notifications",
                "org.freedesktop.Notifications",
                "Notify",
                "susssasa{sv}i",
                payload,
            )
            if send_guard is not None:
                with send_guard() as allowed:
                    if not allowed:
                        return False
                    self._sendall(msg, call_deadline)
                    return self._read_reply(self.serial, call_deadline)
            if should_continue is not None and not should_continue():
                return False
            self._sendall(msg, call_deadline)
            return self._read_reply(self.serial, call_deadline)
        except NotifyCancelled:
            self.close()
            raise
        except PollTimeout:
            self.close()
            if should_continue is not None or send_guard is not None:
                raise
            return False
        except (OSError, EOFError, ValueError):
            self.close()
            return False


def notify_bodies(bodies, should_continue=None, send_guard=None):
    """Send preformatted plain notification lines over session D-Bus IPC."""
    if not bodies:
        return 0
    if should_continue is not None and not should_continue():
        return 0
    rem = _remaining()
    if rem is not None and rem <= 0:
        return 0

    sent = 0
    notifier = _DbusNotifier()
    try:
        if should_continue is not None and not should_continue():
            return 0
        if not notifier.connect(should_continue=should_continue):
            return 0
        for body in bodies[:MAX_NOTIFICATIONS]:
            if not isinstance(body, str) or not body:
                continue
            if should_continue is not None and not should_continue():
                break
            if not notifier.send(body, should_continue=should_continue, send_guard=send_guard):
                break
            sent += 1
    except NotifyCancelled:
        raise
    except PollTimeout:
        if should_continue is not None or send_guard is not None:
            raise
    except Exception:
        pass  # a missing or broken notification daemon must not break the poll
    finally:
        notifier.close()
    return sent


def notify(items, should_continue=None, send_guard=None):
    return notify_bodies(
        _build_notify_bodies(items), should_continue=should_continue, send_guard=send_guard
    )


def cancel_notify(session_raw, epoch_raw):
    """Persist opt-out epoch (serialized across helpers) and prune matching staged deliveries."""
    session = _parse_notify_session(session_raw)
    epoch = _parse_notify_epoch(epoch_raw)
    if session is None or epoch is None:
        die("invalid notify cancel")

    _start_deadline(NOTIFY_DEADLINE_SEC)
    dfd = None
    lfd = None
    locked = False
    persisted = False
    try:
        dfd = _state_dir_fd(create=True)
        lfd = _open_cancel_lock(dfd, create=True)
        _flock_with_deadline(lfd, fcntl.LOCK_EX, check_abort=False)
        locked = True

        cancel_name = os.path.basename(NOTIFY_CANCEL_FILE)
        try:
            existing = _read_json_at(dfd, cancel_name)
        except FileNotFoundError:
            sessions = {}
        else:
            parsed = _parse_cancel_state(existing)
            if parsed is None:
                raise ValueError("malformed notify cancel state")
            sessions = parsed

        prev_epoch = sessions.get(session)
        if prev_epoch is not None and prev_epoch > epoch:
            epoch = prev_epoch

        sessions.pop(session, None)
        sessions[session] = epoch

        if len(sessions) > MAX_CANCEL_SESSIONS:
            other_keys = [k for k in sessions if k != session]
            active = _active_staged_sessions_at(dfd)
            active_keys = [k for k in other_keys if k in active]
            inactive_keys = [k for k in other_keys if k not in active]
            limit = MAX_CANCEL_SESSIONS - 1
            chosen = set(active_keys[-limit:] if limit > 0 else [])
            rem_slots = limit - len(chosen)
            if rem_slots > 0:
                chosen.update(inactive_keys[-rem_slots:])
            kept = {k: sessions[k] for k in other_keys if k in chosen}
            kept[session] = epoch
            sessions = kept

        marker = {"session": session, "epoch": epoch, "sessions": sessions}
        _save_json_at(dfd, cancel_name, marker)
        persisted = True

        try:
            _prune_staged_notify_at(dfd, cancel_session=session, cancel_epoch=epoch)
        except (PollTimeout, Exception):
            pass
    except (PollTimeout, Exception):
        if not persisted:
            die("notify cancel failed")
    finally:
        if lfd is not None:
            if locked:
                try:
                    fcntl.flock(lfd, fcntl.LOCK_UN)
                except OSError:
                    pass
            try:
                os.close(lfd)
            except OSError:
                pass
        if dfd is not None:
            try:
                os.close(dfd)
            except OSError:
                pass
        _disarm_alarm()

    print(json.dumps({"ok": True}))
    sys.exit(0)


def dispatch_notify(token_raw, session_raw, epoch_raw):
    """Atomically claim a session/epoch-bound staged notification and deliver if opted in."""
    global _notify_aborted
    _notify_aborted = False

    if not isinstance(token_raw, str) or not _NOTIFY_TOKEN_RE.fullmatch(token_raw):
        die("invalid notify dispatch")
    session = _parse_notify_session(session_raw)
    epoch = _parse_notify_epoch(epoch_raw)
    if session is None or epoch is None:
        die("invalid notify dispatch")

    staged_path = os.path.join(STATE_DIR, _staged_notify_name(token_raw, session, epoch))

    def should_continue():
        if _notify_aborted:
            raise NotifyCancelled("cancelled")
        if _is_notify_cancelled(session, epoch):
            return False
        if _notify_aborted:
            raise NotifyCancelled("cancelled")
        return True

    has_sigterm = hasattr(signal, "SIGTERM") and threading.current_thread() is threading.main_thread()
    prev_sigterm = signal.getsignal(signal.SIGTERM) if has_sigterm else None
    if has_sigterm:
        def _on_cancel_term(_signum, _frame):
            global _notify_aborted
            _notify_aborted = True
            raise NotifyCancelled("cancelled")

        signal.signal(signal.SIGTERM, _on_cancel_term)

    def finish(sent_count, *, cancelled=False):
        _disarm_alarm()
        if _notify_aborted:
            _unlink_state_file(staged_path)
            if os.environ.get("SEERR_MANAGED_TIMEOUT") == "1":
                sys.exit(143)
        print(json.dumps({"ok": True, "sent": sent_count, "cancelled": cancelled}))
        sys.exit(0)

    _start_deadline(NOTIFY_DEADLINE_SEC)
    try:
        if not should_continue():
            _unlink_state_file(staged_path)
            finish(0, cancelled=True)

        payload = _claim_staged_notify(token_raw, session, epoch)
        if (
            not isinstance(payload, dict)
            or payload.get("token") != token_raw
            or payload.get("session") != session
            or _parse_notify_epoch(payload.get("epoch")) != epoch
        ):
            finish(0)

        if _is_staged_expired(payload, time.time()):
            finish(0)

        raw_bodies = payload.get("bodies")
        if not isinstance(raw_bodies, list) or len(raw_bodies) > MAX_NOTIFICATIONS:
            finish(0)

        bodies = [_sanitize_text(b, MAX_NOTIFY_BODY_LEN) for b in raw_bodies if isinstance(b, str)]
        bodies = [b for b in bodies if b]
        if not bodies:
            finish(0)
        if not should_continue():
            finish(0, cancelled=True)

        guard_blocked = [False]

        def _mark_blocked():
            guard_blocked[0] = True

        def send_guard():
            return _NotifySendGuard(session, epoch, on_blocked=_mark_blocked)

        sent = notify_bodies(bodies, should_continue=should_continue, send_guard=send_guard)
        finish(sent, cancelled=guard_blocked[0] or not should_continue())
    except (NotifyCancelled, PollTimeout):
        if has_sigterm:
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
        _unlink_state_file(staged_path)
        finish(0, cancelled=True)
    finally:
        _disarm_alarm()
        if has_sigterm:
            signal.signal(signal.SIGTERM, prev_sigterm)


_PNG_SIG = b"\x89PNG\r\n\x1a\n"
_PNG_VALID_DEPTHS = {
    0: (1, 2, 4, 8, 16),
    2: (8, 16),
    3: (1, 2, 4, 8),
    4: (8, 16),
    6: (8, 16),
}
_PNG_CHANNELS = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
_ADAM7_PASSES = (
    (0, 0, 8, 8),
    (4, 0, 8, 8),
    (0, 4, 4, 8),
    (2, 0, 4, 4),
    (0, 2, 2, 4),
    (1, 0, 2, 2),
    (0, 1, 1, 2),
)


def _dims_ok(w, h):
    return (
        1 <= w <= MAX_POSTER_DIM
        and 1 <= h <= MAX_POSTER_DIM
        and (w * h) <= MAX_POSTER_PIXELS
    )


def _png_expected_scanline_bytes(width, height, color_type, bit_depth, interlace):
    bpp = _PNG_CHANNELS[color_type] * bit_depth

    def pass_bytes(pw, ph):
        if pw <= 0 or ph <= 0:
            return 0
        row_bytes = (pw * bpp + 7) // 8
        return ph * (1 + row_bytes)

    if interlace == 0:
        return pass_bytes(width, height)
    total = 0
    for x0, y0, dx, dy in _ADAM7_PASSES:
        pw = ((width - x0 + dx - 1) // dx) if width > x0 else 0
        ph = ((height - y0 + dy - 1) // dy) if height > y0 else 0
        total += pass_bytes(pw, ph)
    return total


def _sanitize_png(data):
    """Validate PNG signature/chunks/CRC, decompress IDAT within exact scanline bounds,
    reject APNG/trailing data, strip ancillary chunks, and rebuild minimal PNG bytes."""
    n = len(data)
    if n < 33 or data[:8] != _PNG_SIG:
        return None

    pos = 8
    ihdr_raw = None
    plte_raw = None
    plte_entries = 0
    trns_raw = None
    idat_chunks = []
    idat_payloads = []
    seen_idat = False
    idat_ended = False
    seen_iend = False
    iend_raw = None

    width = height = bit_depth = color_type = interlace = 0

    while pos < n:
        if pos + 12 > n:
            return None
        length = struct.unpack_from(">I", data, pos)[0]
        if length > 0x7FFFFFFF or pos + 12 + length > n:
            return None
        ctype = data[pos + 4 : pos + 8]
        if not all((65 <= b <= 90) or (97 <= b <= 122) for b in ctype):
            return None
        payload_start = pos + 8
        payload_end = payload_start + length
        stored_crc = struct.unpack_from(">I", data, payload_end)[0]
        if (zlib.crc32(data[pos + 4 : payload_end]) & 0xFFFFFFFF) != stored_crc:
            return None

        raw_chunk = data[pos : payload_end + 4]
        payload = data[payload_start:payload_end]
        pos = payload_end + 4

        if ihdr_raw is None:
            if ctype != b"IHDR" or length != 13:
                return None
            width, height, bit_depth, color_type, comp, filt, interlace = struct.unpack_from(
                ">IIBBBBB", payload, 0
            )
            if not _dims_ok(width, height):
                return None
            if comp != 0 or filt != 0 or interlace not in (0, 1):
                return None
            if color_type not in _PNG_VALID_DEPTHS:
                return None
            if bit_depth not in _PNG_VALID_DEPTHS[color_type]:
                return None
            ihdr_raw = raw_chunk
            continue

        if ctype == b"IHDR":
            return None
        if ctype in (b"acTL", b"fcTL", b"fdAT"):
            return None  # reject animated PNG (APNG)

        if ctype == b"PLTE":
            if seen_idat or plte_raw is not None:
                return None
            if color_type in (0, 4):
                return None
            if length == 0 or (length % 3) != 0:
                return None
            plte_entries = length // 3
            if plte_entries > 256:
                return None
            if color_type == 3 and plte_entries > (1 << bit_depth):
                return None
            plte_raw = raw_chunk
        elif ctype == b"tRNS":
            if seen_idat or trns_raw is not None:
                return None
            if color_type == 0:
                if length != 2:
                    return None
            elif color_type == 2:
                if length != 6:
                    return None
            elif color_type == 3:
                if plte_raw is None or not (1 <= length <= plte_entries):
                    return None
            else:
                return None
            trns_raw = raw_chunk
        elif ctype == b"IDAT":
            if idat_ended:
                return None
            if color_type == 3 and plte_raw is None:
                return None
            seen_idat = True
            idat_chunks.append(raw_chunk)
            idat_payloads.append(payload)
        elif ctype == b"IEND":
            if length != 0 or pos != n:
                return None
            seen_iend = True
            iend_raw = raw_chunk
            break
        else:
            # Strip all ancillary metadata chunks (tEXt, zTXt, iTXt, iCCP, eXIf, etc.).
            if seen_idat:
                idat_ended = True

    if not seen_iend or not seen_idat or pos != n:
        return None
    if color_type == 3 and plte_raw is None:
        return None

    expected = _png_expected_scanline_bytes(width, height, color_type, bit_depth, interlace)
    try:
        dec = zlib.decompressobj()
        total = 0
        for chunk in idat_payloads:
            if not chunk:
                continue
            if dec.eof:
                return None
            budget = (expected + 1) - total
            if budget <= 0:
                return None
            out = dec.decompress(chunk, budget)
            total += len(out)
            if total > expected or dec.unconsumed_tail:
                return None
        if not dec.eof or dec.unused_data:
            return None
        if dec.flush():
            return None
        if total != expected:
            return None
    except zlib.error:
        return None

    parts = [_PNG_SIG, ihdr_raw]
    if plte_raw is not None:
        parts.append(plte_raw)
    if trns_raw is not None:
        parts.append(trns_raw)
    parts.extend(idat_chunks)
    parts.append(iend_raw)
    clean = b"".join(parts)
    if len(clean) > MAX_POSTER_BYTES:
        return None
    return clean


def _sanitize_jpeg(data):
    """Validate JPEG structure/dimensions, strip APP0-APP15 and COM metadata, and rebuild."""
    n = len(data)
    if n < 4 or data[:2] != b"\xff\xd8":
        return None

    out = [b"\xff\xd8"]
    pos = 2
    seen_sof = False
    num_comp = 0
    sos_count = 0
    seen_eoi = False

    while pos < n:
        if data[pos] != 0xFF:
            return None
        while pos < n and data[pos] == 0xFF:
            pos += 1
        if pos >= n:
            return None
        marker = data[pos]
        pos += 1

        if marker in (0x00, 0xD8, 0xDC):
            return None  # stuffed zero, nested SOI, or DNL
        if marker == 0x01 or (0xD0 <= marker <= 0xD7):
            return None  # TEM or restart marker outside entropy-coded scan
        if marker == 0xD9:
            if not seen_sof or sos_count < 1 or pos != n:
                return None
            out.append(b"\xff\xd9")
            seen_eoi = True
            break

        if pos + 2 > n:
            return None
        seg_len = struct.unpack_from(">H", data, pos)[0]
        if seg_len < 2 or pos + seg_len > n:
            return None
        seg_body = data[pos + 2 : pos + seg_len]
        seg_raw = bytes((0xFF, marker)) + data[pos : pos + seg_len]
        pos += seg_len

        if marker in (0xC0, 0xC1, 0xC2):
            if seen_sof or len(seg_body) < 6:
                return None
            precision, height, width, comps = struct.unpack_from(">BHHB", seg_body, 0)
            if precision != 8 or comps not in (1, 3, 4):
                return None
            if len(seg_body) != 6 + 3 * comps:
                return None
            if not _dims_ok(width, height):
                return None
            for i in range(comps):
                hv = seg_body[6 + 3 * i + 1]
                h_samp, v_samp = hv >> 4, hv & 0x0F
                if not (1 <= h_samp <= 4 and 1 <= v_samp <= 4):
                    return None
            seen_sof = True
            num_comp = comps
            out.append(seg_raw)
        elif (0xE0 <= marker <= 0xEF) or marker == 0xFE:
            # Strip ALL APP0-APP15 and COM metadata segments.
            continue
        elif marker in (0xC4, 0xDB):
            out.append(seg_raw)
        elif marker == 0xDD:
            if seg_len != 4:
                return None
            out.append(seg_raw)
        elif marker == 0xDA:
            if not seen_sof:
                return None
            sos_count += 1
            if sos_count > 32:
                return None
            if len(seg_body) < 4:
                return None
            ns = seg_body[0]
            if not (1 <= ns <= num_comp) or len(seg_body) != 1 + 2 * ns + 3:
                return None
            out.append(seg_raw)

            ecs_start = pos
            found_marker = False
            while pos < n:
                idx = data.find(b"\xff", pos)
                if idx < 0 or idx + 1 >= n:
                    return None
                nxt = data[idx + 1]
                if nxt == 0x00 or (0xD0 <= nxt <= 0xD7):
                    pos = idx + 2
                    continue
                if nxt == 0xFF:
                    j = idx + 1
                    while j < n and data[j] == 0xFF:
                        j += 1
                    if j >= n or data[j] == 0x00:
                        return None
                    if 0xD0 <= data[j] <= 0xD7:
                        pos = j + 1
                        continue
                    out.append(data[ecs_start:idx])
                    pos = idx
                    found_marker = True
                    break
                out.append(data[ecs_start:idx])
                pos = idx
                found_marker = True
                break
            if not found_marker:
                return None
        else:
            # Reject arithmetic/lossless/hierarchical/reserved/unknown markers.
            return None

    if not seen_eoi or not seen_sof or sos_count < 1 or pos != n:
        return None
    clean = b"".join(out)
    if len(clean) > MAX_POSTER_BYTES:
        return None
    return clean


def _riff_chunk(fcc, payload):
    pad = b"\x00" if (len(payload) & 1) else b""
    return fcc + struct.pack("<I", len(payload)) + payload + pad


def _sanitize_webp(data):
    """Validate static WebP RIFF container/dimensions, strip metadata chunks, and rebuild."""
    n = len(data)
    if n < 20 or data[:4] != b"RIFF" or data[8:12] != b"WEBP":
        return None
    riff_size = struct.unpack_from("<I", data, 4)[0]
    if riff_size < 12 or riff_size + 8 != n:
        return None

    pos = 12
    vp8x = None
    alph_payload = None
    img_chunk = None  # (fcc, payload, w, h)

    while pos < n:
        if pos + 8 > n:
            return None
        fcc = data[pos : pos + 4]
        clen = struct.unpack_from("<I", data, pos + 4)[0]
        pad = clen & 1
        end = pos + 8 + clen + pad
        if end > n:
            return None
        if pad and data[pos + 8 + clen] != 0:
            return None
        payload = data[pos + 8 : pos + 8 + clen]
        first_chunk = pos == 12
        pos = end

        if fcc in (b"ANIM", b"ANMF"):
            return None
        if fcc == b"VP8X":
            if not first_chunk or vp8x is not None or clen != 10:
                return None
            flags = payload[0]
            if flags & 0x02:
                return None  # reject animated WebP
            if flags & 0xC1:
                return None  # reserved flags must be zero
            if payload[1:4] != b"\x00\x00\x00":
                return None  # reserved bytes must be zero
            cw = 1 + (payload[4] | (payload[5] << 8) | (payload[6] << 16))
            ch = 1 + (payload[7] | (payload[8] << 8) | (payload[9] << 16))
            if not _dims_ok(cw, ch):
                return None
            vp8x = (flags, cw, ch)
        elif fcc == b"ALPH":
            if vp8x is None or not (vp8x[0] & 0x10):
                return None
            if alph_payload is not None or img_chunk is not None or clen < 1:
                return None
            alph_payload = payload
        elif fcc == b"VP8 ":
            if img_chunk is not None or clen < 10:
                return None
            if (payload[0] & 0x01) != 0:
                return None  # must be keyframe
            if payload[3:6] != b"\x9d\x01\x2a":
                return None
            w_raw, h_raw = struct.unpack_from("<HH", payload, 6)
            w = w_raw & 0x3FFF
            h = h_raw & 0x3FFF
            if not _dims_ok(w, h):
                return None
            if vp8x is not None and (w != vp8x[1] or h != vp8x[2]):
                return None
            img_chunk = (b"VP8 ", payload, w, h)
        elif fcc == b"VP8L":
            if img_chunk is not None or alph_payload is not None or clen < 5:
                return None
            if payload[0] != 0x2F:
                return None
            bits = struct.unpack_from("<I", payload, 1)[0]
            version = (bits >> 29) & 0x7
            if version != 0:
                return None
            w = (bits & 0x3FFF) + 1
            h = ((bits >> 14) & 0x3FFF) + 1
            if not _dims_ok(w, h):
                return None
            if vp8x is not None and (w != vp8x[1] or h != vp8x[2]):
                return None
            img_chunk = (b"VP8L", payload, w, h)
        else:
            # Strip ICCP, EXIF, XMP , and any unknown chunks.
            continue

    if pos != n or img_chunk is None:
        return None

    fcc, payload, w, h = img_chunk
    if alph_payload is not None:
        if fcc != b"VP8 ":
            return None
        vp8x_payload = (
            bytes((0x10, 0, 0, 0))
            + (w - 1).to_bytes(3, "little")
            + (h - 1).to_bytes(3, "little")
        )
        body = (
            b"WEBP"
            + _riff_chunk(b"VP8X", vp8x_payload)
            + _riff_chunk(b"ALPH", alph_payload)
            + _riff_chunk(fcc, payload)
        )
    else:
        body = b"WEBP" + _riff_chunk(fcc, payload)

    clean = b"RIFF" + struct.pack("<I", len(body)) + body
    if len(clean) > MAX_POSTER_BYTES:
        return None
    return clean


def _sanitize_poster_image(data):
    """Return (ext, clean_bytes) if bounded, static, and valid JPEG/PNG/WebP, else None."""
    if not isinstance(data, (bytes, bytearray)) or not data or len(data) > MAX_POSTER_BYTES:
        return None
    buf = bytes(data)
    if buf[:2] == b"\xff\xd8":
        clean = _sanitize_jpeg(buf)
        return ("jpg", clean) if clean is not None else None
    if buf[:8] == _PNG_SIG:
        clean = _sanitize_png(buf)
        return ("png", clean) if clean is not None else None
    if buf[:4] == b"RIFF" and buf[8:12] == b"WEBP":
        clean = _sanitize_webp(buf)
        return ("webp", clean) if clean is not None else None
    return None


def _validate_poster_image(data):
    """Return canonical extension ('jpg', 'png', 'webp') if bounded & valid, else None."""
    res = _sanitize_poster_image(data)
    return res[0] if res is not None else None


def _posters_dir_fd(create=True):
    """Open/verify STATE_DIR/posters without following symlinks."""
    dfd = _state_dir_fd(create=create)
    try:
        pfd = _open_dir_at(dfd, "posters", create=create)
    finally:
        os.close(dfd)
    try:
        st = os.fstat(pfd)
        if st.st_uid != os.getuid():
            raise PermissionError("poster cache directory is not ours")
        if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise PermissionError("poster cache directory is writable by others")
    except BaseException:
        os.close(pfd)
        raise
    return pfd


def _save_bytes_at(dfd, name, data):
    """Atomically write and fsync private (0600) bytes inside verified dfd."""
    fd = None
    tmp = None
    try:
        tmp = ".%s.%s.tmp" % (name, os.urandom(8).hex())
        fd = os.open(
            tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dfd
        )
        f = os.fdopen(fd, "wb")
        fd = None
        with f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
        tmp = None
        try:
            os.fsync(dfd)
        except OSError:
            pass
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp is not None:
            try:
                os.unlink(tmp, dir_fd=dfd)
            except OSError:
                pass


def _read_poster_at(pfd, name, expected_ext=None):
    """Read, permission-check, and re-verify a cached poster inside pfd."""
    fd = None
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW
        if hasattr(os, "O_NONBLOCK"):
            flags |= os.O_NONBLOCK
        fd = os.open(name, flags, dir_fd=pfd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("poster cache file is not regular")
        if st.st_uid != os.getuid():
            raise PermissionError("poster cache file is not ours")
        if stat.S_IMODE(st.st_mode) not in (0o600, 0o400):
            raise PermissionError("poster cache file permissions are too broad")
        if st.st_size <= 0 or st.st_size > MAX_POSTER_BYTES:
            raise ValueError("poster cache file size out of range")
        f = os.fdopen(fd, "rb")
        fd = None
        with f:
            data = f.read(MAX_POSTER_BYTES + 1)
            if len(data) > MAX_POSTER_BYTES:
                raise ValueError("poster cache file too large")
            if expected_ext is not None:
                res = _sanitize_poster_image(data)
                if res is None or res[0] != expected_ext or res[1] != data:
                    raise ValueError("poster cache file failed verification")
                try:
                    os.utime(f.fileno())
                except OSError:
                    pass
        return data
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


def _poster_cache_stem(poster_path):
    return hashlib.sha256(poster_path.encode("ascii")).hexdigest()[:32]


def _poster_file_uri(filename):
    if not isinstance(filename, str) or not _POSTER_CACHE_FILE_RE.fullmatch(filename):
        return ""
    abs_path = os.path.join(os.path.abspath(STATE_DIR), "posters", filename)
    return pathlib.Path(abs_path).as_uri()


def _lookup_cached_poster(pfd, stem):
    """Return validated cached filename for stem inside pfd, or None."""
    for ext in ("jpg", "png", "webp"):
        name = "%s.%s" % (stem, ext)
        try:
            _read_poster_at(pfd, name, expected_ext=ext)
            return name
        except FileNotFoundError:
            continue
        except (PosterCancelled, NotifyCancelled, PollTimeout):
            raise
        except Exception:
            try:
                st = os.lstat(name, dir_fd=pfd)
                if stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid():
                    os.unlink(name, dir_fd=pfd)
            except OSError:
                pass
            continue
    return None


def _prune_poster_cache_at(pfd, keep_names=()):
    """Cap cached poster count and total bytes (LRU) and remove stale temp files."""
    keep = set(keep_names)
    now = time.time()
    entries = []
    try:
        names = os.listdir(pfd)
    except OSError:
        return
    for name in names:
        if _POSTER_CACHE_TMP_RE.fullmatch(name):
            try:
                st = os.lstat(name, dir_fd=pfd)
                if stat.S_ISREG(st.st_mode) and (now - st.st_mtime) > POSTER_TMP_STALE_SEC:
                    os.unlink(name, dir_fd=pfd)
            except OSError:
                pass
            continue
        if not _POSTER_CACHE_FILE_RE.fullmatch(name):
            continue
        try:
            st = os.lstat(name, dir_fd=pfd)
            if not stat.S_ISREG(st.st_mode):
                continue
            entries.append((st.st_mtime, st.st_size, name))
        except OSError:
            continue
    count = len(entries)
    total_bytes = sum(item[1] for item in entries)
    if count <= MAX_POSTER_CACHE and total_bytes <= MAX_POSTER_CACHE_BYTES:
        return
    entries.sort(key=lambda item: item[0])
    for _mtime, size, name in entries:
        if count <= MAX_POSTER_CACHE and total_bytes <= MAX_POSTER_CACHE_BYTES:
            break
        if name in keep:
            continue
        try:
            os.unlink(name, dir_fd=pfd)
            count -= 1
            total_bytes -= size
        except OSError:
            pass


def _fetch_poster_bytes(poster_path, timeout=POSTER_TIMEOUT):
    """Fetch one TMDB w185 poster over verified HTTPS with strict byte/type/time caps.

    Never sends X-Api-Key, never uses ambient proxies, never follows redirects,
    and aborts immediately on disallowed Content-Type/Content-Encoding or when
    Content-Length or streamed bytes exceed MAX_POSTER_BYTES.
    """
    if (
        not isinstance(poster_path, str)
        or ".." in poster_path
        or not _POSTER_PATH_RE.fullmatch(poster_path)
    ):
        raise EndpointRefused("invalid poster path")
    base = POSTER_FETCH_BASE.rstrip("/")
    _validate_url("poster", base)
    url = base + poster_path
    eff = _effective_timeout(timeout)
    req = urllib.request.Request(
        url,
        method="GET",
        headers={
            "Accept": "image/jpeg, image/png, image/webp",
            "Accept-Encoding": "identity",
        },
    )
    try:
        with _OPENER.open(req, timeout=eff) as r:
            if r.geturl() != url:
                raise EndpointRefused("redirected")
            if not (200 <= r.status < 300):
                raise EndpointRefused("http %d" % r.status)
            headers = getattr(r, "headers", None)
            if headers is not None:
                ce = headers.get("Content-Encoding")
                if ce is not None and ce.strip() and ce.strip().lower() != "identity":
                    raise EndpointRefused("unexpected poster encoding")
                ct = headers.get("Content-Type")
                if ct is not None and ct.strip():
                    mime = ct.split(";", 1)[0].strip().lower()
                    if mime not in _ALLOWED_POSTER_CTYPES:
                        raise EndpointRefused("unexpected poster content-type")
                cl = headers.get("Content-Length")
                if cl is not None and cl.strip():
                    try:
                        n_len = int(cl.strip())
                        if n_len <= 0 or n_len > MAX_POSTER_BYTES:
                            raise EndpointRefused("poster too large")
                    except ValueError:
                        pass
            data = _read_bounded(r, eff, max_bytes=MAX_POSTER_BYTES)
            if not data:
                raise EndpointRefused("empty poster")
            return data
    except urllib.error.HTTPError as e:
        try:
            raise EndpointRefused("http %d" % e.code)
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


def fetch_posters():
    """Fetch, sanitize & cache bounded local poster thumbnails for the current pending queue."""
    global _poster_aborted
    _poster_aborted = False

    has_sigterm = (
        hasattr(signal, "SIGTERM") and threading.current_thread() is threading.main_thread()
    )
    prev_sigterm = signal.getsignal(signal.SIGTERM) if has_sigterm else None
    if has_sigterm:
        def _on_poster_term(_signum, _frame):
            global _poster_aborted
            _poster_aborted = True
            raise PosterCancelled("cancelled")

        signal.signal(signal.SIGTERM, _on_poster_term)

    _start_deadline(POSTER_DEADLINE_SEC)
    dfd = None
    pfd = None
    try:
        try:
            dfd = _state_dir_fd(create=False)
            raw_list = _read_json_at(dfd, os.path.basename(PENDING_POSTERS_FILE))
        except FileNotFoundError:
            _disarm_alarm()
            print(json.dumps({"ok": True, "posters": {}, "failed": [], "complete": True}))
            sys.exit(0)
        finally:
            if dfd is not None:
                try:
                    os.close(dfd)
                except OSError:
                    pass
                dfd = None

        if not isinstance(raw_list, list):
            die("poster fetch failed")

        paths = []
        seen = set()
        for entry in raw_list:
            if len(paths) >= MAX_ITEMS:
                break
            if (
                isinstance(entry, str)
                and ".." not in entry
                and _POSTER_PATH_RE.fullmatch(entry)
                and entry not in seen
            ):
                seen.add(entry)
                paths.append(entry)

        if not paths:
            _disarm_alarm()
            print(json.dumps({"ok": True, "posters": {}, "failed": [], "complete": True}))
            sys.exit(0)

        pfd = _posters_dir_fd(create=True)
        posters = {}
        failed = []
        active_names = set()
        missing = []

        # Fast local cache pass first so already-cached posters are always returned
        # even if a subsequent remote fetch stalls or exhausts the deadline.
        for rel in paths:
            if _poster_aborted:
                raise PosterCancelled("cancelled")
            stem = _poster_cache_stem(rel)
            cached_name = _lookup_cached_poster(pfd, stem)
            if cached_name is not None:
                uri = _poster_file_uri(cached_name)
                if uri:
                    posters[POSTER_BASE + rel] = uri
                    active_names.add(cached_name)
                    continue
            missing.append((rel, stem))

        complete = True
        for rel, stem in missing:
            if _poster_aborted:
                raise PosterCancelled("cancelled")
            rem = _remaining()
            if rem is not None and rem <= 0.05:
                complete = False
                break
            full_url = POSTER_BASE + rel
            try:
                raw_bytes = _fetch_poster_bytes(rel, timeout=POSTER_TIMEOUT)
            except PosterCancelled:
                raise
            except PollTimeout:
                complete = False
                break
            except Exception:
                failed.append(full_url)
                continue
            sanitized = _sanitize_poster_image(raw_bytes)
            if sanitized is None:
                failed.append(full_url)
                continue
            ext, clean_bytes = sanitized
            filename = "%s.%s" % (stem, ext)
            try:
                _save_bytes_at(pfd, filename, clean_bytes)
            except PosterCancelled:
                raise
            except PollTimeout:
                complete = False
                break
            except Exception:
                failed.append(full_url)
                continue
            for other_ext in ("jpg", "png", "webp"):
                if other_ext != ext:
                    try:
                        os.unlink("%s.%s" % (stem, other_ext), dir_fd=pfd)
                    except OSError:
                        pass
            uri = _poster_file_uri(filename)
            if uri:
                posters[full_url] = uri
                active_names.add(filename)
            else:
                failed.append(full_url)

        _disarm_alarm()
        try:
            _prune_poster_cache_at(pfd, keep_names=active_names)
        except Exception:
            pass

        print(json.dumps({"ok": True, "posters": posters, "failed": failed, "complete": complete}))
        sys.exit(0)
    except PosterCancelled:
        if has_sigterm:
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
        _disarm_alarm()
        if os.environ.get("SEERR_MANAGED_TIMEOUT") == "1":
            sys.exit(143)
        print(
            json.dumps(
                {"ok": False, "error": "cancelled", "posters": {}, "failed": [], "complete": False}
            )
        )
        sys.exit(143)
    except PollTimeout:
        die("poster fetch timed out")
    except SystemExit:
        raise
    except Exception:
        die("poster fetch failed")
    finally:
        if pfd is not None:
            try:
                os.close(pfd)
            except OSError:
                pass
        if dfd is not None:
            try:
                os.close(dfd)
            except OSError:
                pass
        _disarm_alarm()
        if has_sigterm:
            signal.signal(signal.SIGTERM, prev_sigterm)


def main():
    global _LAST_ENDPOINT
    if len(sys.argv) > 1:
        cmd = sys.argv[1]
        if cmd == "cancel-notify":
            if len(sys.argv) != 4:
                die("unknown command")
            cancel_notify(sys.argv[2], sys.argv[3])
        elif cmd == "dispatch-notify":
            if len(sys.argv) != 5:
                die("unknown command")
            dispatch_notify(sys.argv[2], sys.argv[3], sys.argv[4])
        elif cmd == "fetch-posters":
            if len(sys.argv) != 2:
                die("unknown command")
            fetch_posters()
        else:
            die("unknown command")

    if not URL or not API_KEY:
        die("not configured")

    stage_session = None
    stage_epoch = None
    if STAGE_NOTIFY:
        stage_session = _parse_notify_session(NOTIFY_SESSION)
        stage_epoch = _parse_notify_epoch(NOTIFY_EPOCH_RAW)
        if stage_session is None or stage_epoch is None:
            die("invalid notify stage")

    _LAST_ENDPOINT = None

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
            save_json(PENDING_POSTERS_FILE, [])
            _prune_staged_notify()
            _disarm_alarm()
            print(json.dumps({"ok": True, "pending": 0, "requests": [], "truncated": False,
                              "endpoint": current_endpoint()}))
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
                "requested_by": requester,
                "created_at": created_at,
                "web_url": web,
            })

        if titles_dirty:
            save_json(TITLES_FILE, titles)

        pending_posters = []
        seen_posters = set()
        for o in out:
            p = o.get("poster", "")
            if p.startswith(POSTER_BASE + "/"):
                rel = p[len(POSTER_BASE):]
                if (
                    ".." not in rel
                    and _POSTER_PATH_RE.fullmatch(rel)
                    and rel not in seen_posters
                ):
                    seen_posters.add(rel)
                    pending_posters.append(rel)
        save_json(PENDING_POSTERS_FILE, pending_posters[:MAX_ITEMS])

        ids = [o["id"] for o in out]
        seen_raw = load_json(SEEN_FILE, None)
        notify_token = ""

        if seen_raw is None:
            # First run: adopt the existing backlog silently. Toasting a queue that
            # has been sitting there for days is noise, not news.
            save_json(SEEN_FILE, ids)
            _prune_staged_notify()
        else:
            if isinstance(seen_raw, list):
                seen = {x for x in seen_raw if isinstance(x, int) and not isinstance(x, bool)}
            else:
                seen = set()
            fresh = [o for o in out if o["id"] not in seen]
            # The seen-set is always updated, even with notifications off, so turning
            # them on later announces what arrives next -- not the whole backlog.
            save_json(SEEN_FILE, ids)
            if STAGE_NOTIFY:
                _prune_staged_notify()
                if fresh:
                    bodies = _build_notify_bodies(fresh)
                    notify_token = _stage_notify_payload(stage_session, stage_epoch, bodies)
            elif NOTIFY:
                if fresh:
                    notify(fresh)

        _disarm_alarm()
        result = {
            "ok": True,
            "pending": pending,
            "requests": out,
            "truncated": pending > len(out) or over_limit,
            "endpoint": current_endpoint(),
        }
        if notify_token:
            result["notify_token"] = notify_token
        print(json.dumps(result))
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
