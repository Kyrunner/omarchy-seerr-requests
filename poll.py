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

import http.client
import ipaddress
import json
import os
import socket
import ssl
import stat
import subprocess
import sys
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

# Whole-poll wall-clock budget (monotonic seconds) and notification bounds.
# Keeps a slow, stalled, or hostile server (or a wedged notification daemon)
# from occupying the single poll worker across refresh intervals.
POLL_DEADLINE_SEC = 15.0
NOTIFY_TIMEOUT = 5.0
MAX_NOTIFICATIONS = 5

# A reply is read up to this many bytes and no further. The largest real one is a
# page of MAX_ITEMS requests, a few hundred KB; anything past this is not Seerr.
MAX_RESPONSE_BYTES = 4 * 1024 * 1024


def die(msg):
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
    """The whole-poll deadline expired before the operation completed."""


_deadline = None


def _start_deadline(seconds=None):
    """Start (or reset) the monotonic whole-poll deadline."""
    global _deadline
    limit = POLL_DEADLINE_SEC if seconds is None else seconds
    _deadline = None if limit is None else (time.monotonic() + limit)


def _remaining():
    """Seconds left before the active deadline, or None if no deadline is set."""
    if _deadline is None:
        return None
    return _deadline - time.monotonic()


def _effective_timeout(timeout):
    """Clamp a per-call socket timeout to the remaining whole-poll budget."""
    rem = _remaining()
    if rem is None:
        return timeout
    if rem <= 0:
        raise PollTimeout("poll timed out")
    return rem if timeout is None else min(timeout, rem)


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


class _LoopbackHTTPConnection(http.client.HTTPConnection):
    """Plain HTTP connection restricted strictly to loopback IP addresses.

    Resolves the host once, requires every returned IP to be loopback, connects
    directly to that verified sockaddr (eliminating DNS-rebinding TOCTOU), and
    checks getpeername() before returning so X-Api-Key is never written over
    plain HTTP to any non-loopback peer.
    """

    def connect(self):
        if self._tunnel_host:
            raise EndpointRefused("http proxy tunnel is not allowed")
        infos = socket.getaddrinfo(self.host, self.port, 0, socket.SOCK_STREAM)
        if not infos or not all(_is_loopback_ip(info[4][0]) for info in infos):
            raise EndpointRefused(_HTTP_LOOPBACK_MSG)
        last_err = None
        for af, socktype, proto, _canonname, sockaddr in infos:
            sock = None
            try:
                base_tmo = None if self.timeout is socket._GLOBAL_DEFAULT_TIMEOUT else self.timeout
                eff_tmo = _effective_timeout(base_tmo)
                sock = socket.socket(af, socktype, proto)
                if eff_tmo is not None:
                    sock.settimeout(eff_tmo)
                if self.source_address:
                    sock.bind(self.source_address)
                sock.connect(sockaddr)
                if not _is_loopback_ip(sock.getpeername()[0]):
                    raise EndpointRefused(_HTTP_LOOPBACK_MSG)
                try:
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except OSError:
                    pass
                self.sock = sock
                return
            except (EndpointRefused, PollTimeout):
                if sock is not None:
                    sock.close()
                raise
            except (socket.timeout, TimeoutError) as e:
                last_err = e
                if sock is not None:
                    sock.close()
                rem = _remaining()
                if rem is not None and rem <= 0:
                    raise PollTimeout("poll timed out")
            except OSError as e:
                last_err = e
                if sock is not None:
                    sock.close()
        if last_err is not None:
            raise last_err
        raise EndpointRefused(_HTTP_LOOPBACK_MSG)


class _LoopbackHTTPHandler(urllib.request.HTTPHandler):
    """Enforce the loopback-only boundary on every plain-HTTP connection."""

    def http_open(self, req):
        if req.has_proxy():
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


class _VerifiedHTTPSHandler(urllib.request.HTTPSHandler):
    """Enforce verified TLS (CA chain + hostname check) on every HTTPS connection."""

    def https_open(self, req):
        return self.do_open(
            http.client.HTTPSConnection, req, context=_tls_context()
        )


class _HttpsOnlyProxyHandler(urllib.request.ProxyHandler):
    """Never send plain-HTTP loopback traffic through an environment HTTP proxy."""

    def __init__(self):
        proxies = {
            k: v for k, v in urllib.request.getproxies().items()
            if k.lower() == "https"
        }
        super().__init__(proxies)


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """urllib copies request headers onto a redirected request, so following a 3xx
    would replay X-Api-Key to wherever Location points. Returning None makes the
    redirect surface as an HTTPError instead."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(
    _HttpsOnlyProxyHandler, _LoopbackHTTPHandler, _VerifiedHTTPSHandler, _NoRedirects
)


def _validate_url(which, url):
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise EndpointRefused(
            "public_url must be https" if which == "public" else _HTTP_LOOPBACK_MSG
        )
    if which == "public" and parts.scheme != "https":
        raise EndpointRefused("public_url must be https")
    if parts.scheme == "http":
        try:
            ip = ipaddress.ip_address(parts.hostname.split("%", 1)[0])
        except ValueError:
            ip = None
        if ip is not None and not _is_loopback_ip(ip):
            raise EndpointRefused(_HTTP_LOOPBACK_MSG)


def _read_bounded(resp, timeout):
    """Read up to MAX_RESPONSE_BYTES within the remaining poll deadline.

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
    url = base + path
    # All unattended non-loopback requests require verified HTTPS. Plain HTTP is
    # allowed only for `url` when the actual connected address is loopback
    # (127.0.0.0/8 or ::1), enforced here for literal IPs and on the socket in
    # _LoopbackHTTPConnection for hostnames before X-Api-Key is sent.
    _validate_url(which, url)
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
            raw = _read_bounded(r, eff).decode("utf-8")
            return json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            raise AuthError("auth failed")
        raise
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


def api(path, method="GET"):
    """Call Seerr, preferring the LAN address and falling back to the public one.

    The endpoint choice is persisted because this script runs as a fresh process
    per poll: with no memory, every poll away from home would pay the LAN timeout
    before falling back.
    """
    global _chosen
    if _chosen:
        return _call(_chosen[0], _chosen[1], path, method, _chosen[2])

    state = load_json(ENDPOINT_FILE, {})
    on_public = state.get("which") == "public"
    fresh = (time.time() - float(state.get("since") or 0)) < PUBLIC_STICKY_SEC

    if on_public and fresh and PUBLIC_URL:
        order = [("public", PUBLIC_URL, PUBLIC_TIMEOUT)]
    else:
        order = ([("lan", URL, LAN_TIMEOUT)] if URL else []) + \
                ([("public", PUBLIC_URL, PUBLIC_TIMEOUT)] if PUBLIC_URL else [])

    last = None
    for which, base, tmo in order:
        try:
            result = _call(which, base, path, method, tmo)
            _chosen = (which, base, tmo)
            if which != state.get("which") or which == "public":
                save_json(ENDPOINT_FILE, {"which": which, "since": time.time()})
            return result
        except (AuthError, PollTimeout, EndpointRefused):
            raise      # policy, auth, or deadline failure; do not fail over
        except Exception as e:
            last = e

    # A sticky public choice can go stale (came home, wifi changed). One retry of
    # the full order beats staying wedged on an endpoint that is gone.
    if on_public and fresh and URL:
        save_json(ENDPOINT_FILE, {})
        return api(path, method)

    raise last or RuntimeError("no endpoint configured")


def current_endpoint():
    if _chosen:
        return _chosen[0]
    return load_json(ENDPOINT_FILE, {}).get("which") or "lan"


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


def _state_dir_fd():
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
            nfd = _open_dir_at(fd, name, create=True)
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
    try:
        dfd = _state_dir_fd()
        fd = os.open(os.path.basename(path), os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dfd)
        with os.fdopen(fd) as f:
            return json.load(f)
    except Exception:
        return default
    finally:
        if dfd is not None:
            os.close(dfd)


def save_json(path, data):
    """Write via a temp file so a crash mid-write cannot leave unparseable state
    that would re-notify the whole queue on the next run.

    The temp name is random and created with O_EXCL, so a file already sitting
    at that name is a failure rather than something to write through; O_NOFOLLOW
    means a symlink there is never followed. Without both, the predictable
    "<file>.tmp" name let anything that could write this directory choose which
    file the poll truncated.
    """
    name = os.path.basename(path)
    dfd = None
    tmp = None
    try:
        dfd = _state_dir_fd()
        tmp = ".%s.%s.tmp" % (name, os.urandom(8).hex())
        fd = os.open(
            tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dfd
        )
        with os.fdopen(fd, "w") as f:
            json.dump(data, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
        tmp = None
    except Exception:
        pass  # state is a convenience; losing it must never break the poll
    finally:
        if dfd is not None:
            if tmp is not None:
                try:
                    os.unlink(tmp, dir_fd=dfd)
                except OSError:
                    pass
            os.close(dfd)


def resolve_title(media_type, tmdb_id, titles):
    """Title/year/poster for one item, from cache when possible.

    Cached entries are treated as permanent: a film's title, year and poster
    path do not change, and a stale poster is a far smaller cost than a detail
    call per pending item per minute.
    """
    key = "%s:%s" % (media_type, tmdb_id)
    if key in titles:
        return titles[key]

    rem = _remaining()
    if rem is not None and rem <= 0:
        return {"title": "TMDB %s" % tmdb_id, "year": "", "poster": "", "resolved": False}

    kind = "tv" if media_type == "tv" else "movie"
    try:
        d = api("/api/v1/%s/%d" % (kind, tmdb_id))
    except Exception:
        # A detail lookup that fails or hits the poll deadline must not sink the
        # whole poll -- the request still needs approving, and the id is enough
        # to act on.
        return {"title": "TMDB %s" % tmdb_id, "year": "", "poster": "", "resolved": False}
    if not isinstance(d, dict):
        return {"title": "TMDB %s" % tmdb_id, "year": "", "poster": "", "resolved": False}

    date = d.get("releaseDate") or d.get("firstAirDate") or ""
    poster = d.get("posterPath") or ""
    entry = {
        "title": d.get("title") or d.get("name") or ("TMDB %s" % tmdb_id),
        "year": str(date)[:4],
        "poster": (POSTER_BASE + poster) if isinstance(poster, str) and poster else "",
        "resolved": True,
    }
    titles[key] = entry
    return entry


def season_label(seasons):
    """[{seasonNumber:2},{seasonNumber:3}] -> 'S2, S3'."""
    if not isinstance(seasons, list):
        return ""
    nums = set()
    for s in seasons[:MAX_ITEMS]:
        if isinstance(s, dict):
            n = s.get("seasonNumber")
            if isinstance(n, int) and not isinstance(n, bool):
                nums.add(n)
    if not nums:
        return ""
    return ", ".join("S%d" % n for n in sorted(nums))


def _send_notification(body):
    rem = _remaining()
    if rem is not None and rem <= 0:
        return False
    timeout = NOTIFY_TIMEOUT if rem is None else min(NOTIFY_TIMEOUT, rem)
    try:
        subprocess.run(
            ["notify-send", "-a", "Seerr", "-u", "normal", "Request needs approval", body],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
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


def act(verb, req_id):
    """Approve or decline one request. Same JSON shape backend.sh always printed."""
    def out(obj, code):
        print(json.dumps(obj, separators=(",", ":")))
        sys.exit(code)

    if not req_id.isdigit():
        out({"ok": False, "error": "bad request id"}, 1)
    try:
        api("/api/v1/request/%s/%s" % (req_id, verb), method="POST")
    except AuthError:
        out({"ok": False, "error": "auth failed"}, 1)
    except PollTimeout:
        out({"ok": False, "error": "timed out"}, 1)
    except EndpointRefused as e:
        out({"ok": False, "error": str(e)}, 1)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            out({"ok": False, "error": "request %s is gone" % req_id}, 1)
        out({"ok": False, "error": "http %d" % e.code}, 1)
    except urllib.error.URLError as e:
        if isinstance(e.reason, ssl.SSLError):
            out({"ok": False, "error": "tls verify failed"}, 1)
        out({"ok": False, "error": "unreachable"}, 1)
    except ssl.SSLError:
        out({"ok": False, "error": "tls verify failed"}, 1)
    except Exception:
        out({"ok": False, "error": "unreachable"}, 1)
    out({"ok": True, "id": int(req_id), "action": verb}, 0)


def main():
    if not URL or not API_KEY:
        die("not configured")

    _start_deadline(POLL_DEADLINE_SEC)

    if len(sys.argv) > 1 and sys.argv[1] in ("approve", "decline"):
        act(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else "")

    counts = api_or_die("/api/v1/request/count")
    if not isinstance(counts, dict):
        counts = {}
    raw_pending = counts.get("pending")
    try:
        pending = max(0, int(raw_pending)) if raw_pending is not None and not isinstance(raw_pending, bool) else 0
    except (TypeError, ValueError):
        pending = 0

    if pending == 0:
        # Prune so a request approved elsewhere cannot re-notify if it somehow
        # returns to pending, and so the file tracks the queue rather than growing.
        save_json(SEEN_FILE, [])
        print(json.dumps({"ok": True, "pending": 0, "requests": [], "truncated": False,
                          "endpoint": current_endpoint()}))
        return

    data = api_or_die("/api/v1/request?filter=pending&sort=added&take=%d" % MAX_ITEMS)
    raw_results = data.get("results") if isinstance(data, dict) else None
    if not isinstance(raw_results, list):
        raw_results = []
    # Enforce MAX_ITEMS before processing: a server ignoring `take` must never
    # trigger unbounded detail lookups, notifications, or UI rows.
    over_limit = len(raw_results) > MAX_ITEMS
    pending = max(pending, len(raw_results))
    results = [r for r in raw_results[:MAX_ITEMS] if isinstance(r, dict)]

    titles = load_json(TITLES_FILE, {})
    if not isinstance(titles, dict):
        titles = {}
    titles_before = len(titles)
    out = []

    for r in results:
        media = r.get("media")
        if not isinstance(media, dict):
            media = {}
        tmdb_id = media.get("tmdbId")
        media_type = media.get("mediaType") or r.get("type") or "movie"
        if not isinstance(media_type, str):
            media_type = "movie"
        by = r.get("requestedBy")
        if not isinstance(by, dict):
            by = {}

        try:
            tmdb_num = int(tmdb_id) if tmdb_id is not None and not isinstance(tmdb_id, bool) else 0
        except (TypeError, ValueError):
            tmdb_num = 0

        if tmdb_num > 0:
            info = resolve_title(media_type, tmdb_num, titles)
            web = "%s/%s/%d" % (WEB_BASE, "tv" if media_type == "tv" else "movie", tmdb_num)
        else:
            info = {"title": "Unknown item", "year": "", "poster": "", "resolved": False}
            web = "%s/requests" % WEB_BASE

        out.append({
            "id": r.get("id"),
            "type": media_type,
            "title": info["title"],
            "year": info["year"],
            "poster": info["poster"],
            "seasons": season_label(r.get("seasons")),
            "requested_by": by.get("displayName") or by.get("username") or "someone",
            "created_at": r.get("createdAt") or "",
            "web_url": web,
        })

    if len(titles) != titles_before:
        save_json(TITLES_FILE, titles)

    ids = [o["id"] for o in out]
    seen_raw = load_json(SEEN_FILE, None)

    if seen_raw is None:
        # First run: adopt the existing backlog silently. Toasting a queue that
        # has been sitting there for days is noise, not news.
        save_json(SEEN_FILE, ids)
    else:
        seen = set(seen_raw) if isinstance(seen_raw, list) else set()
        fresh = [o for o in out if o["id"] not in seen]
        # The seen-set is always updated, even with notifications off, so turning
        # them on later announces what arrives next -- not the whole backlog.
        save_json(SEEN_FILE, ids)
        if fresh and NOTIFY:
            notify(fresh)

    print(json.dumps({
        "ok": True,
        "pending": pending,
        "requests": out,
        "truncated": pending > len(out) or over_limit,
        "endpoint": current_endpoint(),
    }))


if __name__ == "__main__":
    main()
