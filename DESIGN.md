# ky.seerr-requests — design

Bar widget that monitors Seerr requests awaiting approval, notifies when a
new one arrives, and opens each request in Seerr's web UI to review.

Verified against Seerr **3.4.1** on 2026-08-11. Seerr is the project formed by
merging Overseerr and Jellyseerr; the API paths below are unchanged from both.

## Why a bar widget and not a service

The request is "tell me when something needs approval and take me straight
there." A `bar-widget` is mounted at shell startup and runs its timer
continuously — the same way `ky.jellyfin-nowplaying` polls every 10s — so it
fires the notification, shows the live pending count badge, and gives each
pending request a popup row that opens directly in Seerr. A `service` plugin
would add nothing and remove the UI.

## Structure

Mirrors `ky.jellyfin-nowplaying`: one shell script owns all Seerr I/O, the
QML renders whatever the script prints. The script can be run and diffed over
SSH; the widget can only be checked by eye on the owner's screen.

```
manifest.json     bar-widget declaration + settings schema
backend.sh        config validation + 18s timeout wrapper around poll.py
poll.py           all Seerr read-only verified-HTTPS GET I/O, state caching, and toasts
SeerrService.qml  process lifecycle, watchdogs, defensive sanitization, state
Readiness.qml     thin timer shell around Readiness.js
Readiness.js      grace-window and retry-cadence state machine
Panel.qml         bar item + popup
README.md         setup and behavior
```

## Config

`~/.config/omarchy-seerr/config.json`, overridable via `$OMARCHY_SEERR_CONFIG`:

```json
{
  "url": "https://seerr.lan.example.com",
  "api_key": "...",
  "web_base": "https://seerr.example.com",
  "public_url": "https://seerr.example.com"
}
```

`url` is the primary API path used for polling. Every Seerr API endpoint (`url`
and `public_url`) requires verified HTTPS (TLS 1.2+ with CA chain and hostname
verification) before `X-Api-Key` is written; plain `http://` is never permitted
— not even on loopback — because Seerr's API key has administrator access and a
loopback address does not authenticate the listening service or tunnel.
Environment proxies (`HTTP_PROXY`/`HTTPS_PROXY`) are ignored and proxied
requests are refused, and configured URLs reject userinfo, query, fragment,
control characters, and out-of-range ports. `web_base` is strictly for browser
links (validated as `https://`), so a click lands somewhere reachable away from
home instead of a LAN address; it falls back to `url` when unset and never
receives API requests or `X-Api-Key`.

`public_url` is an optional, explicit API fallback, same design as the NZBGet
and Navidrome plugins: read-only polls try LAN first with a short timeout and
public only on failure, remembering the choice (and its canonical origin digest)
in `~/.local/state/omarchy-seerr/endpoint.json` for 10 minutes so a poll away
from home does not pay the LAN timeout every minute. Failover is a single
bounded iterative pass of at most one attempt per unique endpoint (`[public,
lan]` when sticky-public is valid, else `[lan, public]`) for `GET` requests
only, so an unwritable `endpoint.json` can never trigger recursion or misreport
`endpoint`. Failover requires an explicit `public_url` — omitting it (or setting
it to `null`/`""`) disables failover and never falls back to `web_base`. All
network calls in `poll.py` are strictly read-only `GET`
requests; there are no write/POST endpoints in the plugin, and auth failures
never fail over — retrying a bad key against the public edge is how you get
banned by your own rate limiter.

Auth is the `X-Api-Key` header, not Jellyfin's `MediaBrowser Token=` scheme.

`backend.sh` opens the config path once and verifies on the opened descriptor
(`fstat`) that it is a regular file owned by the current effective UID with
private permissions (`0600` or `0400`, refusing broader permissions or another
owner with `unsafe config permissions` before reading any bytes) and within the
64 KiB size cap. It then validates that the four fields (`url`, `api_key`,
`web_base`, `public_url`) are strings (or `null` for optional fields) with no
`\r`, `\n`, or `\x00`, reads the four fields one per line, and guards each on its
own. That is deliberate, and the reason is a bug this plugin shipped: a
space-separated `read -r URL API_KEY WEB_BASE` collapses whitespace runs, so a
config with no `api_key` shifted `web_base` into its place, passed the non-empty
check, and sent a URL as the credential. The server answered 401 and the widget
said **auth failed** — pointing at a credential problem that did not exist while
the real fault, a malformed config, went unnamed. Misreporting a fault is worse
than reporting none: it sends the reader somewhere there is nothing to find.
`bash backend-config.test.sh` covers the parse table against a stub server,
including proving that the key on the wire is the key in the file.

Every Text element in every `.qml` file sets `textFormat: Text.PlainText`: titles
and requester names come from Seerr, and Qt's default AutoText would read a
markup-looking string as rich text. `bash plain-text.test.sh` enforces it.

## Polling: two tiers

`GET /api/v1/request/count` returns counts only:

```json
{"total":141,"pending":2,"approved":48,"declined":1,...}
```

That is the whole badge. It runs on the interval timer (default 60s) and is one
small request. The expensive path — the full pending list plus per-title
resolution — runs only when `pending > 0`; when `pending == 0`, `poll.py` prunes
`seen.json` and returns immediately without fetching `/api/v1/request`. Both
`/api/v1/request/count` (dict with non-negative integer `pending`) and
`/api/v1/request` (dict with list `results`) are validated strictly so malformed
responses fail as `invalid response` instead of looking like an empty queue.

### The N+1, and why it is bounded

A Seerr request object carries `media.tmdbId` but **no title**:

```json
{"id":42,"status":1,"type":"movie","createdAt":"2026-08-09T13:38:48.000Z",
 "media":{"tmdbId":10331,"mediaType":"movie"},"requestedBy":{"displayName":"user"}}
```

Titles and posters need a follow-up `GET /api/v1/movie/{tmdbId}` or
`/api/v1/tv/{tmdbId}` each, returning `title`/`name`, `releaseDate`,
`posterPath`. That is one extra call per *pending* item, not per request in the
database — 2 today, and a queue large enough to matter is a queue you would have
already cleared.

`poll.py` caches resolved titles by tmdbId in
`~/.local/state/omarchy-seerr/titles.json` (capped at 500 entries, with cached
entries validated on load), so a request sitting pending for a day is resolved
once rather than 1,440 times. Cache entries are immutable (a film's title and
year do not change) and keyed `<mediaType>:<tmdbId>`. Poster paths are validated
against `/[A-Za-z0-9_.-]{1,128}` (no `..`), and emitted text fields are
sanitized and length-capped in both `poll.py` and `SeerrService.qml`. `Panel.qml`
does not instantiate request delegates or poster `Image` elements while the
popup is closed (`root.opened === false`), and fetching poster thumbnails from
`https://image.tmdb.org` is opt-in (`showPosters`, default `false`) so
background polls and default popup opens send zero requests to TMDB. When
`showPosters` is enabled and the popup is open, `SeerrService.qml` invokes
`backend.sh fetch-posters` (pre-config, without `SEERR_API_KEY`, reading the
pending poster list from `0600` `pending_posters.json` so media identifiers
never appear in `argv`), which fetches `w185` images over verified HTTPS (no
proxies, no redirects, allowed `Content-Type` and `identity`
`Content-Encoding`, `12s` deadline, `4s` per-poster timeout, `SIGTERM`
cancellation) with a hard `256 KiB` byte cap, strict pure-Python JPEG/PNG/WebP
sanitization (bounded PNG `IDAT` zlib decompression, stripping all
EXIF/ICC/comment/ancillary metadata, rejecting animated PNG/WebP, SVG, and GIF,
and `<= 1024×1024` / `<= 512K` pixel caps), and atomic `0600` writes of the
sanitized bytes into `~/.local/state/omarchy-seerr/posters/` (capped at 100
files and `16 MiB` total via LRU eviction, re-verified verbatim on read).
`backend.sh fetch-posters` returns `{ok, posters, failed, complete}` so
`SeerrService.qml` records failed URLs, runs bounded continuation passes (up to
`maxPosterPasses: 4`) only when cut short by deadline, and clears
in-memory `posterFiles` when the popup closes or opts out. `Panel.qml` only
ever passes validated local cache `file://` URIs to `Image.source` (never remote
`http://`/`https://` URLs), so Qt Quick never buffers unbounded CDN responses
inside the shell process.

Both the requested page size (`MAX_ITEMS = 50`) and the whole-operation
monotonic deadline (`POLL_DEADLINE_SEC = 14.0`, backed by OS `SIGALRM`) are
enforced client-side: `poll.py` slices `results` to `MAX_ITEMS` before making any
detail lookup or notification, enforces the single monotonic deadline across DNS
resolution, TCP connect, TLS handshake, request send, response headers, response
body, and desktop notification IPC (falling back to cached or `TMDB <id>` entries if detail
lookups exhaust the budget), `backend.sh` wraps `poll.py` in `timeout
--foreground -k 2 18` (emitting clean timeout JSON on exit 124/137 or `SIGTERM`),
and `SeerrService.qml` enforces the same 50-item cap on rendered UI rows plus
20s `pollWatchdog` / `notifyWatchdog` / `cancelWatchdog` / `posterWatchdog`
timers (with an `onExited` fallback and `refreshQueued` so a refresh requested
mid-poll runs as soon as the active poll finishes).

## Notifications

New pending request IDs are sent directly over the user's local `AF_UNIX` D-Bus
session bus (`DBUS_SESSION_BUS_ADDRESS` or `$XDG_RUNTIME_DIR/bus`, with
`SO_PEERCRED` peer-UID verification) via `org.freedesktop.Notifications.Notify`
(`app_name="Seerr"`, `urgency=normal`, `summary="Request needs approval"`).
`poll.py` never spawns `notify-send` or any helper process, so requester names
and media details never appear in process arguments. Notifications are capped
at 5 per poll (collapsing any overflow into a single summary toast), bounded by
the poll/notify deadlines, with control characters stripped, `<`/`>`/`&` escaped,
and body capped at 300 characters:

> **Request needs approval** — user requested Night of the Living Dead (1968)

The widget decouples network polling from notification delivery so toggling
`notifyOnNew` off cannot leak details from an in-flight poll or multi-toast
burst:

1. `SeerrService.qml` never invokes `--notify`. When `notifyOnNew` is enabled, it
   starts `backend.sh --stage-notify <session> <epoch>` (`pollNotifyEpoch`),
   which validates `(session, epoch)` pre-network, holds `LOCK_SH` on
   `.notify_cancel.lock` (`0600`) across the fail-closed `notify_cancel.json`
   check and staged file write, and stages up to 5 sanitized bodies with a
   single-use 32-hex `notify_token` (`expires_at`: 30s) bound to
   `(token, session, epoch)` in `pending_notify.<hash>.json` (`0600`) without
   touching D-Bus.
2. When the poll finishes, `SeerrService.qml` checks
   `svc.notifyOnNew && svc.pollNotifyEpoch === svc.notifyEpoch` *after* the
   HTTP round-trip. Only if still opted in at that same epoch does it launch
   `notifyProc` (`backend.sh dispatch-notify <token> <session> <epoch>`, passing
   only opaque hex/decimal arguments — never titles or requester names);
   otherwise it invokes `cancel-notify` to persist opt-out and prune matching
   staged deliveries.
3. Turning `notifyOnNew` off increments `notifyEpoch`, records `optOutEpoch`,
   clears any queued token, terminates an active `notifyProc` (`SIGTERM`), and
   runs `backend.sh cancel-notify <session> <optOutEpoch>` (bounded by a 20s
   `cancelWatchdog` in `SeerrService.qml`) to serialize the `notify_cancel.json`
   read, monotonic merge, and atomic write under `fcntl.flock(..., LOCK_EX)` on
   `.notify_cancel.lock` (`0600`, `O_NOFOLLOW`, owner/regular verified, bounded by
   `NOTIFY_DEADLINE_SEC`), surfacing `notify cancel failed` with non-zero exit if
   the marker or lockfile cannot be verified or persisted rather than
   overwriting unreadable state, and pruning staged deliveries matching
   `(session, <= optOutEpoch)` without discarding other sessions or newer epochs.
4. `dispatch-notify` and `cancel-notify` run in `backend.sh` *before* loading
   `config.json`, so they never read config files or receive `SEERR_API_KEY`.
   `dispatch-notify` atomically claims its own `(token, session, epoch)`-bound
   staged file via an in-directory `os.rename()` to a unique `.claim` name
   (so concurrent workers cannot duplicate or discard each other's deliveries),
   verifies the bound `token`, `session`, and `epoch` inside the payload, and
   re-checks live opt-out state (fail-closed) before D-Bus connect and — while
   holding `LOCK_SH` on `.notify_cancel.lock` (creating it `0600` if absent) —
   across the final opt-out check and each individual `Notify` D-Bus socket
   send/reply (propagating `NotifyCancelled` / `PollTimeout` straight out of
   preference reads and lock waits so cancellation is never swallowed). Because
   `LOCK_SH` stays held through the D-Bus send, a concurrent `cancel-notify`
   (`LOCK_EX`) cannot record opt-out between the final check and the send while
   private request details are still transmitted.

Seen IDs persist to `~/.local/state/omarchy-seerr/seen.json`. Without that, every
shell restart re-toasts every pending request — the behavior that gets a plugin
uninstalled. IDs are pruned from `seen.json` once they leave the pending set, so
the file tracks the queue rather than growing without bound.

First run after install seeds `seen.json` silently instead of toasting the
existing backlog.

## Bar states

| State | Bar shows |
|-------|-----------|
| 0 pending | hidden (configurable: dimmed logo, no badge) |
| n pending | logo + accent-coloured badge with the count, `99+` above 99 |
| failing < 45s, nothing known yet | hidden — the boot case, before the first poll lands |
| failing < 45s, queue known | unchanged: last known count, unmarked — only the hover tooltip flags it as stale |
| not configured / bad config / unsafe config permissions | dimmed logo + red `!` badge, popup explains the fix |
| unreachable / auth failed for 45s | dimmed logo + red `!` badge, popup names which |

Failure must not render as "no requests." A dead API key looking identical to a
quiet queue is the failure mode that matters here — it fails silently and stays
failed. So a fault changes *both* the colour and the glyph, and keeps its width
in the bar rather than collapsing to zero the way an empty queue does.

## The grace window

The bar starts about ten seconds before WiFi associates, so the first poll of
every boot fails. Rendering that is a lie with a red badge on it.

`Readiness.qml` (logic in `Readiness.js`, tested with `node Readiness.test.js`)
holds the rule, and it is uniform — there is no startup special case. While a
poll is failing it retries every **5s** instead of the configured interval, and
reports a **fault only after 45s of continuous failure**. One success anywhere in
that window resets the clock. So a boot is quiet, a blip is quiet, and a genuinely
dead server still speaks up within a minute.

The 45s is measured as real elapsed time, accumulated one poll at a time with
each interval sanity-checked against the delay that was actually scheduled. It
has to be: `systemd-timesyncd` makes its first correction inside this very
window, and a suspend moves the clock by hours. A step forward is credited as one
scheduled interval rather than an hour, so it cannot manufacture a fault; a step
backward is credited the same way, so it cannot hide one.

A widget that already holds data keeps showing it through a failing poll,
unmarked — only the hover tooltip flags it as stale until 45s makes it a fault,
at which point the popup says so explicitly. Only a widget with nothing to show
hides while undecided — which is the boot case, and never a mid-session one.

### Why a badge and not text beside the icon

`BarIconButton` hides its glyph `Text` whenever `iconComponent` is non-null
(`BarIconButton.qml:32`), and the button is a fixed square slot
(`fixedWidth: slotSize`). There is no room beside the logo, so the count rides on
top of it.

### Theme colours

The `bar` object handed to a widget carries `foreground`, `urgent` and
`fontFamily`, but **not** `background` or `accent`. Reading those off it yields
`undefined`, which QML assigns as black and reports only as a runtime warning —
a widget that looks broken with nothing in the log to explain it. Both come from
the `Color` singleton instead.

## Reviewing requests (read-only design)

Seerr's `POST /api/v1/request/<id>/approve` offers no server-side conditional or
`If-Match` revision check, and pending requests (both TV seasons and a movie's
server, profile, root folder, or tags) remain mutable via
`PUT /api/v1/request/:id` independently of the requester's permissions. Rather
than issue unconditional state-changing requests from a bar popup, this plugin
is strictly read-only (`GET`-only):

- `poll.py` only issues `GET` requests (`/api/v1/request/count`,
  `/api/v1/request`, `/api/v1/movie/:id`, `/api/v1/tv/:id`) and formats all
  requested seasons (`S1-S5` contiguous ranges, bounded to `MAX_SEASONS_LEN`)
  for display in the popup and desktop notifications.
- `backend.sh` and `poll.py` refuse write commands (`approve`, `decline`, or any
  unrecognized argument) pre-network with `unknown command`.
- `Panel.qml` provides no inline mutation controls: clicking a request title or
  its **Review in Seerr** button opens that request's validated `web_url` in the
  browser via `Qt.openUrlExternally(...)` so the decision happens inside Seerr's
  own web UI.

## Settings schema

| Key | Type | Default | Range |
|-----|------|---------|-------|
| `refreshIntervalSec` | integer | 60 | 15–600 |
| `notifyOnNew` | boolean | true | |
| `hideWhenEmpty` | boolean | true | |
| `showPosters` | boolean | false | |

## Out of scope

- Browsing non-pending requests — that is what the Seerr web UI is for.
- Issues, users, and settings surfaces.
- Modifying request state (`approve`, `decline`, `PUT`, or creating requests) —
  all review and approval actions belong in Seerr's web UI.
