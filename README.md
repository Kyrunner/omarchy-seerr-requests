# Seerr Requests

Omarchy bar widget for the Seerr approval queue. Notifies when a request
arrives, shows what is waiting, and opens each request in Seerr to review.

Hidden while the queue is empty, so it costs no bar space on a quiet day.

![Seerr Requests in the Omarchy bar](preview.png)

## Install

```bash
omarchy plugin add https://github.com/Kyrunner/omarchy-seerr-requests.git --enable
```

## Setup

Create `~/.config/omarchy-seerr/config.json`:

```json
{
  "url": "https://seerr.lan.example.com",
  "api_key": "PASTE_KEY_HERE",
  "web_base": "https://seerr.example.com",
  "public_url": "https://seerr.example.com"
}
```

Replace only the values on the right of each colon — the field names must
stay exactly as written. Get the key from Settings → General → API Key in Seerr.

`chmod 600` it — keep your Seerr API key private. `backend.sh` validates ownership and private permissions (`0600` or `0400`) on the opened file before reading the key, and refuses the config with `unsafe config permissions` otherwise.

| Key | Meaning |
|-----|---------|
| `url` | Primary API endpoint (LAN or loopback; polled all day). Must be verified `https://` for every address (including loopback) — plain `http://` is never permitted, because Seerr's API key has administrator access and a loopback address does not authenticate the listening service or tunnel. For a single public endpoint, set `url` to it and omit `public_url`. |
| `api_key` | Seerr API key (Settings → General → API Key). Note that Seerr's API key grants administrator access on the server even though this plugin only issues read-only `GET` requests — keep `config.json` owned by your user with `chmod 600` (enforced on open; `0600` or `0400` only) and use verified `https://` for all endpoints. |
| `web_base` | Optional. Address used strictly for browser links, so a click works away from home. Must be `https://` (no userinfo, query, or fragment). Never used for API polling and never receives `api_key`. Defaults to `url`. |
| `public_url` | Optional. Explicit verified `https://` API fallback used only when `url` is unreachable, so the widget keeps working away from home. Both `url` and `public_url` enforce TLS 1.2+ with CA chain and hostname verification before `X-Api-Key` is ever sent (install any private/LAN CA into the system trust store, e.g. `trust anchor`); environment proxies (`HTTP_PROXY`/`HTTPS_PROXY`) are ignored, redirects are refused, replies over 4 MiB are dropped, responses are capped to 50 items before processing (and 5 desktop notifications per poll), and each poll is bounded by a whole-worker deadline (`14s` in `poll.py`, `18s` `timeout` in `backend.sh`, and `20s` poll watchdog in the widget). Disabled by default (unset, `null`, or `""` never falls back to `web_base`) — set `public_url` explicitly if you want API failover outside the LAN. |

With an explicit `public_url`, read-only polls try the LAN endpoint first and the public
one only on failure. That order matters: this widget polls all day, and pointing
that at a public edge with a rate limiter or an IP-ban daemon is how you lock
yourself out of your own server. After a fallback it stays on the public endpoint
for 10 minutes, then re-probes the LAN — so coming home restores the fast path on
its own. Because all endpoints require verified HTTPS (never plain HTTP, even on
loopback), automatic re-probing on another network fails TLS verification before
sending the API key and falls back cleanly to `public_url`. The popup shows
`remote` while on that path. A wrong API key never fails over: it is reported as
`auth failed` from the first address that answers.
The plugin is strictly read-only (`GET`-only): because Seerr's `POST
/api/v1/request/<id>/approve` has no server-side conditional check and pending
requests can still be edited via `PUT` before approval, reviewing, approving,
and declining all happen in Seerr's web UI rather than inline from the bar.

Then enable it:

```bash
omarchy plugin enable ky.seerr-requests
```

## Using it

| | |
|---|---|
| Bar | Seerr logo with a count badge — how many need approval. Hidden at zero. |
| Bar, red `!` | Dimmed logo, red badge: something has been wrong for 45s straight. Open the popup, it names which. |
| Click | Open the queue |
| Click title or Review button | Open that request in Seerr to review, approve, or decline |
| Middle-click | Refresh now |
| `r` in popup | Refresh now |
| `Esc` | Close |

A failure is silent until it has lasted 45 seconds. Inside that window the poll
retries every 5s and the widget keeps showing the last known queue, unmarked —
only the hover tooltip notes it's stale; if it has nothing yet — the usual case
at boot, since the bar starts before WiFi associates — it shows nothing at all.
Only 45s of *continuous* failure earns the red `!`, marks the popup itself
last-known, and one good poll clears it.

## Settings

In the bar widget's settings (or `bar.layout` in `shell.json`):

| Key | Default | |
|-----|---------|---|
| `refreshIntervalSec` | 60 | 15–600 |
| `notifyOnNew` | true | Desktop notification when a new request appears (toggling off immediately cancels pending or in-flight notifications and re-checks live opt-out state before every D-Bus `Notify`) |
| `hideWhenEmpty` | true | Off keeps a dim widget in the bar at zero pending |
| `showPosters` | false | Opt-in: fetch poster thumbnails from TMDB (`https://image.tmdb.org`) while the popup is open |

**Poster privacy & memory safety:** Background polls only talk to your
configured Seerr server and never fetch posters while the popup is closed.
Poster thumbnails are disabled by default (`showPosters: false`). Enabling
`showPosters` causes the popup — only when open — to run `backend.sh
fetch-posters` out-of-process (without reading `config.json` or `api_key`, and
aborting cleanly on `SIGTERM` when the popup closes or opts out, which also
clears in-memory poster URIs) to fetch `w185` thumbnails from TMDB
(`https://image.tmdb.org/t/p/w185/...`) over verified HTTPS (no proxies, no
redirects, `12s` deadline), enforcing a `256 KiB` response byte cap, allowed
`Content-Type`/`Content-Encoding`, and strict pure-Python JPEG/PNG/WebP image
sanitization (bounded PNG `IDAT` zlib decompression, stripping all
EXIF/ICC/comment/ancillary metadata chunks, rejecting animated PNG/WebP, SVG,
and GIF, and `1024×1024` / `512K`-pixel caps) before caching sanitized `0600`
bytes in `~/.local/state/omarchy-seerr/posters/`. QML `Image` only ever loads
validated local cache files — never remote URLs — so Qt never buffers
unbounded CDN responses in shell memory. Large initial batches resume safely
via bounded continuation passes (`posters`/`failed`/`complete`). Enabling
`showPosters` sends the poster path for each displayed request and your client
IP address to TMDB.

## Dependencies

Everything here is already present on a stock Omarchy install:

| | |
|---|---|
| Seerr | The server this talks to. Developed against **3.4.1**. Seerr is the merged successor to Overseerr and Jellyseerr; older Jellyseerr installs should migrate first. |
| `bash`, `timeout` | Config wrapper and outer 18s worker deadline (`timeout` from GNU coreutils; falls back to direct `exec` if absent) |
| `python3` | All read-only verified-HTTPS `GET` calls, JSON parsing, state caching, and direct session D-Bus notification dispatch. Standard library only — nothing to `pip install`. |
| `Desktop notifications` | Any Freedesktop `org.freedesktop.Notifications` daemon on the user's session D-Bus (`DBUS_SESSION_BUS_ADDRESS` or `$XDG_RUNTIME_DIR/bus`). `poll.py` speaks directly to the session D-Bus Unix socket (never spawning `notify-send`, so requester and media details never appear in process arguments). The widget decouples polling from notification dispatch (`--stage-notify` → post-poll live preference check → `dispatch-notify` / `cancel-notify`), so turning `notifyOnNew` off immediately invalidates in-flight polls and checks opt-out state before each `Notify`. Missing a daemon degrades cleanly to no toasts rather than breaking the poll. |

The bar icon is an SVG, which needs `qt6-svg` — already a hard dependency of
`quickshell`, so if the Omarchy shell runs at all, this renders.

## Removing it

```bash
omarchy plugin remove ky.seerr-requests
rm -rf ~/.config/omarchy-seerr ~/.local/state/omarchy-seerr
```

The plugin only ever writes inside `~/.local/state/omarchy-seerr/`. It reads its
config and never edits it, and it touches no other file on your system.

## Debugging

`backend.sh` is the only thing that talks to Seerr, so it can be run
directly over SSH:

```bash
./backend.sh                                              # poll; prints the state as JSON (includes endpoint)
./backend.sh --notify                                     # one-shot CLI poll and immediate D-Bus notification
```

Write commands (such as `approve` or `decline`) and unrecognized arguments are
refused pre-network with `unknown command` — all request approvals and declines
go through Seerr's web UI. Internally the widget uses `--stage-notify`,
`dispatch-notify`, `cancel-notify`, and `fetch-posters` (`dispatch-notify`,
`cancel-notify`, and `fetch-posters` never read `config.json` or receive
`api_key`). Failures are distinct on purpose
— `not configured`, `bad config`, `unsafe config permissions`, `url must be https`, `public_url must be
https`, `unreachable`, `auth failed`, `tls verify failed`, `invalid response`,
`poll timed out`, `timed out`, `unknown command`, `invalid notify stage`,
`invalid notify dispatch`, `invalid notify cancel`, `notify cancel failed`,
`poster fetch failed`, `poster fetch timed out`, `http 500` — because a dead
API key or broken server must never render as an empty queue.

State lives in `~/.local/state/omarchy-seerr/`:

- `seen.json` — request IDs already announced. Delete it to re-announce the
  current queue once.
- `titles.json` — tmdbId → title/year/poster cache (capped at 500 entries). Safe
  to delete; it refills.
- `pending_posters.json` — bounded list (`0600`, max 50 entries) of validated
  poster paths for the current pending queue, read by `fetch-posters` without
  exposing media identifiers in process arguments. Safe to delete; refills on
  the next poll.
- `posters/` — private (`0700`) local thumbnail cache (`0600` sanitized files,
  capped at 100 entries / `16 MiB` total via LRU eviction and re-verified
  verbatim on read, each `<= 256 KiB`, static stripped JPEG/PNG/WebP,
  `<= 1024×1024` and `<= 512K` pixels) populated only when `showPosters` is
  enabled and the popup is open. Safe to delete; refills on demand.
- `endpoint.json` — remembers the LAN vs `public_url` choice for 10 minutes. Safe
  to delete; the next poll re-probes `url` first.
- `pending_notify.<hash>.json` — transient staged notification file (`0600`,
  30s TTL) keyed by a random 32-hex single-use token and bound to its original
  `(session, epoch)`; atomically claimed once via in-directory `rename` by
  `dispatch-notify` (and pruned for matching `(session, <= epoch)` by
  `cancel-notify`) so concurrent workers cannot duplicate or discard each
  other's deliveries.
- `notify_cancel.json` (plus `.notify_cancel.lock`, `0600`) — per-session
  monotonic opt-out epoch checked fail-closed before staging and before each
  D-Bus `Notify` (propagating cancellation signals without swallowing them).
  `cancel-notify` serializes the marker read, merge, and atomic write across
  concurrent helpers via `fcntl.flock(..., LOCK_EX)` on `.notify_cancel.lock`
  (bounded by `NOTIFY_DEADLINE_SEC`, failing closed with `notify cancel failed`
  on lock, symlink, or parse errors rather than overwriting unreadable state),
  while staging and each `dispatch-notify` D-Bus `Notify` hold `LOCK_SH` across
  the final opt-out check and the write/send itself so a concurrent
  `cancel-notify` cannot record opt-out after the final check while a
  notification is still being sent.

## Design

See [DESIGN.md](DESIGN.md) for why this is a bar widget rather than a service,
how the two-tier polling works, and where the N+1 on title lookups comes from.

## Icon

`seerr.svg` is from [dashboard-icons](https://github.com/homarr-labs/dashboard-icons)
(Apache-2.0 — see `LICENSE-APACHE-2.0`), where it is the `seerr` icon. The alternative `jellyseerr` icon in
that set is a purple jellyfish, near-identical to the Jellyfin widget sitting
beside it in this bar — and two purple jellyfish next to each other tell you
nothing apart. The orb is also the correct mark now that the project is Seerr.
Plugin code is MIT — see `LICENSE`.

## Preview image

`preview.png` shows *Night of the Living Dead* (1968) (with `showPosters`
enabled), which is in the public domain in the US — its original release prints
omitted the copyright notice, so neither the film nor its poster art is under
copyright. No studio artwork is reproduced anywhere in this repository.
