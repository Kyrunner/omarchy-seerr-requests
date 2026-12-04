# Seerr Requests

Omarchy bar widget for the Seerr approval queue. Notifies when a request
arrives, shows what is waiting, and approves or declines it without opening a
browser.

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

`chmod 600` it — the API key can approve requests.

| Key | Meaning |
|-----|---------|
| `url` | Primary API endpoint (LAN or loopback; polled all day). Must be verified `https://` for any non-loopback address — plain `http://` is permitted only for loopback (`127.0.0.0/8`, `::1`), enforced on the socket before the API key is sent. For a single public endpoint, set `url` to it and omit `public_url`. |
| `api_key` | Seerr API key. Needs approve/decline rights. |
| `web_base` | Address used only for browser links, so a click works away from home. Must be `https://` or loopback `http://` (no userinfo, query, or fragment). Defaults to `url`. |
| `public_url` | Optional. Verified `https://` API address used only when `url` is unreachable, so the widget keeps working away from home. Both `url` (non-loopback) and `public_url` enforce TLS 1.2+ with CA chain and hostname verification (install any private/LAN CA into the system trust store, e.g. `trust anchor`); environment proxies (`HTTP_PROXY`/`HTTPS_PROXY`) are ignored, redirects are refused, replies over 4 MiB are dropped, responses are capped to 50 items before processing (and 5 desktop notifications per poll), and each operation is bounded by a whole-worker deadline (`14s` for polls and `12s` for approve/decline actions in `poll.py`, `18s` `timeout` in `backend.sh`, and `20s` poll/action watchdogs in the widget). Defaults to `web_base`; set it to `""` if Seerr must never be polled from outside the LAN. |

With a public address, read-only polls try the LAN endpoint first and the public
one only on failure. That order matters: this widget polls all day, and pointing
that at a public edge with a rate limiter or an IP-ban daemon is how you lock
yourself out of your own server. After a fallback it stays on the public endpoint
for 10 minutes, then re-probes the LAN — so coming home restores the fast path on
its own. Because unattended non-loopback endpoints require verified HTTPS (never
plain HTTP to private LAN IPs), automatic re-probing on another network fails
TLS verification before sending the API key and falls back cleanly to
`public_url`. The popup shows `remote` while on that path. A wrong API key never
fails over: it is reported as `auth failed` from the first address that answers.
Approve and decline POSTs never fail over across origins and never choose a
destination from current configuration or cached state: every action (both from
the widget and from the CLI) requires the exact `endpoint` (`lan` or `public`),
32-hex `origin_id` digest, and 32-hex `request_hash` state fingerprint returned
by the poll, verifies the active origin and live request state (`GET
/api/v1/request/<id>` status, seasons, `is4k`, media, requester, `updatedAt`, and
target server/profile) still match before sending the POST (`request changed`
otherwise), leaves mutable requests (all TV requests — whose seasons a requester
can edit while pending — plus non-movie requests and movie requests by users
holding Seerr's `REQUEST_ADVANCED` permission bit) to Seerr's native web review
flow (`approvable: false` in the widget, refused pre-POST in `poll.py` because
Seerr's `POST /approve` has no server-side compare-and-swap precondition), and
verifies after the POST that the returned `id`, `status` (`2` for approve, `3`
for decline), and approved scope (`seasons`, `is4k`, `media`) match what was
reviewed (`approved request changed` otherwise). `Decline` stays enabled
in-widget for all request types.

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
| ✓ / ✗ | Approve standard movie requests / decline any request, in place (TV & mutable requests approve in Seerr) |
| Click a title | Open that request in Seerr |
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
| `notifyOnNew` | true | Desktop notification when a new request appears |
| `hideWhenEmpty` | true | Off keeps a dim widget in the bar at zero pending |
| `showPosters` | false | Opt-in: fetch poster thumbnails from TMDB (`https://image.tmdb.org`) while the popup is open |

**Poster privacy:** Background polls only talk to your configured Seerr server
and never fetch posters while the popup is closed. Poster thumbnails are
disabled by default (`showPosters: false`). Enabling `showPosters` causes the
popup — only when open — to fetch `w185` poster images directly from TMDB
(`https://image.tmdb.org/t/p/w185/...`), which sends the poster path for each
displayed request and your client IP address to TMDB.

## Dependencies

Everything here is already present on a stock Omarchy install:

| | |
|---|---|
| Seerr | The server this talks to. Developed against **3.4.1**. Seerr is the merged successor to Overseerr and Jellyseerr; older Jellyseerr installs should migrate first. |
| `bash`, `timeout` | Config wrapper and outer 18s worker deadline (`timeout` from GNU coreutils; falls back to direct `exec` if absent) |
| `python3` | All HTTP/HTTPS calls, JSON parsing, state caching, and approve/decline actions. Standard library only — nothing to `pip install`. |
| `libnotify` | `notify-send`, for the new-request toast. Missing it degrades to no toasts rather than breaking the poll. |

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
./backend.sh                                              # poll; prints the state as JSON (includes endpoint, origin_id, request_hash)
./backend.sh --notify                                     # poll, and toast anything newly pending
./backend.sh approve 140 lan <origin_id> <request_hash>   # approve request 140 matching that reviewed origin & state
./backend.sh decline 140 lan <origin_id> <request_hash>   # decline request 140 matching that reviewed origin & state
```

`approve` and `decline` require the `endpoint` (`lan` or `public`), the
32-character hex `origin_id`, and the 32-character hex `request_hash` from the
poll output — a bare request ID or missing fingerprint is refused pre-network
(`missing endpoint origin` / `missing request fingerprint`), and a live request
whose seasons, `is4k` flag, status, or target metadata changed since polling is
aborted before `POST` (`request changed`), and mutable requests (TV requests or
`REQUEST_ADVANCED` requester edits) are left to Seerr's web UI for approval.
Failures are distinct on purpose — `not configured`, `bad config`,
`unreachable`, `auth failed`, `tls verify failed`, `invalid response`, `missing
endpoint origin`, `missing request fingerprint`, `invalid request fingerprint`,
`endpoint changed`, `request changed`, `tv requests must be approved in Seerr`,
`mutable requests must be approved in Seerr`, `request must be approved in Seerr`,
`approved request changed`, `poll timed out`, `timed out`, `http 500` — because
a dead API key or broken server must never render as an empty queue.

State lives in `~/.local/state/omarchy-seerr/`:

- `seen.json` — request IDs already announced. Delete it to re-announce the
  current queue once.
- `titles.json` — tmdbId → title/year/poster cache (capped at 500 entries). Safe
  to delete; it refills.
- `endpoint.json` — remembers the LAN vs `public_url` choice for 10 minutes. Safe
  to delete; the next poll re-probes `url` first.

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
