// Owns the poll and parsed state (read-only; requests are reviewed in Seerr).
// Knows nothing about how any of it is drawn.
import QtQuick
import Quickshell.Io

Item {
  id: svc

  property int refreshIntervalSec: 60
  property bool notifyOnNew: true
  property bool postersEnabled: false
  readonly property string pluginDir: Qt.resolvedUrl(".").toString().replace("file://", "")

  // ---- state the panel reads ----
  property bool ok: false
  property string error: "starting"
  property int pending: 0
  property var requests: []
  property var posterFiles: ({})
  property bool truncated: false
  property bool stale: false          // last poll failed but we still have old data
  property string endpoint: ""        // "lan" or "public": which address answered

  // True only once a failure has persisted past the grace window, or when the
  // problem is a configuration one, which is never transient. Panels render
  // errors from this, not from !ok, so a cold boot stays quiet.
  readonly property bool faulted: readiness.faulted
                                  || svc.error === "not configured"
                                  || svc.error === "bad config"
                                  || svc.error === "unsafe config permissions"

  readonly property int count: requests ? requests.length : 0
  readonly property string barSummary: {
    if (!ok) return error
    if (pending === 0) return "nothing waiting"
    return pending === 1 ? "1 request needs approval" : pending + " requests need approval"
  }

  // Defensive cap matching poll.py's MAX_ITEMS, plus hard outer deadline
  // backstops above poll.py (14s poll / 10s notify / 12s poster) and backend.sh (18s timeout).
  readonly property int maxItems: 50
  readonly property int pollTimeoutMs: 20000
  readonly property int notifyTimeoutMs: 20000
  readonly property int posterTimeoutMs: 20000
  property bool ready: false
  readonly property string notifySession: makeSessionId()
  property int notifyEpoch: 0
  property int optOutEpoch: -1
  property int pollNotifyEpoch: -1
  property string queuedNotifyToken: ""
  property int queuedNotifyEpoch: -1
  property bool cancelQueued: false
  property bool pollTimedOut: false
  property bool pollHandled: false
  property bool refreshQueued: false
  property bool posterSyncQueued: false
  property bool posterTimedOut: false
  property var posterFailed: ({})
  property int posterSyncPasses: 0
  readonly property int maxPosterPasses: 4

  onPostersEnabledChanged: {
    svc.posterFailed = ({})
    svc.posterSyncPasses = 0
    if (svc.postersEnabled) {
      if (svc.ready) svc.syncPosters()
    } else {
      svc.posterFiles = ({})
      svc.posterSyncQueued = false
      if (posterProc.running) {
        posterWatchdog.stop()
        posterProc.running = false
      }
    }
  }

  onNotifyOnNewChanged: {
    svc.notifyEpoch += 1
    if (!svc.notifyOnNew) {
      svc.optOutEpoch = svc.notifyEpoch
      svc.queuedNotifyToken = ""
      svc.queuedNotifyEpoch = -1
      if (svc.ready) {
        if (notifyProc.running) {
          notifyWatchdog.stop()
          notifyProc.running = false
        }
        svc.runCancelNotify()
      }
    }
  }

  Component.onCompleted: {
    svc.ready = true
    if (!svc.notifyOnNew) {
      if (svc.optOutEpoch < 0) svc.optOutEpoch = svc.notifyEpoch
      svc.runCancelNotify()
    }
    if (svc.postersEnabled) {
      svc.syncPosters()
    }
  }

  Component.onDestruction: {
    pollWatchdog.stop()
    notifyWatchdog.stop()
    cancelWatchdog.stop()
    posterWatchdog.stop()
    if (poll.running) poll.running = false
    if (notifyProc.running) notifyProc.running = false
    if (posterProc.running) posterProc.running = false
  }

  function cleanText(val, maxLen) {
    if (val === null || val === undefined) return ""
    var s = String(val).replace(/[\x00-\x1f\x7f]+/g, " ").trim()
    return s.length > maxLen ? s.slice(0, maxLen) : s
  }

  function cleanPoster(val) {
    if (typeof val !== "string") return ""
    if (val.indexOf("..") !== -1) return ""
    return /^https:\/\/image\.tmdb\.org\/t\/p\/w185\/[A-Za-z0-9_.-]{1,128}$/.test(val) ? val : ""
  }

  function cleanPosterFile(val) {
    if (typeof val !== "string") return ""
    if (val.indexOf("..") !== -1) return ""
    if (/%(?:2e|2f|5c|00)/i.test(val)) return ""
    return /^file:\/\/\/[^\x00-\x1f\x7f?#\\]+\/omarchy-seerr\/posters\/[0-9a-f]{32}\.(jpg|png|webp)$/.test(val) ? val : ""
  }

  function cleanWebUrl(val) {
    if (typeof val !== "string") return ""
    var s = val.trim()
    if (/[\x00-\x1f\x7f\s]/.test(s)) return ""
    return /^https:\/\/[^/]/i.test(s) ? s : ""
  }

  function cleanEndpoint(val) {
    return (val === "lan" || val === "public") ? val : ""
  }

  function cleanNotifyToken(val) {
    return (typeof val === "string" && /^[0-9a-f]{32}$/.test(val)) ? val : ""
  }

  function makeSessionId() {
    var out = ""
    for (var i = 0; i < 4; i++) {
      out += ("00000000" + Math.floor(Math.random() * 0x100000000).toString(16)).slice(-8)
    }
    return out
  }

  function sanitizeItems(rawItems) {
    var out = []
    for (var i = 0; i < rawItems.length; i++) {
      var it = rawItems[i]
      if (!it || typeof it !== "object") continue
      var id = Number(it.id)
      if (!isFinite(id) || Math.floor(id) !== id || id <= 0) continue
      out.push({
        id: id,
        type: it.type === "tv" ? "tv" : "movie",
        title: cleanText(it.title, 200) || ("Request #" + id),
        year: cleanText(it.year, 10),
        poster: cleanPoster(it.poster),
        seasons: cleanText(it.seasons, 80),
        is4k: !!it.is4k,
        requested_by: cleanText(it.requested_by, 100) || "someone",
        created_at: cleanText(it.created_at, 40),
        web_url: cleanWebUrl(it.web_url)
      })
    }
    return out
  }

  Timer {
    id: pollWatchdog
    interval: svc.pollTimeoutMs
    running: false
    repeat: false
    onTriggered: {
      if (!poll.running) return
      svc.pollTimedOut = true
      svc.pollHandled = true
      svc.stale = svc.count > 0
      svc.ok = false
      svc.error = "poll timed out"
      readiness.failed()
      poll.running = false
    }
  }

  Timer {
    id: notifyWatchdog
    interval: svc.notifyTimeoutMs
    running: false
    repeat: false
    onTriggered: {
      if (notifyProc.running) notifyProc.running = false
    }
  }

  Timer {
    id: cancelWatchdog
    interval: svc.notifyTimeoutMs
    running: false
    repeat: false
    onTriggered: {
      if (cancelProc.running) cancelProc.running = false
    }
  }

  Timer {
    id: posterWatchdog
    interval: svc.posterTimeoutMs
    running: false
    repeat: false
    onTriggered: {
      if (!posterProc.running) return
      svc.posterTimedOut = true
      posterProc.running = false
    }
  }

  Process {
    id: poll
    command: ["bash", svc.pluginDir + "/backend.sh", "poll"]
    running: false
    onRunningChanged: {
      if (!running) {
        pollWatchdog.stop()
        if (svc.refreshQueued) {
          svc.refreshQueued = false
          Qt.callLater(svc.refresh)
        }
      }
    }
    onExited: function(exitCode, exitStatus) {
      pollWatchdog.stop()
      var code = exitCode
      Qt.callLater(function() {
        if (poll.running || svc.pollHandled || svc.pollTimedOut) return
        svc.pollHandled = true
        svc.stale = svc.count > 0
        svc.ok = false
        svc.error = (code === 124 || code === 137) ? "poll timed out" : "poll failed"
        readiness.failed()
        if (svc.refreshQueued) {
          svc.refreshQueued = false
          svc.refresh()
        }
      })
    }
    stdout: StdioCollector {
      onStreamFinished: {
        pollWatchdog.stop()
        if (svc.pollTimedOut) {
          svc.pollTimedOut = false
          svc.pollHandled = true
          return
        }
        svc.pollHandled = true
        var raw = this.text ? this.text.trim() : ""
        if (raw === "") { svc.stale = svc.count > 0; svc.ok = false; svc.error = "no output"; readiness.failed(); return }
        try {
          let d = JSON.parse(raw)
          svc.ok = !!(d && d.ok)
          svc.error = (d && d.error) ? svc.cleanText(d.error, 120) : ""
          if (d && d.ok) {
            var items = Array.isArray(d.requests) ? d.requests : []
            var overLimit = items.length > svc.maxItems
            var bounded = overLimit ? items.slice(0, svc.maxItems) : items
            var parsedPending = Number(d.pending)
            var ep = svc.cleanEndpoint(d.endpoint)
            var tok = svc.cleanNotifyToken(d.notify_token)
            svc.pending = (isFinite(parsedPending) && parsedPending >= 0) ? Math.floor(parsedPending) : 0
            svc.endpoint = ep
            svc.requests = svc.sanitizeItems(bounded)
            svc.prunePosterFiles(svc.requests)
            svc.truncated = !!d.truncated || overLimit
            svc.stale = false
            readiness.succeeded()
            if (svc.postersEnabled) {
              svc.syncPosters()
            }
            if (tok !== "") {
              if (svc.notifyOnNew && svc.pollNotifyEpoch === svc.notifyEpoch) {
                svc.dispatchNotify(tok, svc.pollNotifyEpoch)
              } else {
                if (svc.optOutEpoch < svc.pollNotifyEpoch) svc.optOutEpoch = svc.pollNotifyEpoch
                svc.runCancelNotify()
              }
            }
          } else {
            svc.stale = svc.count > 0   // keep last-known, mark it stale
            readiness.failed()
          }
        } catch (e) {
          svc.ok = false; svc.error = "unparseable"; svc.stale = svc.count > 0
          readiness.failed()
        }
      }
    }
  }

  Process {
    id: notifyProc
    running: false
    onRunningChanged: {
      if (!running) {
        notifyWatchdog.stop()
        if (svc.queuedNotifyToken !== "" && svc.notifyOnNew && svc.queuedNotifyEpoch === svc.notifyEpoch) {
          var nextTok = svc.queuedNotifyToken
          var nextEp = svc.queuedNotifyEpoch
          svc.queuedNotifyToken = ""
          svc.queuedNotifyEpoch = -1
          Qt.callLater(function() { svc.dispatchNotify(nextTok, nextEp) })
        } else {
          svc.queuedNotifyToken = ""
          svc.queuedNotifyEpoch = -1
        }
      }
    }
  }

  Process {
    id: cancelProc
    running: false
    onRunningChanged: {
      if (!running) {
        cancelWatchdog.stop()
        if (svc.cancelQueued) {
          svc.cancelQueued = false
          Qt.callLater(svc.runCancelNotify)
        }
      }
    }
  }

  Process {
    id: posterProc
    running: false
    onRunningChanged: {
      if (!running) {
        posterWatchdog.stop()
        if (svc.posterSyncQueued && svc.postersEnabled) {
          svc.posterSyncQueued = false
          Qt.callLater(svc.syncPosters)
        } else {
          svc.posterSyncQueued = false
        }
      }
    }
    stdout: StdioCollector {
      onStreamFinished: {
        posterWatchdog.stop()
        if (svc.posterTimedOut) {
          svc.posterTimedOut = false
          svc.markMissingPostersFailed()
          return
        }
        if (!svc.postersEnabled) return
        var raw = this.text ? this.text.trim() : ""
        if (raw === "") {
          svc.markMissingPostersFailed()
          return
        }
        try {
          let d = JSON.parse(raw)
          if (!d || !d.ok || !d.posters || typeof d.posters !== "object") {
            svc.markMissingPostersFailed()
            return
          }
          var wanted = {}
          var items = svc.requests || []
          for (var i = 0; i < items.length; i++) {
            if (items[i] && items[i].poster) wanted[items[i].poster] = true
          }
          var next = {}
          var cur = svc.posterFiles || {}
          for (var k in cur) {
            if (wanted[k]) {
              var existing = svc.cleanPosterFile(cur[k])
              if (existing) next[k] = existing
            }
          }
          var count = 0
          var added = 0
          for (var url in d.posters) {
            if (count >= svc.maxItems) break
            var cleanUrl = svc.cleanPoster(url)
            var cleanFile = svc.cleanPosterFile(d.posters[url])
            if (cleanUrl !== "" && cleanFile !== "" && wanted[cleanUrl]) {
              if (!next[cleanUrl]) added += 1
              next[cleanUrl] = cleanFile
              count += 1
            }
          }
          svc.posterFiles = next

          var nextFailed = {}
          var prevFailed = svc.posterFailed || {}
          for (var fk in prevFailed) {
            if (prevFailed[fk] && wanted[fk] && !next[fk]) nextFailed[fk] = true
          }
          if (Array.isArray(d.failed)) {
            var failedCount = 0
            for (var fi = 0; fi < d.failed.length && failedCount < svc.maxItems; fi++) {
              var fUrl = svc.cleanPoster(d.failed[fi])
              if (fUrl !== "" && wanted[fUrl] && !next[fUrl]) {
                nextFailed[fUrl] = true
                failedCount += 1
              }
            }
          }
          if (d.complete === true || added === 0) {
            for (var wi = 0; wi < items.length; wi++) {
              var wp = items[wi] ? svc.cleanPoster(items[wi].poster) : ""
              if (wp !== "" && !next[wp]) nextFailed[wp] = true
            }
          }
          svc.posterFailed = nextFailed

          if (d.complete === false && added > 0 && svc.postersEnabled && svc.posterSyncPasses < svc.maxPosterPasses) {
            if (posterProc.running) {
              svc.posterSyncQueued = true
            } else {
              Qt.callLater(svc.syncPosters)
            }
          }
        } catch (e) {
          // Poster fetch failures degrade cleanly to no thumbnails.
          svc.markMissingPostersFailed()
        }
      }
    }
  }

  function posterFileFor(url) {
    if (!svc.postersEnabled) return ""
    var key = cleanPoster(url)
    if (!key) return ""
    var map = svc.posterFiles
    if (!map || typeof map !== "object") return ""
    return cleanPosterFile(map[key])
  }

  function prunePosterFiles(items) {
    var wanted = {}
    for (var i = 0; i < items.length; i++) {
      if (items[i] && items[i].poster) wanted[items[i].poster] = true
    }
    var next = {}
    var cur = svc.posterFiles || {}
    for (var k in cur) {
      if (wanted[k]) {
        var cleaned = cleanPosterFile(cur[k])
        if (cleaned) next[k] = cleaned
      }
    }
    svc.posterFiles = next
  }

  function markMissingPostersFailed() {
    var items = svc.requests || []
    var cur = svc.posterFiles || {}
    var nextFailed = {}
    var prev = svc.posterFailed || {}
    for (var k in prev) {
      if (prev[k]) nextFailed[k] = true
    }
    for (var i = 0; i < items.length; i++) {
      var p = items[i] ? cleanPoster(items[i].poster) : ""
      if (p !== "" && !cleanPosterFile(cur[p])) {
        nextFailed[p] = true
      }
    }
    svc.posterFailed = nextFailed
  }

  function syncPosters() {
    if (!svc.postersEnabled) return
    var items = svc.requests || []
    var cur = svc.posterFiles || {}
    var failed = svc.posterFailed || {}
    var missing = false
    for (var i = 0; i < items.length; i++) {
      var p = items[i] ? cleanPoster(items[i].poster) : ""
      if (p !== "" && !cleanPosterFile(cur[p]) && !failed[p]) {
        missing = true
        break
      }
    }
    if (!missing) return
    if (posterProc.running) {
      svc.posterSyncQueued = true
      return
    }
    if (svc.posterSyncPasses >= svc.maxPosterPasses) return
    svc.posterSyncPasses += 1
    svc.posterSyncQueued = false
    svc.posterTimedOut = false
    posterProc.command = ["bash", svc.pluginDir + "/backend.sh", "fetch-posters"]
    posterWatchdog.restart()
    posterProc.running = true
  }

  function dispatchNotify(token, epoch) {
    if (!svc.notifyOnNew || epoch !== svc.notifyEpoch || !token) return
    if (notifyProc.running) {
      svc.queuedNotifyToken = token
      svc.queuedNotifyEpoch = epoch
      return
    }
    notifyProc.command = [
      "bash",
      svc.pluginDir + "/backend.sh",
      "dispatch-notify",
      token,
      svc.notifySession,
      String(epoch)
    ]
    notifyWatchdog.restart()
    notifyProc.running = true
  }

  function runCancelNotify() {
    var ep = svc.optOutEpoch >= 0 ? svc.optOutEpoch : svc.notifyEpoch
    if (cancelProc.running) {
      svc.cancelQueued = true
      return
    }
    cancelProc.command = [
      "bash",
      svc.pluginDir + "/backend.sh",
      "cancel-notify",
      svc.notifySession,
      String(ep)
    ]
    cancelWatchdog.restart()
    cancelProc.running = true
  }

  function refresh() {
    svc.posterFailed = ({})
    svc.posterSyncPasses = 0
    if (poll.running) {
      svc.refreshQueued = true
      return
    }
    svc.refreshQueued = false
    svc.pollTimedOut = false
    svc.pollHandled = false
    svc.pollNotifyEpoch = svc.notifyEpoch
    poll.command = svc.notifyOnNew
      ? ["bash", svc.pluginDir + "/backend.sh", "--stage-notify", svc.notifySession, String(svc.pollNotifyEpoch)]
      : ["bash", svc.pluginDir + "/backend.sh", "poll"]
    pollWatchdog.restart()
    poll.running = true
  }

  Readiness {
    id: readiness
    refreshIntervalSec: Math.max(15, svc.refreshIntervalSec)
    onPoll: svc.refresh()
  }
}
