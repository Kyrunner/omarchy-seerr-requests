// Owns the poll, the parsed state, and the approve/decline calls.
// Knows nothing about how any of it is drawn.
import QtQuick
import Quickshell.Io

Item {
  id: svc

  property int refreshIntervalSec: 60
  property bool notifyOnNew: true
  readonly property string pluginDir: Qt.resolvedUrl(".").toString().replace("file://", "")

  // ---- state the panel reads ----
  property bool ok: false
  property string error: "starting"
  property int pending: 0
  property var requests: []
  property bool truncated: false
  property bool stale: false          // last poll failed but we still have old data
  property string endpoint: ""        // "lan" or "public": which address answered

  // True only once a failure has persisted past the grace window, or when the
  // problem is a configuration one, which is never transient. Panels render
  // errors from this, not from !ok, so a cold boot stays quiet.
  readonly property bool faulted: readiness.faulted
                                  || svc.error === "not configured"
                                  || svc.error === "bad config"

  // Which row is mid-action, and what went wrong if it did. Only one action can be
  // in flight: they are user-initiated one at a time, and serialising them keeps a
  // double-click from approving and declining the same request in either order.
  property int busyId: 0
  property int failedId: 0
  property string actionError: ""

  readonly property int count: requests ? requests.length : 0
  readonly property string barSummary: {
    if (!ok) return error
    if (pending === 0) return "nothing waiting"
    return pending === 1 ? "1 request needs approval" : pending + " requests need approval"
  }

  // Defensive cap matching poll.py's MAX_ITEMS, plus hard outer deadline
  // backstops above poll.py (14s poll / 12s action) and backend.sh (18s timeout).
  readonly property int maxItems: 50
  readonly property int pollTimeoutMs: 20000
  readonly property int actionTimeoutMs: 20000
  property bool pollTimedOut: false
  property bool pollHandled: false
  property bool actionTimedOut: false
  property bool actionHandled: false
  property bool refreshQueued: false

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

  function cleanWebUrl(val) {
    if (typeof val !== "string") return ""
    var s = val.trim()
    if (/[\x00-\x1f\x7f\s]/.test(s)) return ""
    return /^https?:\/\/[^/]/i.test(s) ? s : ""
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
    id: actionWatchdog
    interval: svc.actionTimeoutMs
    running: false
    repeat: false
    onTriggered: {
      if (!action.running && svc.busyId === 0) return
      svc.actionTimedOut = true
      svc.actionHandled = true
      svc.failedId = svc.busyId
      svc.actionError = "timed out"
      svc.busyId = 0
      action.running = false
      svc.refresh()   // the POST may have succeeded before the reply stalled
    }
  }

  Process {
    id: poll
    command: ["bash", svc.pluginDir + "/backend.sh", svc.notifyOnNew ? "--notify" : "poll"]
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
            svc.pending = (isFinite(parsedPending) && parsedPending >= 0) ? Math.floor(parsedPending) : 0
            svc.requests = svc.sanitizeItems(bounded)
            svc.truncated = !!d.truncated || overLimit
            svc.endpoint = d.endpoint ? svc.cleanText(d.endpoint, 32) : ""
            svc.stale = false
            readiness.succeeded()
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
    id: action
    running: false
    onRunningChanged: {
      if (!running) actionWatchdog.stop()
    }
    onExited: function(exitCode, exitStatus) {
      actionWatchdog.stop()
      var code = exitCode
      Qt.callLater(function() {
        if (action.running || svc.actionHandled || svc.actionTimedOut) return
        if (svc.busyId === 0) return
        svc.actionHandled = true
        svc.failedId = svc.busyId
        svc.actionError = (code === 124 || code === 137) ? "timed out" : "failed"
        svc.busyId = 0
        svc.refresh()
      })
    }
    stdout: StdioCollector {
      onStreamFinished: {
        actionWatchdog.stop()
        if (svc.actionTimedOut) {
          svc.actionTimedOut = false
          svc.actionHandled = true
          return
        }
        svc.actionHandled = true
        var raw = this.text ? this.text.trim() : ""
        var parsed = null
        try { parsed = raw ? JSON.parse(raw) : null } catch (e) { parsed = null }
        var okAction = !!(parsed && parsed.ok)

        if (okAction) {
          svc.failedId = 0
          svc.actionError = ""
        } else {
          // Surface it on the row and leave the row in place. A silent failure that
          // looks like success leaves the requester waiting on a queue you believe
          // you cleared -- the one outcome worth being slow to avoid.
          svc.failedId = svc.busyId
          var msg = (parsed && parsed.error) ? String(parsed.error) : "failed"
          svc.actionError = svc.cleanText(msg, 120) || "failed"
        }
        svc.busyId = 0
        svc.refresh()   // the server is the authority on what is still pending
      }
    }
  }

  function refresh() {
    if (poll.running) {
      svc.refreshQueued = true
      return
    }
    svc.refreshQueued = false
    svc.pollTimedOut = false
    svc.pollHandled = false
    pollWatchdog.restart()
    poll.running = true
  }

  function act(verb, id) {
    if (action.running || busyId !== 0) return
    if (verb !== "approve" && verb !== "decline") return
    var numId = Number(id)
    if (!isFinite(numId) || Math.floor(numId) !== numId || numId <= 0) return
    busyId = numId
    failedId = 0
    actionError = ""
    actionTimedOut = false
    actionHandled = false
    action.command = ["bash", pluginDir + "/backend.sh", verb, String(numId)]
    actionWatchdog.restart()
    action.running = true
  }

  function approve(id) { act("approve", id) }
  function decline(id) { act("decline", id) }

  Readiness {
    id: readiness
    refreshIntervalSec: Math.max(15, svc.refreshIntervalSec)
    onPoll: svc.refresh()
  }
}
