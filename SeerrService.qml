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

  // Defensive cap matching poll.py's MAX_ITEMS, plus a hard outer deadline
  // backstop (poll.py enforces its own 15s whole-poll deadline; this kills the
  // worker if it ever wedges past that, e.g. on a hung DNS lookup).
  readonly property int maxItems: 50
  readonly property int pollTimeoutMs: 20000
  property bool pollTimedOut: false

  Timer {
    id: pollWatchdog
    interval: svc.pollTimeoutMs
    running: false
    repeat: false
    onTriggered: {
      if (!poll.running) return
      svc.pollTimedOut = true
      svc.stale = svc.count > 0
      svc.ok = false
      svc.error = "poll timed out"
      readiness.failed()
      poll.running = false
    }
  }

  Process {
    id: poll
    command: ["bash", svc.pluginDir + "/backend.sh", svc.notifyOnNew ? "--notify" : "poll"]
    running: false
    onRunningChanged: {
      if (!running) pollWatchdog.stop()
    }
    stdout: StdioCollector {
      onStreamFinished: {
        pollWatchdog.stop()
        if (svc.pollTimedOut) {
          svc.pollTimedOut = false
          return
        }
        var raw = this.text ? this.text.trim() : ""
        if (raw === "") { svc.stale = svc.count > 0; svc.ok = false; svc.error = "no output"; readiness.failed(); return }
        try {
          let d = JSON.parse(raw)
          svc.ok = !!d.ok
          svc.error = d.error ? String(d.error) : ""
          if (d.ok) {
            var items = Array.isArray(d.requests) ? d.requests : []
            var overLimit = items.length > svc.maxItems
            svc.pending = d.pending || 0
            svc.requests = overLimit ? items.slice(0, svc.maxItems) : items
            svc.truncated = !!d.truncated || overLimit
            svc.endpoint = d.endpoint ? String(d.endpoint) : ""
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
    stdout: StdioCollector {
      onStreamFinished: {
        var raw = this.text ? this.text.trim() : ""
        var okAction = false
        try { okAction = !!JSON.parse(raw).ok } catch (e) { okAction = false }

        if (okAction) {
          svc.failedId = 0
          svc.actionError = ""
        } else {
          // Surface it on the row and leave the row in place. A silent failure that
          // looks like success leaves the requester waiting on a queue you believe
          // you cleared -- the one outcome worth being slow to avoid.
          svc.failedId = svc.busyId
          let msg = "failed"
          try { msg = JSON.parse(raw).error || "failed" } catch (e) {}
          svc.actionError = String(msg)
        }
        svc.busyId = 0
        svc.refresh()   // the server is the authority on what is still pending
      }
    }
  }

  function refresh() {
    if (poll.running) return
    svc.pollTimedOut = false
    pollWatchdog.restart()
    poll.running = true
  }

  function act(verb, id) {
    if (action.running || busyId !== 0) return
    busyId = id
    failedId = 0
    actionError = ""
    action.command = ["bash", pluginDir + "/backend.sh", verb, String(id)]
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
