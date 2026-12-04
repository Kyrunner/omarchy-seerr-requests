// Bar button + popout. Presentation only: every value comes from SeerrService.qml.
// Structure and property names follow ky.jellyfin-nowplaying, which is the working
// reference for Omarchy's bar-widget contract on this machine.
import QtQuick
import QtQuick.Layouts
import qs.Commons
import qs.Commons as Commons
import qs.Ui

Panel {
  id: root
  moduleName: "ky.seerr-requests"
  ipcTarget: "ky.seerr-requests"
  manageIpc: false

  // Bar orientation and geometry from PluginBarApi (Panel does not inherit BarWidget).
  property string fixedEdge: "center"
  readonly property bool vertical: bar ? bar.vertical : false
  readonly property int barSize: (bar && bar.barSize > 0)
    ? bar.barSize
    : (vertical ? Style.bar.sizeVertical : Style.bar.sizeHorizontal)

  // ⛔ WITHOUT THESE THE WIDGET IS INVISIBLE. A Panel with no implicit size gets
  // allocated zero extent by the bar: it loads, runs, logs nothing fatal, and simply
  // never appears. Empty queue -> zero extent along the bar, which is how "quiet
  // when there is nothing to approve" is honestly expressed; a FAULT keeps its slot,
  // so broken never looks like an empty queue. A failure that has NOT yet faulted is
  // still undecided, and stays hidden ONLY while there is nothing to show -- which
  // is the case at boot, before the first poll has ever landed. Once the widget
  // holds requests it keeps showing them (marked stale) through a failing poll,
  // so a mid-session blip cannot make it vanish, and approving a request cannot
  // collapse the anchor the popout is hanging off.
  readonly property bool barButtonShown: !((seerr.ok && seerr.pending === 0 && root.hideWhenEmpty)
                                           || (!seerr.ok && !seerr.faulted && seerr.count === 0))

  // Collapse along the bar's main axis (width on horizontal bars, height on
  // vertical bars) while keeping the cross-axis matched to root.barSize.
  implicitWidth: root.vertical
                 ? root.barSize
                 : (root.barButtonShown ? button.implicitWidth : 0)
  implicitHeight: root.vertical
                  ? (root.barButtonShown ? button.implicitHeight : 0)
                  : root.barSize

  readonly property color foreground: bar ? bar.foreground : Commons.Color.foreground
  readonly property color urgent: bar ? bar.urgent : Commons.Color.urgent
  // The `bar` object handed to a widget exposes foreground/urgent/fontFamily but not
  // accent -- reading that off it yields undefined, which QML assigns as black and
  // only reports as a runtime warning. Both come from the theme singleton instead,
  // which is also what recolours them on a theme change.
  readonly property color background: Commons.Color.bar.background
  readonly property color accent: Commons.Color.accent
  readonly property color dim: Qt.darker(foreground, 1.55)
  readonly property string fontFamily: bar ? bar.fontFamily : Style.font.family

  readonly property bool hideWhenEmpty: (root.settings && root.settings.hideWhenEmpty !== undefined)
                                        ? root.settings.hideWhenEmpty : true
  readonly property bool showPosters: (root.settings && root.settings.showPosters !== undefined)
                                      ? !!root.settings.showPosters : false

  // "2026-08-09T13:38:48.000Z" -> "2d ago". Anything older than a week is a date,
  // because "23d ago" stops meaning anything and starts being a number to decode.
  function fmtAge(iso) {
    if (!iso) return ""
    var t = Date.parse(iso)
    if (isNaN(t)) return ""
    var s = Math.max(0, (Date.now() - t) / 1000)
    if (s < 90) return "just now"
    if (s < 3600) return Math.round(s / 60) + "m ago"
    if (s < 86400) return Math.round(s / 3600) + "h ago"
    if (s < 604800) return Math.round(s / 86400) + "d ago"
    return new Date(t).toLocaleDateString(Qt.locale(Commons.I18n.formatLocale), Locale.ShortFormat)
  }

  SeerrService {
    id: seerr
    refreshIntervalSec: (root.settings && root.settings.refreshIntervalSec) ? root.settings.refreshIntervalSec : 60
    notifyOnNew: (root.settings && root.settings.notifyOnNew !== undefined) ? root.settings.notifyOnNew : true
  }

  BarIconButton {
    id: button
    anchors.fill: parent
    // A zero-extent slot still paints its icon over the neighbours in 4.5+.
    visible: root.barButtonShown
    bar: root.bar
    // BarIconButton renders `iconComponent` through a Loader and hides the glyph Text
    // when it is non-null (BarIconButton.qml:32), so `text` must stay empty or both
    // would count as content. The bar gives each widget ONE fixed square slot
    // (fixedWidth: slotSize), which is why the count rides the logo as a badge rather
    // than sitting beside it -- there is no room beside it to sit in.
    text: ""
    iconComponent: Component {
      // No anchors: Omarchy 4.5+'s BarIconContent sizes an unsized wrapper to the
      // icon canvas itself. anchors.fill on the Loader collapses it to 0x0.
      Item {

        Image {
          anchors.fill: parent
          source: Qt.resolvedUrl("seerr.svg")
          // Rasterise at 2x the slot and downscale: letting Image scale the SVG at its
          // intrinsic size leaves it soft on a HiDPI bar.
          sourceSize.width: 64
          sourceSize.height: 64
          fillMode: Image.PreserveAspectFit
          smooth: true
          opacity: seerr.faulted ? 0.55 : 1.0
        }

        // The count, or "!" when the poll is failing. A fault takes the urgent colour
        // AND its own glyph, because a dead API key must never be able to render as a
        // quiet queue -- the one failure here that otherwise hides itself perfectly.
        Rectangle {
          id: badge
          visible: seerr.faulted || seerr.pending > 0
          anchors.right: parent.right
          anchors.top: parent.top
          height: Math.round(parent.height * 0.46)
          width: Math.max(height, badgeText.implicitWidth + Style.space(4))
          radius: height / 2
          color: seerr.faulted ? root.urgent : root.accent
          // Ring it in the bar's own background so the badge reads as sitting on top
          // of the logo rather than melting into the artwork underneath.
          border.width: 1
          border.color: root.background

          Text {
            id: badgeText
            textFormat: Text.PlainText
            anchors.centerIn: parent
            // Past 99 the exact number stops being information and becomes a wall of
            // digits in a 20px slot.
            text: seerr.faulted ? "!" : (seerr.pending > 99 ? "99+" : String(seerr.pending))
            color: root.background
            font.family: root.fontFamily
            font.pixelSize: Math.round(badge.height * 0.7)
            font.bold: true
          }
        }
      }
    }
    dimmed: seerr.ok && seerr.pending === 0
    tooltipText: "Seerr: " + seerr.barSummary + (seerr.stale ? " (showing last known)" : "")
    onPressed: function(buttonCode) {
      if (buttonCode === Qt.MiddleButton) seerr.refresh()
      else root.toggle()
    }
  }

  KeyboardPanel {
    id: panel
    anchorItem: button
    owner: root
    bar: root.bar
    open: root.opened
    focusTarget: keyCatcher
    contentWidth: panel.fittedContentWidth(Style.space(420))
    contentHeight: panel.fittedContentHeight(column.implicitHeight, Style.space(560))

    PanelKeyCatcher {
      id: keyCatcher
      anchors.fill: parent
      onCloseRequested: root.close()
      onTextKey: function(t) { if (t === "r" || t === "R") seerr.refresh() }

      Flickable {
        anchors.fill: parent
        contentWidth: width
        contentHeight: column.implicitHeight
        clip: true

        ColumnLayout {
          id: column
          width: parent.width
          spacing: Style.space(10)

          RowLayout {
            Layout.fillWidth: true
            spacing: Style.space(8)

            Text {
              textFormat: Text.PlainText
              Layout.fillWidth: true
              text: "Seerr requests"
              color: root.foreground
              font.family: root.fontFamily
              font.pixelSize: Style.font.title
              font.bold: true
            }
            // Worth stating rather than leaving a mystery: on the public path
            // the widget is reaching Seerr from outside the LAN.
            Text {
              textFormat: Text.PlainText
              visible: seerr.endpoint === "public"
              text: "remote"
              color: root.dim
              font.family: root.fontFamily
              font.pixelSize: Style.font.caption
            }
          }

          // Fault state, worded. "unreachable" and "auth failed" are different
          // problems with different fixes, so they are never collapsed into one.
          Text {
            textFormat: Text.PlainText
            Layout.fillWidth: true
            visible: seerr.faulted
            text: "Not available — " + seerr.error + (seerr.stale ? " (showing last known)" : "")
            color: root.urgent
            font.family: root.fontFamily
            wrapMode: Text.WordWrap
          }

          Text {
            textFormat: Text.PlainText
            Layout.fillWidth: true
            // Both config faults get a next step. "bad config" means the file is
            // there but unusable, which is a different fix from "write one".
            visible: seerr.faulted
                     && (seerr.error === "not configured" || seerr.error === "bad config")
            text: seerr.error === "not configured"
                  ? "Create ~/.config/omarchy-seerr/config.json with url, api_key and web_base."
                  : "~/.config/omarchy-seerr/config.json needs a url and an api_key. "
                    + "The field names must be exactly that — replace only the values."
            color: root.dim
            font.family: root.fontFamily
            font.pixelSize: Style.font.caption
            wrapMode: Text.WordWrap
          }

          Text {
            textFormat: Text.PlainText
            Layout.fillWidth: true
            visible: seerr.ok && seerr.pending === 0
            text: "Nothing waiting for approval."
            color: root.dim
            font.family: root.fontFamily
          }

          // The last action's failure, kept visible until the next action succeeds.
          Text {
            textFormat: Text.PlainText
            Layout.fillWidth: true
            visible: seerr.actionError !== ""
            text: "Action failed — " + seerr.actionError
            color: root.urgent
            font.family: root.fontFamily
            font.pixelSize: Style.font.caption
            wrapMode: Text.WordWrap
          }

          Repeater {
            model: root.opened ? seerr.requests : []
            delegate: RowLayout {
              id: row
              required property var modelData
              Layout.fillWidth: true
              spacing: Style.space(8)

              readonly property bool validId: typeof modelData.id === "number"
                                              && isFinite(modelData.id)
                                              && Math.floor(modelData.id) === modelData.id
                                              && modelData.id > 0
              readonly property bool validTarget: validId
                                                  && (modelData.endpoint === "lan" || modelData.endpoint === "public")
                                                  && typeof modelData.origin_id === "string"
                                                  && /^[0-9a-f]{32}$/.test(modelData.origin_id)
                                                  && typeof modelData.request_hash === "string"
                                                  && /^[0-9a-f]{32}$/.test(modelData.request_hash)
              readonly property bool canApprove: validTarget && modelData.approvable !== false
              readonly property bool busy: validId && seerr.busyId > 0 && seerr.busyId === modelData.id
              readonly property bool failed: validId && seerr.failedId > 0 && seerr.failedId === modelData.id
              readonly property bool validWebUrl: typeof modelData.web_url === "string"
                                                  && /^https?:\/\//i.test(modelData.web_url)
              readonly property bool validPoster: typeof modelData.poster === "string"
                                                  && modelData.poster.indexOf("..") === -1
                                                  && /^https:\/\/image\.tmdb\.org\/t\/p\/w185\/[A-Za-z0-9_.-]{1,128}$/.test(modelData.poster)

              // Poster images are fetched from TMDB (image.tmdb.org) only when
              // the popup is open AND the user opted in via showPosters, so
              // background polls never send queue poster IDs or the client IP
              // to TMDB without user consent and action.
              Loader {
                id: posterLoader
                Layout.alignment: Qt.AlignTop
                active: root.opened && root.showPosters && row.validPoster
                visible: active
                Layout.preferredWidth: Style.space(46)
                Layout.preferredHeight: Style.space(69)   // posters are 2:3
                sourceComponent: Image {
                  anchors.fill: parent
                  source: (root.opened && root.showPosters && row.validPoster) ? modelData.poster : ""
                  sourceSize.width: Style.space(92)   // 2x the slot: TMDB w185 downscaled stays crisp on HiDPI
                  sourceSize.height: Style.space(138) // 2x the 2:3 slot so decode size is bounded in both axes
                  fillMode: Image.PreserveAspectFit
                  smooth: true
                  asynchronous: true                  // never let a slow CDN stall the panel
                  opacity: row.busy ? 0.4 : 1.0
                }
              }

              ColumnLayout {
                Layout.fillWidth: true
                spacing: Style.space(2)

                // Click the title to open the request in Seerr. The URL is built by
                // the backend, so QML never needs to know the server address.
                Text {
                  textFormat: Text.PlainText
                  Layout.fillWidth: true
                  text: modelData.title + (modelData.year ? " (" + modelData.year + ")" : "")
                  color: (titleMouse.containsMouse && row.validWebUrl) ? root.urgent : root.foreground
                  font.family: root.fontFamily
                  font.bold: true
                  font.underline: titleMouse.containsMouse && row.validWebUrl
                  wrapMode: Text.WordWrap
                  maximumLineCount: 3
                  elide: Text.ElideRight

                  MouseArea {
                    id: titleMouse
                    anchors.fill: parent
                    enabled: row.validWebUrl
                    hoverEnabled: row.validWebUrl
                    cursorShape: row.validWebUrl ? Qt.PointingHandCursor : Qt.ArrowCursor
                    onClicked: {
                      if (/^https?:\/\//i.test(modelData.web_url)) {
                        Qt.openUrlExternally(modelData.web_url)
                        root.close()   // opening a browser over the panel leaves it stranded
                      }
                    }
                  }
                }

                Text {
                  textFormat: Text.PlainText
                  Layout.fillWidth: true
                  text: modelData.requested_by + " · " + root.fmtAge(modelData.created_at)
                        + (modelData.is4k ? " · 4K" : "")
                        + (modelData.seasons ? " · " + modelData.seasons : "")
                  color: root.dim
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.caption
                  wrapMode: Text.WordWrap
                  maximumLineCount: 3
                  elide: Text.ElideRight
                }

                Text {
                  textFormat: Text.PlainText
                  Layout.fillWidth: true
                  visible: row.busy || row.failed
                  text: row.busy ? "working…" : "did not go through"
                  color: row.failed ? root.urgent : root.dim
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.caption
                }
              }

              PanelActionButton {
                Layout.alignment: Qt.AlignVCenter
                iconText: ""
                tooltipText: row.canApprove
                             ? "Approve"
                             : (modelData.type === "tv" ? "Approve TV requests in Seerr" : "Approve in Seerr")
                foreground: root.dim
                hoverColor: root.accent
                opacity: row.canApprove ? 1.0 : 0.35
                enabled: seerr.busyId === 0 && row.canApprove
                onClicked: seerr.approve(modelData.id, modelData.endpoint, modelData.origin_id, modelData.request_hash)
              }

              PanelActionButton {
                Layout.alignment: Qt.AlignVCenter
                iconText: ""
                tooltipText: "Decline"
                foreground: root.dim
                hoverColor: root.urgent
                enabled: seerr.busyId === 0 && row.validTarget
                onClicked: seerr.decline(modelData.id, modelData.endpoint, modelData.origin_id, modelData.request_hash)
              }
            }
          }

          // The count is always exact even when the list is capped; saying so beats
          // a list that quietly stops being the whole queue.
          Text {
            textFormat: Text.PlainText
            Layout.fillWidth: true
            visible: seerr.truncated
            text: "Showing " + seerr.count + " of " + seerr.pending + " — open Seerr for the rest."
            color: root.dim
            font.family: root.fontFamily
            font.pixelSize: Style.font.caption
            wrapMode: Text.WordWrap
          }
        }
      }
    }
  }
}
