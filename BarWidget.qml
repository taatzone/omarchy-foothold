import QtQuick
import Quickshell
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "Model.js" as Model

// Foothold: tells you when something new sets itself up to run by itself,
// the way malware makes sure it survives a reboot. It watches systemd
// services, timers and drop-ins, podman quadlets, desktop autostart files,
// pacman hooks, udev rules, systemd generators, shell startup files,
// Hyprland's start lines, cron, SSH keys and /etc/ld.so.preload.
//
// It stays out of the bar while everything there came from a package and
// still matches it. Anything else shows up with a level (look, or red alert
// when it does something malware usually does), the reasons for it, and
// what to do, with commands to copy. It never changes anything itself.
//
// Nothing leaves the machine and nothing needs root. It checks when the
// shell starts, every Model.INTERVAL minutes, and when the card opens. The
// only file it writes is the list of things you said are yours, in
// $XDG_STATE_HOME/io.github.taatzone.foothold/seen.json.
BarWidget {
  id: root
  moduleName: "io.github.taatzone.foothold"

  readonly property string iconRed: "\u{F0ECC}"
  readonly property string iconLook: "\u{F0ECD}"
  readonly property var formatLocale: Qt.locale(Commons.I18n.formatLocale)

  // "loading" until the first check, then "ready", "incomplete" (something
  // couldn't be read whole: what was found still shows, and the card says so)
  // or "error" (nothing could be judged: the last check's entries stay).
  property string status: "loading"
  property var missed: []
  property int failures: 0
  // Said in the bar once a second check in a row has failed.
  readonly property bool troubled: (status === "incomplete" || status === "error") && failures > 1
  property var scan: null
  property var judged: []
  property var seen: ({ ok: {} })
  property bool seenRead: false
  property bool popupOpen: false
  property string expandedKey: ""
  property string copiedText: ""

  readonly property var shown: status !== "loading" ? Model.pending(judged, seen) : []
  readonly property int redCount: shown.filter(function(e) { return e.level === 2 }).length
  readonly property var yellow: shown.filter(function(e) { return e.level === 1 })

  visible: shown.length > 0 || popupOpen || troubled
  implicitWidth: visible ? button.implicitWidth : 0
  implicitHeight: button.implicitHeight

  // Open, close or toggle the card from a key, even while the icon is hidden,
  // press Got it, or check again now:
  //   omarchy-shell io.github.taatzone.foothold toggle
  //   omarchy-shell io.github.taatzone.foothold gotIt
  //   omarchy-shell io.github.taatzone.foothold check
  readonly property bool opened: popupOpen
  function open() { popupOpen = true }
  function close() { popupOpen = false }
  function toggle() { popupOpen = !popupOpen }
  function reload() { root.readSeen() }

  Commons.ShellIpc {
    target: "io.github.taatzone.foothold"
    function open(): void { root.open() }
    function close(): void { root.close() }
    function toggle(): void { root.toggle() }
    function gotIt(): void { root.markMine(root.yellow) }
    function check(): void { root.refresh() }
  }

  Commons.Translations { id: strings; directory: Qt.resolvedUrl("i18n") }

  function dayText(ms) {
    return ms > 0 ? new Date(ms).toLocaleDateString(root.formatLocale, Locale.ShortFormat) : ""
  }

  function kindText(e) {
    if (e.kind === "unit" && /\.(timer|socket|path)$/.test(e.name)) return strings.t("kind." + e.name.slice(e.name.lastIndexOf(".") + 1))
    if (e.kind === "unit") return strings.t(e.user ? "kind.unit.user" : "kind.unit.system")
    return strings.t("kind." + e.kind)
  }

  function reasonText(e, code) {
    if (code === "aur" || code === "changed") return strings.t("reason." + code).arg(e.owner)
    return strings.t("reason." + code)
  }

  function titleOf(e) {
    if (e.kind === "sshkey" || e.kind === "weird") return e.name
    if (e.line > 0) return e.path === "crontab" ? "crontab" : Model.tilde(e.path)
    return e.name
  }

  // ---- Checking. Fixed commands only: paths and unit names are passed as
  // arguments, never spliced into a script.

  Process {
    id: seenProcess
    command: ["timeout", "-k", "1", "8", "sh", "-c",
      "f=\"${XDG_STATE_HOME:-$HOME/.local/state}/io.github.taatzone.foothold/seen.json\"; [ -f \"$f\" ] && head -c 65536 -- \"$f\"; true"]
    stdout: StdioCollector {
      onStreamFinished: {
        root.seen = Model.parseSeen(text)
        root.seenRead = true
      }
    }
  }

  function readSeen() { if (!seenProcess.running) seenProcess.running = true }

  // Each step goes on only once its command has both exited and closed its
  // output, and only if it exited cleanly with its whole output (ending in
  // Model.END): a timeout, a failed command or output cut at the cap is an
  // error, never a partial list reported as ready. What fails inside the
  // scan or runtime script comes back as "!" rows and makes the check
  // "incomplete"; inside the inspect script it fails the step.
  property var stepOut: null
  property var stepCode: null
  property string step: ""

  function startStep(name, proc, command) {
    root.step = name
    root.stepOut = null
    root.stepCode = null
    proc.command = command
    proc.running = true
  }

  function finish(status, missed) {
    root.missed = missed
    root.failures = status === "ready" ? 0 : root.failures + 1
    root.status = status
    if (root.failures === 1) retryTimer.restart()
  }

  function stepPart(name, out, code) {
    if (name !== root.step) return
    if (out !== null) root.stepOut = out
    if (code !== null) root.stepCode = code
    if (root.stepOut === null || root.stepCode === null) return
    var text = Model.complete(root.stepCode, root.stepOut)
    root.step = ""
    if (text === null && name === "runtime") {
      // The files are judged already; only what's running is missing.
      root.judged = root.pendingEntries
      root.pendingEntries = []
      finish("incomplete", root.scan.missed)
      return
    }
    if (text === null) {
      finish("error", [])
      return
    }
    if (name === "scan") scanDone(text)
    else if (name === "inspect") inspectDone(text)
    else runtimeDone(text)
  }

  // 1. Every place, its files, their checksums and what they run.
  Process {
    id: scanProcess
    command: []
    stdout: StdioCollector { onStreamFinished: root.stepPart("scan", text, null) }
    onExited: (exitCode) => root.stepPart("scan", null, exitCode)
  }

  function scanDone(text) {
    root.scan = Model.parseScan(text)
    startStep("inspect", inspectProcess,
      ["timeout", "-k", "1", "30", "bash", "-c", Model.INSPECT, "bash"].concat(Model.inspectArgs(root.scan)))
  }

  // 2. Which package each came from, and what the package said it held.
  Process {
    id: inspectProcess
    command: []
    stdout: StdioCollector { onStreamFinished: root.stepPart("inspect", text, null) }
    onExited: (exitCode) => root.stepPart("inspect", null, exitCode)
  }

  function inspectDone(text) {
    var entries = Model.build(root.scan, Model.parseInspect(text))
    if (entries === null) {
      finish("error", [])
      return
    }
    var units = Model.runtimeArgs(entries)
    if (units.length === 0) {
      root.judged = entries
      finish(root.scan.incomplete ? "incomplete" : "ready", root.scan.missed)
      return
    }
    root.pendingEntries = entries
    startStep("runtime", runtimeProcess,
      ["timeout", "-k", "1", "15", "bash", "-c", Model.RUNTIME, "bash"].concat(units))
  }
  property var pendingEntries: []

  // 3. For services: are they running, and what are they connected to.
  Process {
    id: runtimeProcess
    command: []
    stdout: StdioCollector { onStreamFinished: root.stepPart("runtime", text, null) }
    onExited: (exitCode) => root.stepPart("runtime", null, exitCode)
  }

  function runtimeDone(text) {
    var runtime = Model.checkRuntime(root.pendingEntries, Model.parseRuntime(text))
    root.judged = Model.applyRuntime(root.pendingEntries, runtime)
    root.pendingEntries = []
    finish(root.scan.incomplete || runtime.incomplete ? "incomplete" : "ready", root.scan.missed.concat(runtime.missed))
  }

  function refresh() {
    root.readSeen()
    if (root.step !== "" || scanProcess.running || inspectProcess.running || runtimeProcess.running) return
    startStep("scan", scanProcess, ["timeout", "-k", "1", "30", "bash", "-c", Model.SCAN, "bash", "", ""])
  }

  Timer {
    interval: Model.INTERVAL * 60000
    repeat: true
    running: true
    onTriggered: root.refresh()
  }

  // One early second try, for what was only busy or changing.
  Timer { id: retryTimer; interval: 60000; onTriggered: root.refresh() }

  Component.onCompleted: refresh()
  onPopupOpenChanged: if (popupOpen) refresh()

  // ---- "It's mine" and "Got it"
  Process {
    id: saveProcess
    command: []
    onExited: root.broadcast("reload")
  }

  function markMine(list) {
    if (list.length === 0) return
    var next = Model.acknowledge(root.seen, list)
    root.seen = next
    // The JSON comes from Model.seenJson: checked keys and hex hashes only.
    // It is passed as an argument, never spliced into the script.
    saveProcess.command = ["timeout", "-k", "1", "8", "bash", "-c", Model.SAVE, "bash", Model.seenJson(next)]
    saveProcess.running = true
    if (root.shown.length === 0) root.popupOpen = false
  }

  // ---- Copying a command
  Process { id: copyProcess; command: [] }
  Timer { id: copiedTimer; interval: 2000; onTriggered: root.copiedText = "" }

  function copy(text) {
    copyProcess.command = ["wl-copy", "--", text]
    copyProcess.running = true
    root.copiedText = text
    copiedTimer.restart()
  }

  // ---- Bar
  WidgetButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    active: root.redCount > 0
    text: (root.redCount > 0 ? root.iconRed : root.iconLook) + (root.shown.length > 0 ? " " + Commons.I18n.formatNumber(root.shown.length) : "")
    tooltipText: root.redCount > 0 ? strings.t("tooltip.red") : root.shown.length > 0 ? strings.t("tooltip")
      : root.troubled ? strings.t("tooltip.trouble") : strings.t("title")
    onPressed: function(mouseButton) { root.popupOpen = !root.popupOpen }
  }

  // ---- Card
  component Label: Text {
    textFormat: Text.PlainText
    color: Commons.Color.popups.text
    font.family: Style.font.family
    font.pixelSize: Style.font.body
    wrapMode: Text.Wrap
  }

  component Caption: Label {
    color: Commons.Color.muted
    font.pixelSize: Style.font.caption
  }

  component Divider: Rectangle {
    width: parent ? parent.width : 0
    height: 1
    color: Qt.rgba(Commons.Color.popups.text.r, Commons.Color.popups.text.g, Commons.Color.popups.text.b, 0.12)
  }

  // A command to copy: the text, and a button.
  component Command: Item {
    id: cmd
    property string command: ""
    width: parent ? parent.width : 0
    implicitHeight: Math.max(cmdText.implicitHeight, copyButton.implicitHeight)
    Rectangle {
      anchors.fill: cmdText
      anchors.margins: -Style.space(3)
      radius: Style.space(3)
      color: Qt.rgba(Commons.Color.popups.text.r, Commons.Color.popups.text.g, Commons.Color.popups.text.b, 0.06)
    }
    Label {
      id: cmdText
      anchors.left: parent.left
      anchors.leftMargin: Style.space(3)
      anchors.verticalCenter: parent.verticalCenter
      width: parent.width - copyButton.width - Style.space(12)
      font.pixelSize: Style.font.caption
      wrapMode: Text.WrapAtWordBoundaryOrAnywhere
      text: cmd.command
    }
    Button {
      id: copyButton
      anchors.right: parent.right
      anchors.verticalCenter: parent.verticalCenter
      text: root.copiedText === cmd.command ? strings.t("copied") : strings.t("copy")
      bordered: true
      fontSize: Style.font.caption
      onClicked: root.copy(cmd.command)
    }
  }

  PopupCard {
    id: popup
    anchorItem: root
    bar: root.bar
    owner: root
    open: root.popupOpen
    contentWidth: popup.fittedContentWidth(Style.space(420))
    contentHeight: popup.fittedContentHeight(column.implicitHeight, Style.space(640))

    Flickable {
      id: flick
      anchors.fill: parent
      contentWidth: width
      contentHeight: column.implicitHeight
      interactive: contentHeight > height
      clip: true
      boundsBehavior: Flickable.StopAtBounds

      Column {
        id: column
        width: flick.width
        spacing: Style.space(10)

        Label {
          width: parent.width
          text: strings.t("title")
          font.pixelSize: Style.font.subtitle
          font.bold: true
        }

        Label {
          width: parent.width
          color: root.status === "error" || root.redCount > 0 ? Commons.Color.urgent
            : root.shown.length > 0 || root.status === "incomplete" ? Commons.Color.warning
            : root.status === "ready" ? Commons.Color.accent : Commons.Color.muted
          text: root.status === "loading" ? strings.t("loading")
            : root.status === "error" ? strings.t("error")
            : root.redCount > 0 ? strings.tn("summary.red", root.redCount).arg(Commons.I18n.formatNumber(root.redCount))
            : root.shown.length > 0 ? strings.tn("summary.yellow", root.shown.length).arg(Commons.I18n.formatNumber(root.shown.length))
            : root.status === "incomplete" ? strings.t("incomplete")
            : strings.t("quiet")
        }

        Label {
          visible: root.status === "incomplete" && root.shown.length > 0
          width: parent.width
          color: Commons.Color.warning
          text: strings.t("incomplete")
        }

        Caption {
          visible: root.status === "incomplete" && root.missed.length > 0
          width: parent.width
          wrapMode: Text.WrapAnywhere
          text: strings.t("incomplete.missed").arg(root.missed.slice(0, 5).map(Model.tilde).join(", ") + (root.missed.length > 5 ? ", …" : ""))
        }

        Repeater {
          model: root.shown
          delegate: Column {
            id: entry
            required property var modelData
            required property int index
            readonly property bool expanded: root.expandedKey === modelData.key || (root.expandedKey === "" && index === 0)
            readonly property color levelColor: modelData.level === 2 ? Commons.Color.urgent : Commons.Color.warning
            width: column.width
            spacing: Style.space(4)

            Divider {}

            // The header: click to open or close.
            Item {
              width: parent.width
              implicitHeight: headerCol.implicitHeight
              Column {
                id: headerCol
                width: parent.width
                spacing: Style.space(1)
                Item {
                  width: parent.width
                  implicitHeight: Math.max(entryName.implicitHeight, entryLevel.implicitHeight)
                  Label {
                    id: entryName
                    anchors.left: parent.left
                    width: parent.width - entryLevel.implicitWidth - Style.space(10)
                    font.bold: true
                    wrapMode: Text.WrapAnywhere
                    maximumLineCount: 2
                    elide: Text.ElideRight
                    text: (entry.expanded ? "▾ " : "▸ ") + root.titleOf(entry.modelData)
                  }
                  Label {
                    id: entryLevel
                    anchors.right: parent.right
                    wrapMode: Text.NoWrap
                    font.bold: true
                    color: entry.levelColor
                    text: strings.t("level." + entry.modelData.level)
                  }
                }
                Caption { width: parent.width; text: root.kindText(entry.modelData) }
              }
              MouseArea {
                anchors.fill: parent
                cursorShape: Qt.PointingHandCursor
                onClicked: root.expandedKey = entry.expanded ? "-" : entry.modelData.key
              }
            }

            // The details.
            Column {
              visible: entry.expanded
              width: parent.width
              spacing: Style.space(6)

              Label {
                visible: entry.modelData.desc !== ""
                width: parent.width
                font.pixelSize: Style.font.bodySmall
                text: entry.modelData.desc
              }
              Caption {
                visible: entry.modelData.kind !== "weird"
                width: parent.width
                wrapMode: Text.WrapAnywhere
                text: entry.modelData.line > 0 ? strings.t("where.line").arg(Model.tilde(entry.modelData.path)).arg(Commons.I18n.formatNumber(entry.modelData.line))
                  : Model.tilde(entry.modelData.path)
              }
              Caption {
                visible: entry.modelData.target !== ""
                width: parent.width
                wrapMode: Text.WrapAnywhere
                text: strings.t("target").arg(Model.tilde(entry.modelData.target))
              }
              Caption {
                visible: entry.modelData.line === 0 && entry.modelData.kind !== "weird"
                width: parent.width
                text: (entry.modelData.owner !== "" ? strings.t("from").arg(entry.modelData.owner) : strings.t("fromNone")) +
                  (entry.modelData.when > 0 ? " · " + strings.t("changedOn").arg(root.dayText(entry.modelData.when)) : "")
              }

              // What it runs.
              Column {
                visible: entry.modelData.commands.length > 0
                width: parent.width
                spacing: Style.space(2)
                Caption { width: parent.width; text: strings.t("runs") }
                Repeater {
                  model: entry.modelData.commands
                  delegate: Label {
                    required property var modelData
                    width: entry.width
                    font.pixelSize: Style.font.caption
                    wrapMode: Text.WrapAnywhere
                    text: modelData.text
                  }
                }
              }

              // Why it's here.
              Repeater {
                model: entry.modelData.reasons
                delegate: Label {
                  required property var modelData
                  width: entry.width
                  font.pixelSize: Style.font.bodySmall
                  color: Model.RED.indexOf(modelData) >= 0 ? Commons.Color.urgent : Commons.Color.warning
                  text: "• " + root.reasonText(entry.modelData, modelData)
                }
              }

              // Is it running, and what is it connected to.
              Column {
                visible: !!entry.modelData.running
                width: parent.width
                spacing: Style.space(2)
                Caption {
                  width: parent.width
                  color: Commons.Color.popups.text
                  text: !entry.modelData.running ? ""
                    : /\.timer$/.test(entry.modelData.name) ? strings.t(entry.modelData.running.state === "active" ? "run.timer" : "run.timerOff")
                    : entry.modelData.running.count > 0 ? strings.tn("run.active", entry.modelData.running.count).arg(Commons.I18n.formatNumber(entry.modelData.running.count))
                    : strings.t("run.idle")
                }
                Caption {
                  visible: !!entry.modelData.running && entry.modelData.running.peers.length > 0
                  width: parent.width
                  wrapMode: Text.WrapAnywhere
                  text: entry.modelData.running ? strings.t("run.peers").arg(entry.modelData.running.peers.join(", ")) : ""
                }
                Caption {
                  visible: !!entry.modelData.running && entry.modelData.running.ports.length > 0
                  width: parent.width
                  text: entry.modelData.running ? strings.t("run.ports").arg(entry.modelData.running.ports.join(", ")) : ""
                }
              }

              // What to do: look.
              Column {
                visible: entry.modelData.level === 1
                width: parent.width
                spacing: Style.space(5)
                Label { width: parent.width; font.pixelSize: Style.font.bodySmall; text: strings.t("yellow.mine") }
                Label { width: parent.width; font.pixelSize: Style.font.bodySmall; text: strings.t("yellow.notMine") }
                Repeater {
                  model: Model.lookCommands(entry.modelData).concat(Model.stopCommands(entry.modelData))
                  delegate: Command { required property var modelData; width: entry.width; command: modelData }
                }
              }

              // What to do: red alert, in order.
              Column {
                visible: entry.modelData.level === 2
                width: parent.width
                spacing: Style.space(5)
                Label { width: parent.width; font.bold: true; font.pixelSize: Style.font.bodySmall; text: strings.t("red.intro") }
                Label { width: parent.width; font.pixelSize: Style.font.bodySmall; text: "1. " + strings.t("red.1") }
                Command { width: parent.width; command: Model.DISCONNECT }
                Label { width: parent.width; font.pixelSize: Style.font.bodySmall; text: "2. " + strings.t("red.2") }
                Command { width: parent.width; command: Model.evidenceCommand(entry.modelData) }
                Label { width: parent.width; font.pixelSize: Style.font.bodySmall; text: "3. " + strings.t("red.3") }
                Command { width: parent.width; command: Model.historyCommand(entry.modelData) }
                Label { width: parent.width; font.pixelSize: Style.font.bodySmall; text: "4. " + strings.t("red.4") }
                Repeater {
                  model: Model.stopCommands(entry.modelData)
                  delegate: Command { required property var modelData; width: entry.width; command: modelData }
                }
                Label { width: parent.width; font.pixelSize: Style.font.bodySmall; text: "5. " + strings.t("red.5") }
                Caption { width: parent.width; text: strings.t("red.falseAlarm") }
              }

              Button {
                text: strings.t("mine")
                bordered: true
                onClicked: root.markMine([entry.modelData])
              }
            }
          }
        }

        Divider { visible: root.yellow.length > 0 }

        Row {
          visible: root.yellow.length > 0
          width: parent.width
          spacing: Style.space(10)
          Button {
            id: gotIt
            text: strings.t("gotIt")
            bordered: true
            onClicked: root.markMine(root.yellow)
          }
          Caption {
            width: parent.width - gotIt.width - parent.spacing
            anchors.verticalCenter: gotIt.verticalCenter
            text: strings.t("gotIt.hint")
          }
        }

        Caption {
          width: parent.width
          text: strings.tn("footer", Model.INTERVAL).arg(Commons.I18n.formatNumber(Model.INTERVAL))
        }
      }
    }
  }
}
