.pragma library

// Pure logic for Foothold, kept free of QML so the tests in tests/ can run
// it under node. Every input is command output or a file someone else may
// have written: it is bounded and checked, and nothing here throws on bad
// input.
//
// Foothold watches the places where a program can set itself up to run
// again by itself: systemd services, timers and drop-ins, podman quadlets,
// desktop autostart files, pacman hooks, udev rules, systemd generators,
// shell startup files, Hyprland's start lines, cron, SSH keys and
// /etc/ld.so.preload. Each thing found gets a level:
//   0 normal: it came from a package and still matches it (never shown)
//   1 look:   no package owns it, it came from the AUR, or it was changed
//   2 red:    it does something malware usually does
// with the reasons for it, so the user can judge.

var MAX_INPUT = 12000000    // characters of command output accepted
var MAX_LINE = 4000
// Each command's whole output is cut in the shell, before the plugin
// buffers it: lines to MAX_LINE + 65 bytes (so the parser, which drops
// lines over MAX_LINE + 64, skips a cut one rather than reading it short),
// then all of it to these sizes. On the machine it was written on the
// scan is about 0.4 MB, inspect 0.3 MB and runtime a few KB.
var MAX_SCAN = 4000000
var MAX_INSPECT = 8000000     // pacman -Qo comes first and is capped at 4 MB on its own
var MAX_RUNTIME = 1000000
var MAX_ENTRIES = 4000
var MAX_PATHS = 6000        // paths asked about in one pacman call
// Bytes read from one file. A file with more is never judged on a part of
// it without saying so. Generators are programs, so they get more room.
var MAX_FILE = 1048576
var MAX_GENERATOR = 16777216
var MAX_LINES_FILE = 262144   // the files read line by line
var MAX_SEEN = 200
var MAX_TEXT = 300          // characters of a command line shown
var SECTION = "--8<--"
var INTERVAL = 10           // minutes between checks

// ---- The commands. They are fixed: anything variable is an argument.

// A script (for bash) whose whole output is cut to size before the shell
// hands it over. It ends with END on a line of its own, so output that was
// cut short (by the cap, a timeout or the script dying) is told apart from a
// whole one. Inside it, a command that fails or whose output is too long
// must never pass unnoticed, so every pipeline ends in `|| bad <what>` (the
// rest still counts, and the card says the check is incomplete) or in
// `|| exit 1` (nothing can be judged without it):
//   pipefail    a pipeline fails when any command in it fails
//   cap N       passes on N lines of up to MAX_LINE bytes, and fails if
//               there was more
//   match ...   grep, for which finding nothing is not a failure
//   bad WHAT    adds a "!" row naming what couldn't be read whole
// LC_ALL=C reads names and lines as bytes, so none is skipped for its
// encoding, and gives the messages checked below in English.
var END = "--8<-- end --8<--"
var HELPERS = [
  "set -o pipefail; export LC_ALL=C",
  "cap() { awk -v n=\"$1\" 'NR > n { x = 1; exit } length($0) > " + MAX_LINE + " { $0 = substr($0, 1, " + MAX_LINE + "); x = 1 } { print } END { if (x) exit 9 }'; }",
  "match() { grep \"$@\" || [ $? -eq 1 ]; }",
  "bad() { printf '!\\t%s\\n' \"$1\"; }"
].join("\n")
function capped(bytes, script) {
  return HELPERS + "\n{\n" + script + "\nprintf '%s\\n' '" + END + "'\n} | cut -c1-" + (MAX_LINE + 65) + " | head -c " + bytes
}

// The output of a capped command without its END line, or null when the
// command failed or its output is not whole.
function complete(exitCode, text) {
  if (exitCode !== 0 || typeof text !== "string") return null
  var t = text.replace(/\n+$/, "")
  if (t !== END && t.slice(-END.length - 1) !== "\n" + END) return null
  return t.slice(0, t.length - END.length)
}

// Reads files for the scan, in perl (which Omarchy depends on). Each is
// opened once, following links, and what was opened is what gets checked:
// it must be a regular file, and at most the limit plus one byte is read
// from it, so neither a link nor a file that grows can get past the limit.
// The checksum and the lines come from those same bytes. NUL bytes are
// dropped before looking for lines, so one planted in a file doesn't hide
// it. A file that is skipped always gets a row that says so.
//   all LIMIT PATTERN    paths from stdin, NUL-separated. For each, one of:
//                          H  its sha256, then its matching lines as C rows
//                          N  there is nothing to read: a link to nothing,
//                             or to /dev/null (switched off)
//                          !  it couldn't be read, or is over the limit
//   lines LIMIT PATTERN FILE    its matching lines as L rows; fails if it
//                          couldn't be read, or is over the limit
var READER = [
  "use strict; use Fcntl; use Errno; use Digest::SHA;",
  "my ($mode, $max, $re, $one) = @ARGV; $re = qr/$re/;",
  "binmode STDIN; binmode STDOUT;",
  "sub slurp { my $f = shift;",
  "  if (!stat $f) { return (($!{ENOENT} || $!{ENOTDIR}) && -l $f) ? \"none\" : \"bad\" }",
  "  if (-c _) { my $d = (stat _)[6]; my $n = (stat \"/dev/null\")[6]; return $d == $n ? \"none\" : \"bad\" }",
  "  return \"bad\" unless -f _;",
  "  sysopen(my $h, $f, O_RDONLY | O_NONBLOCK | O_NOCTTY) or return \"bad\";",
  "  return \"bad\" unless stat($h) && -f _;",
  "  my $b = \"\";",
  "  while (length($b) <= $max) {",
  "    my $n = sysread($h, $b, $max + 1 - length($b), length($b));",
  "    return \"bad\" unless defined $n;",
  "    last if $n == 0;",
  "  }",
  "  return length($b) > $max ? (\"over\", substr($b, 0, $max)) : (\"ok\", $b);",
  "}",
  "sub show { my ($b, $lead) = @_; $b =~ tr/\\000//d; my $i = 0;",
  "  for my $l (split /\\n/, $b) { $i++; print $lead, $i, \":\", $l, \"\\n\" if $l =~ $re }",
  "}",
  "if ($mode eq \"lines\") {",
  "  my ($s, $b) = slurp($one);",
  "  show($b, \"L\\t\") if defined $b;",
  "  close(STDOUT) or exit 1; exit($s eq \"ok\" ? 0 : 1);",
  "}",
  "$/ = \"\\0\";",
  "while (my $f = <STDIN>) { chomp $f;",
  "  my ($s, $b) = slurp($f);",
  "  if ($s eq \"none\") { print \"N\\t$f\\n\"; next }",
  "  if ($s ne \"ok\") { print \"!\\t$f\\n\"; next }",
  "  print \"H\\t\", Digest::SHA::sha256_hex($b), \"  $f\\n\";",
  // A compiled generator is a program: its checksum is its check.
  "  show($b, \"C\\t$f:\") unless $b =~ /^\\x7fELF/;",
  "}",
  "close(STDOUT) or exit 1;"
].join("\n")

// Lists every place, with a type, size, time and link target for each
// file, a sha256 of each, the lines in them that run something, and the
// lines of the files that are read line by line. $1 is the home folder and
// $2 a root prefix, both empty when run for real (the tests use a fake
// tree). A name with a control character can't be listed safely, so only
// its folder is reported. Files that can't be read, or are too big to, are
// still listed, and get a "!" row too.
var SCAN = capped(MAX_SCAN, [
  "H=${1:-$HOME}; R=$2",
  "READER='" + READER + "'",
  "P='^[[:space:]]*(Exec[A-Za-z]*|Description|Name|Hidden|X-GNOME-Autostart-enabled|Image|PodmanArgs|Environment|Unit)[[:space:]]*=|RUN[+:]?=|PROGRAM=|IMPORT\\{program\\}|LD_PRELOAD'",
  "pick() { find \"$d\" -mindepth 1 -maxdepth 2 ! -name '*[[:cntrl:]]*' ! -lname '*[[:cntrl:]]*' \\( \"${N[@]}\" \\) \\( -type f -o -type l \\) \"$@\" 2>/dev/null; }",
  "files() { k=$1; d=$2; shift 2; N=(\"$@\"); [ -d \"$d\" ] || return 0",
  "  find \"$d\" -mindepth 1 -maxdepth 2 \\( -name '*[[:cntrl:]]*' -o -lname '*[[:cntrl:]]*' \\) -printf \"X\\t$k\\t%h\\n\" 2>/dev/null | sort -u | cap 20 || bad \"$d\"",
  "  pick -printf \"F\\t$k\\t%y\\t%s\\t%T@\\t%p\\t%l\\n\" | cap 3000 || bad \"$d\"",
  "  m=" + MAX_FILE + "; [ \"$k\" != generator ] || m=" + MAX_GENERATOR,
  "  pick -print0 | perl -e \"$READER\" all \"$m\" \"$P\" | cap 30000 || bad \"$d\"",
  "}",
  "for d in \"$R/etc/systemd/system\" \"$R/usr/lib/systemd/system\" \"$R/usr/local/lib/systemd/system\"; do files unit-s \"$d\" -name '*.service' -o -name '*.timer' -o -name '*.socket' -o -name '*.path' -o -name '*.conf'; done",
  "for d in \"$R/etc/systemd/user\" \"$R/usr/lib/systemd/user\" \"$R/usr/local/lib/systemd/user\" \"$H/.config/systemd/user\" \"$H/.local/share/systemd/user\"; do files unit-u \"$d\" -name '*.service' -o -name '*.timer' -o -name '*.socket' -o -name '*.path' -o -name '*.conf'; done",
  "files quadlet-u \"$H/.config/containers/systemd\" -name '*.container' -o -name '*.pod' -o -name '*.kube' -o -name '*.build'",
  "files quadlet-s \"$R/etc/containers/systemd\" -name '*.container' -o -name '*.pod' -o -name '*.kube' -o -name '*.build'",
  "for d in \"$H/.config/autostart\" \"$R/etc/xdg/autostart\"; do files autostart \"$d\" -name '*.desktop'; done",
  "for d in \"$R/etc/pacman.d/hooks\" \"$R/usr/share/libalpm/hooks\"; do files hook \"$d\" -name '*.hook'; done",
  "for d in \"$R/etc/udev/rules.d\" \"$R/usr/lib/udev/rules.d\"; do files udev \"$d\" -name '*.rules'; done",
  "for d in \"$R/etc/systemd/system-generators\" \"$R/usr/lib/systemd/system-generators\" \"$R/usr/local/lib/systemd/system-generators\" \"$R/etc/systemd/user-generators\" \"$R/usr/lib/systemd/user-generators\"; do files generator \"$d\" -name '*'; done",
  "files profile \"$R/etc/profile.d\" -name '*.sh' -o -name '*.zsh' -o -name '*.fish'",,
  // Files read line by line: a header for each, then its lines.
  "for d in \"$H/.config/fish/conf.d\" \"$H/.config/environment.d\" \"$H/.config/hypr\" \"$H/.config/hypr\"/*/ \"$H/.ssh\" \"$R/etc/cron.d\"; do",
  "  [ ! -d \"$d\" ] || { [ -r \"$d\" ] && [ -x \"$d\" ]; } || bad \"${d%/}\"",
  "done",
  "lines() { k=$1; p=$2; shift 2; for f in \"$@\"; do",
  "  [ -f \"$f\" ] || continue",
  "  case $f in *[[:cntrl:]]*) bad \"${f%/*}\"; continue;; esac",
  "  [ -r \"$f\" ] || { bad \"$f\"; continue; }",
  "  printf 'P\\t%s\\t%s\\n' \"$k\" \"$f\"",
  "  perl -e \"$READER\" lines " + MAX_LINES_FILE + " \"$p\" \"$f\" | cap 2000 || bad \"$f\"",
  "done; }",
  "A='[^[:space:]]'",
  "lines rc \"$A\" \"$H/.bashrc\" \"$H/.bash_profile\" \"$H/.bash_login\" \"$H/.profile\" \"$H/.zshrc\" \"$H/.zprofile\" \"$H/.zshenv\" \"$H/.zlogin\" \"$H/.xprofile\" \"$H/.config/fish/config.fish\" \"$H\"/.config/fish/conf.d/*.fish \"$H\"/.config/environment.d/*.conf",
  "lines sysrc \"$A\" \"$R/etc/profile\" \"$R/etc/bash.bashrc\" \"$R/etc/environment\" \"$R/etc/zsh/zshrc\" \"$R/etc/zsh/zprofile\" \"$R/etc/zsh/zshenv\"",
  "lines hypr 'exec_on_start|launch_on_start|^[[:space:]]*exec(-once)?[[:space:]]*=' \"$H\"/.config/hypr/*.lua \"$H\"/.config/hypr/*.conf \"$H\"/.config/hypr/*/*.lua \"$H\"/.config/hypr/*/*.conf",
  "lines sshkey \"$A\" \"$H/.ssh/authorized_keys\" \"$H/.ssh/authorized_keys2\"",
  "lines sshrc \"$A\" \"$H/.ssh/rc\"",
  "lines cron \"$A\" \"$R/etc/crontab\" \"$R\"/etc/cron.d/*",
  "lines preload \"$A\" \"$R/etc/ld.so.preload\"",,
  // Having no crontab is the one failure of crontab -l that is fine.
  "if [ -z \"$R\" ] && command -v crontab >/dev/null 2>&1; then",
  "  if c=$(crontab -l 2>/dev/null); then printf 'P\\tcron\\tcrontab\\n'; printf '%s\\n' \"$c\" | match -n -a -E -e \"$A\" | cap 2000 | sed 's/^/L\\t/' || bad crontab",
  "  else case $(crontab -l 2>&1) in *'no crontab for'*) ;; *) bad crontab;; esac; fi",
  "fi"
].join("\n"))

// Who owns each path ($@), the packages that came from outside the official
// repos, whether an SSH server is running, and the checksums the owning
// packages recorded for the files in the folders Foothold watches. Any
// failure in here ends it: with half the owners, files would look unowned.
// pacman's own exit code can't tell (-Qo exits with the number of unowned
// paths, -Qmq with 1 when there are none), so its answers are counted: one
// for each path, and no other error.
var INSPECT = capped(MAX_INSPECT, [
  "o=$(stdbuf -oL pacman -Qo -- \"$@\" 2>&1 | head -c 4000000)",
  "[ ${#o} -lt 3999000 ] || exit 1",
  "printf '%s\\n' \"$o\" | awk -v n=$# '/^\\/.* is owned by / || /^error: No package owns / { c++; next } /^error:/ { x = 1 } END { exit (x || c < n) ? 1 : 0 }' || exit 1",
  "printf '%s\\n%s\\n' \"$o\" '" + SECTION + "'",
  "m=$(pacman -Qmq 2>/dev/null); s=$?",
  "[ $s -eq 0 ] || { [ $s -eq 1 ] && [ -z \"$m\" ] && [ -z \"$(pacman -Qmq 2>&1)\" ]; } || exit 1",
  "printf '%s\\n' \"$m\" | cap 5000 || exit 1; printf '%s\\n' '" + SECTION + "'",
  "a=$(systemctl is-active sshd.service sshd.socket 2>/dev/null)",
  "[ \"$(printf '%s\\n' \"$a\" | match -c .)\" -eq 2 ] || exit 1; printf '%s\\n%s\\n' \"$a\" '" + SECTION + "'",
  "printf '%s\\n' \"$o\" | sed -n 's/^.* is owned by \\([^ ]*\\) \\([^ ]*\\)$/\\1-\\2/p' | sort -u | cap 2000 | while read -r v; do",
  "  case $v in ''|*[!A-Za-z0-9@._+:-]*) continue;; esac",
  "  m=/var/lib/pacman/local/$v/mtree; [ -e \"$m\" ] || continue",
  "  zcat -- \"$m\" 2>/dev/null | match -E '^\\./(etc|usr/lib/systemd|usr/local/lib/systemd|usr/share/libalpm/hooks|usr/lib/udev/rules\\.d)/[^ ]* .*sha256digest=' | match -o -E '^[^ ]+|sha256digest=[0-9a-f]{64}' | paste -d ' ' - - | cap 20000 || exit 1",
  "done || exit 1"
].join("\n"))

// For each unit ($@ as u:<name> or s:<name>): its state and processes, the
// program each process runs (which only the user's own processes show),
// then the machine's sockets (ss names only the user's own processes, which
// is enough for user units).
var MAX_PIDS = 400
var RUNTIME = capped(MAX_RUNTIME, [
  "for a do n=${a#?:}; case $a in u:*) f=--user;; *) f=--system;; esac",
  "  st=$(systemctl $f show -p ActiveState --value -- \"$n\" 2>/dev/null) && [ -n \"$st\" ] || bad \"$n\"",
  "  cg=$(systemctl $f show -p ControlGroup --value -- \"$n\" 2>/dev/null) || bad \"$n\"",
  "  ps=''; case $cg in /*) g=/sys/fs/cgroup$cg",
  "    if [ -d \"$g\" ]; then ps=$(find \"$g\" -maxdepth 4 -name cgroup.procs -exec cat -- {} + 2>/dev/null | cap " + MAX_PIDS + " | tr '\\n' ' ') || [ ! -d \"$g\" ] || bad \"$n\"; fi;; esac",
  "  printf 'U\\t%s\\t%s\\t%s\\n' \"$a\" \"$st\" \"$ps\"",
  "  for p in $ps; do e=$(readlink \"/proc/$p/exe\" 2>/dev/null) && printf 'E\\t%s\\t%s\\n' \"$p\" \"$e\"; done",
  "done; printf '%s\\n' '" + SECTION + "'",
  "ss -tunapH 2>/dev/null | cap 5000 || bad ss"
].join("\n"))

// Saves $1 as seen.json. The folder must be a real one of the user's own:
// the script moves into it first and then checks that this is where it is,
// so a link in its place, planted before or meanwhile, can't send the write
// elsewhere. mktemp makes a new file (O_EXCL, mode 600) with a random name,
// and the rename replaces a link at seen.json instead of following it.
var SAVE = [
  "d=\"${XDG_STATE_HOME:-$HOME/.local/state}/io.github.taatzone.foothold\"",
  "mkdir -p -- \"$d\" && cd -P -- \"$d\" || exit 1",
  "[ ! -L \"$d\" ] && [ . -ef \"$d\" ] && [ -O . ] || exit 1",
  "t=$(mktemp ./.seen.json.XXXXXXXX) || exit 1",
  "if printf '%s\\n' \"$1\" > \"$t\" && mv -f -T -- \"$t\" ./seen.json; then exit 0; fi",
  "rm -f -- \"$t\"; exit 1"
].join("\n")

// ---- Small helpers

function str(v) { return typeof v === "string" ? v : "" }

function cc(a, b) { return String.fromCharCode(a) + "-" + String.fromCharCode(b) }
var UNSAFE = new RegExp("[" + cc(0, 31) + cc(127, 159) + cc(0x200b, 0x200f) + cc(0x2028, 0x202e) + cc(0x2066, 0x2069) + String.fromCharCode(0xfeff) + "]", "g")
var CONTROL = new RegExp("[" + cc(0, 31) + String.fromCharCode(127) + "]")

// Text made safe to show: printable, one line, bounded.
function clean(value, max) {
  var s = str(value).replace(UNSAFE, " ").replace(/\s+/g, " ").trim()
  var m = max || MAX_TEXT
  return s.length > m ? s.slice(0, m - 1) + "…" : s
}

function validPath(p) {
  return typeof p === "string" && p.length > 1 && p.length <= 1024 && p.charAt(0) === "/" && !CONTROL.test(p)
}

function unitName(v) {
  var s = str(v)
  return /^[A-Za-z0-9@._:\\-]{1,200}$/.test(s) ? s : ""
}

function basename(p) { var i = p.lastIndexOf("/"); return i >= 0 ? p.slice(i + 1) : p }
function dirname(p) { var i = p.lastIndexOf("/"); return i > 0 ? p.slice(0, i) : "/" }

// /a/./b/../c -> /a/c
function normalize(p) {
  var out = []
  var parts = p.split("/")
  for (var i = 0; i < parts.length; i++) {
    var s = parts[i]
    if (s === "" || s === ".") continue
    if (s === "..") out.pop(); else out.push(s)
  }
  return "/" + out.join("/")
}

function resolveLink(path, target) {
  if (!target) return ""
  return normalize(target.charAt(0) === "/" ? target : dirname(path) + "/" + target)
}

// Two FNV-1a hashes side by side: 16 hex characters.
function fnv(s, seed) {
  var h = seed >>> 0
  for (var i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i)
    h = Math.imul(h, 16777619) >>> 0
  }
  return ("0000000" + h.toString(16)).slice(-8)
}
function hash(s) { return fnv(s, 2166136261) + fnv(s, 33554467) }

// For a shell command shown to copy: one argument, single-quoted.
function quote(s) { return "'" + str(s).replace(/'/g, "'\\''") + "'" }

// A path to copy: one under a home folder is written from $HOME, so the
// user name isn't in it.
function quotePath(p) {
  var m = /^\/home\/[^\/]+\/(.+)$/.exec(str(p))
  return m ? "\"$HOME\"/" + quote(m[1]) : quote(p)
}

// A path to show: ~/ for the home folder.
function tilde(p) { return str(p).replace(/^\/home\/[^\/]+\//, "~/") }

// ---- Parsing the scan

function emptyScan() { return { files: {}, order: [], hashes: {}, content: {}, lines: [], weird: [], incomplete: false, missed: [] } }

// Something couldn't be read whole: remember that, and what it was.
function miss(o, what) {
  o.incomplete = true
  var w = clean(what, 200)
  if (w !== "" && o.missed.length < 20 && o.missed.indexOf(w) < 0) o.missed.push(w)
}

function parseScan(text) {
  var scan = emptyScan()
  var raw = str(text)
  if (raw.length > MAX_INPUT) { raw = raw.slice(0, MAX_INPUT); miss(scan, "") }
  var rows = raw.split("\n")
  var pending = []
  var current = null
  var nothing = {}
  for (var i = 0; i < rows.length; i++) {
    var row = rows[i]
    if (row.length > MAX_LINE + 64) { miss(scan, ""); continue }
    var tag = row.slice(0, 2)
    if (tag === "F\t") {
      var f = row.split("\t")
      if (f.length < 7) continue
      var path = f[5]
      if (!validPath(path) || scan.files[path]) continue
      if (scan.order.length >= MAX_ENTRIES) { miss(scan, dirname(path)); continue }
      var mtime = Number(f[4])
      scan.files[path] = {
        kind: f[1], type: f[2] === "l" ? "l" : "f", size: Number(f[3]) || 0,
        mtime: isFinite(mtime) ? Math.round(mtime * 1000) : 0,
        path: path, link: f[2] === "l" ? f.slice(6).join("\t") : ""
      }
      scan.order.push(path)
    } else if (tag === "H\t") {
      var m = /^H\t([0-9a-f]{64})  (.+)$/.exec(row)
      if (m && validPath(m[2])) scan.hashes[m[2]] = m[1]
    } else if (tag === "N\t") {
      nothing[row.slice(2)] = true
    } else if (tag === "C\t") {
      pending.push(row.slice(2))
    } else if (tag === "X\t") {
      var x = row.split("\t")
      if (x.length < 3) continue
      if (scan.weird.length < 20) scan.weird.push({ kind: x[1], dir: clean(x.slice(2).join(" "), 200) })
      else miss(scan, x.slice(2).join(" "))
    } else if (tag === "!\t") {
      miss(scan, row.slice(2))
    } else if (tag === "P\t") {
      var p = row.split("\t")
      current = p.length >= 3 && (p[2] === "crontab" || validPath(p[2])) ? { kind: p[1], path: p[2] } : null
    } else if (tag === "L\t" && current) {
      var l = /^L\t(\d{1,7}):(.*)$/.exec(row)
      if (l && scan.lines.length >= 20000) miss(scan, current.path)
      else if (l) scan.lines.push({ kind: current.kind, path: current.path, n: Number(l[1]), text: l[2] })
    }
  }
  // Every file listed must have been read, or have nothing to read. This
  // holds whatever the reason it wasn't: no row is itself a skipped check.
  for (var c = 0; c < scan.order.length; c++) {
    var q = scan.order[c]
    if (!scan.hashes[q] && !nothing[q]) miss(scan, q)
  }
  // A C row is path:line:text, and a path may hold a colon itself, so
  // each line is matched against the paths that were listed.
  for (var j = 0; j < pending.length; j++) {
    var s = pending[j]
    var at = s.indexOf(":")
    while (at > 0) {
      var cand = s.slice(0, at)
      if (scan.files[cand]) {
        var rest = /^(\d{1,7}):(.*)$/.exec(s.slice(at + 1))
        if (rest) {
          var list = scan.content[cand] || (scan.content[cand] = [])
          if (list.length < 2000) list.push({ n: Number(rest[1]), text: rest[2] })
          else miss(scan, cand)
        }
        break
      }
      at = s.indexOf(":", at + 1)
    }
  }
  return scan
}

// ---- Commands inside the files

// "Exec=", "ExecStart=-/usr/bin/x" and the like: [key, value], or null.
function setting(text) {
  var m = /^\s*([A-Za-z][A-Za-z0-9-]*)\s*=\s*(.*)$/.exec(text)
  return m ? [m[1], m[2]] : null
}

function isCommandKey(key) {
  return /^Exec[A-Za-z]*$/.test(key) || key === "PodmanArgs"
}

// The program a command runs: the first word, past systemd's prefixes and
// `env VAR=x`.
function programOf(command) {
  var s = str(command).trim().replace(/^[-@:+!|]+/, "")
  var words = s.split(/\s+/)
  var i = 0
  if (words[i] === "env" || /\/env$/.test(words[i] || "")) {
    i++
    while (i < words.length && (/^[A-Za-z_][A-Za-z0-9_]*=/.test(words[i]) || words[i].charAt(0) === "-")) i++
  }
  var w = (words[i] || "").replace(/^["']|["']$/g, "")
  return w
}

// Paths at the start of a command, anywhere in the text: the first word,
// and after ; & | ( ` $( exec nohup setsid sudo sh -c and the like.
function commandPaths(text) {
  var out = []
  var re = /(?:^|[;&|`(]|\$\(|\b(?:exec|nohup|setsid|sudo|env|sh -c|bash -c|zsh -c|dash -c)\s)\s*['"]?((?:~|\$HOME|\$\{HOME\}|\/)[^\s'";&|)`]*)/g
  var s = str(text)
  var m
  var guard = 0
  while ((m = re.exec(s)) !== null && guard++ < 50) {
    if (m[1].length > 1) out.push(m[1])
    if (re.lastIndex === m.index) re.lastIndex++
  }
  return out
}

// The part of a path under the home folder, or null.
function homeRel(p) {
  var m = /^(?:~|\$HOME|\$\{HOME\}|\/home\/[^\/]+|\/root)\/(.*)$/.exec(p)
  return m ? m[1] : null
}

var HOME_OK = /^\.(local|config|cargo|bun|deno|npm-global|nix-profile|volta|pyenv|rbenv|nvm|sdkman|rustup)\//

// Where a program runs from: "temp", "hidden" or "".
function placeOf(p) {
  var s = str(p)
  if (/^\/(tmp|var\/tmp|dev\/shm)\//.test(s)) return "temp"
  var rel = homeRel(s)
  if (rel !== null) {
    if (/^\.cache\//.test(rel)) return "temp"
    var rest = HOME_OK.test(rel) ? rel.replace(/^[^\/]+\//, "") : rel
    return /(^|\/)\.[^\/.][^\/]*/.test(rest) || /(^|\/)\.\.[^\/]+/.test(rest) ? "hidden" : ""
  }
  return /\/\.[^\/.][^\/]*/.test(s) ? "hidden" : ""
}

// What a line of text does that malware usually does: a list of reasons.
function patterns(text) {
  var s = str(text)
  var out = []
  function add(code) { if (out.indexOf(code) < 0) out.push(code) }
  if (/\b(curl|wget|fetch)\b[^\n|]*\|\s*(sudo\s+)?(ba|da|k|z)?sh\b/.test(s) ||
      /\b(ba|da|k|z)?sh\s+(-c\s+)?["']?\$\(\s*(curl|wget)\b/.test(s) ||
      /<\(\s*(curl|wget)\b/.test(s) ||
      /\b(curl|wget)\b[^\n|]*\|\s*(python[0-9.]*|perl|ruby|node)\b/.test(s)) add("download")
  if (/\bbase64\s+(-d|--decode|-D)\b/.test(s) || /\bxxd\s+-r/.test(s) || /\bopenssl\s+(enc|base64)\b[^\n]*\s-d\b/.test(s) ||
      /\b(exec|eval)\s*\(\s*(base64|codecs|zlib|bytes\.fromhex|__import__|atob)/.test(s) ||
      /frombase64string/i.test(s) || /[A-Za-z0-9+\/]{160,}={0,2}/.test(s) || /(\\x[0-9a-fA-F]{2}){8,}/.test(s)) add("encoded")
  if (/\/dev\/(tcp|udp)\//.test(s) || /\b(nc|ncat|netcat)\b[^\n|;]*\s-[ec]\s/.test(s) || /\bncat\b[^\n]*--(sh-)?exec\b/.test(s) ||
      /\bsocat\b[^\n]*\bexec:/i.test(s) || /\b(ba|da|z)?sh\s+-i\b[^\n]*[<>]&/.test(s) ||
      /\bmkfifo\b[^\n]*\b(nc|ncat|netcat|openssl)\b/.test(s) || /\bpython[0-9.]*\b[^\n]*socket[^\n]*(subprocess|pty\.spawn|dup2)/.test(s)) add("remoteShell")
  if (/\bLD_PRELOAD\s*=\s*\S/.test(s)) add("preload")
  if (/\bchmod\s+(-\S+\s+)*([ugoa]*\+[rwxXt]*s|0?[4-7][0-7]{3})\b/.test(s)) add("setuid")
  var paths = commandPaths(s)
  for (var i = 0; i < paths.length; i++) {
    var place = placeOf(paths[i])
    if (place === "temp") add("tempDir")
    else if (place === "hidden") add("hiddenDir")
  }
  return out
}

var RED = ["tempDir", "hiddenDir", "download", "encoded", "remoteShell", "preload", "setuid",
  "systemFolder", "imitates", "generator", "weirdName", "deleted", "netUnowned", "sshKey", "linkOut"]

// Unit names that belong to the system: an unowned one is pretending.
var SYSTEM_NAMES = /^(systemd-|dbus|polkit|udev|kworker|kthread|networkmanager|network-|pipewire|wireplumber|pulseaudio|gnome-|kde-|xdg-|gvfs|at-spi|sshd|cron|snapd|apt-|update-|kernel|init|getty|login|journal|accounts-daemon|upower|bluetooth|avahi|cups|firewalld|ufw|iwd|wpa_supplicant)/i

// Services that let other computers in.
var REMOTE_NAMES = /^(sshd|ssh|dropbear|telnet|x11vnc|wayvnc|tigervnc|vnc|xrdp|teamviewer|anydesk|rustdesk|ngrok|cloudflared|frpc|frps|chisel|tailscaled|zerotier|sunshine|gnome-remote-desktop|krdp)/i

function unitKind(kind) { return kind === "unit-s" || kind === "unit-u" }
function quadletKind(kind) { return kind === "quadlet-s" || kind === "quadlet-u" }

// What a file in the scan is: a unit, an enable link (in .wants/.requires),
// a drop-in (in a .d folder), or what the scan said.
function role(file) {
  var parent = basename(dirname(file.path))
  if (unitKind(file.kind)) {
    if (/\.(wants|requires|upholds)$/.test(parent)) return "enable"
    if (/\.d$/.test(parent)) return /\.conf$/.test(file.path) ? "dropin" : "skip"
    if (/\.conf$/.test(file.path)) return "skip"
    return "unit"
  }
  return file.kind
}

function userScope(file) {
  return file.kind === "unit-u" || file.kind === "quadlet-u" || /^\/(home\/[^\/]+|root)\//.test(file.path) ||
    /\/user-generators\//.test(file.path)
}

// The service a quadlet makes: web.container -> web.service.
function quadletService(path) {
  var b = basename(path)
  var m = /^(.+)\.(container|pod|kube|build)$/.exec(b)
  if (!m) return ""
  return m[2] === "pod" ? m[1] + "-pod.service" : m[2] === "build" ? m[1] + "-build.service" : m[1] + ".service"
}

// ---- Everything pacman knows

function parseInspect(text) {
  var out = { owner: {}, foreign: {}, sshd: false, digest: {}, ok: false }
  var raw = str(text)
  if (raw.length > MAX_INPUT) return out
  var parts = raw.split("\n" + SECTION + "\n")
  if (parts.length < 4) return out
  out.ok = true
  var rows = parts[0].split("\n")
  for (var i = 0; i < rows.length; i++) {
    var m = /^(\/.*) is owned by (\S+) (\S+)$/.exec(rows[i])
    if (m && validPath(m[1])) out.owner[m[1]] = { pkg: m[2], ver: m[2] + "-" + m[3] }
  }
  var f = parts[1].split("\n")
  for (var j = 0; j < f.length; j++) if (/^[A-Za-z0-9@._+-]{1,200}$/.test(f[j])) out.foreign[f[j]] = true
  out.sshd = /(^|\n)active(\n|$)/.test(parts[2])
  var d = parts.slice(3).join("\n" + SECTION + "\n").split("\n")
  for (var k = 0; k < d.length; k++) {
    var g = /^\.(\/\S+) sha256digest=([0-9a-f]{64})$/.exec(d[k])
    if (!g) continue
    var p = g[1].replace(/\\([0-7]{3})/g, function(_, o) { return String.fromCharCode(parseInt(o, 8)) })
    if (validPath(p)) out.digest[p] = g[2]
  }
  return out
}

// ---- Entries

function linesOf(scan, path) { return scan.content[path] || [] }

function field(lines, key) {
  for (var i = 0; i < lines.length; i++) {
    var s = setting(lines[i].text)
    if (s && s[0] === key) return s[1]
  }
  return ""
}

// The commands a file runs: [{n, text, program}].
function commandsOf(file, lines) {
  var out = []
  for (var i = 0; i < lines.length; i++) {
    var t = lines[i].text
    if (/^\s*[#;]/.test(t)) continue
    if (file.kind === "udev") {
      var u = /(RUN|PROGRAM|IMPORT\{program\})[+:]?=+\s*"([^"]*)"/.exec(t)
      if (u) out.push({ n: lines[i].n, text: u[2], program: programOf(u[2]) })
      continue
    }
    var s = setting(t)
    if (!s) continue
    // systemd's %h is the home folder.
    s[1] = s[1].replace(/%h(?=\/|\s|$)/g, "~")
    if (isCommandKey(s[0])) out.push({ n: lines[i].n, text: s[1], program: s[0] === "PodmanArgs" ? "" : programOf(s[1]) })
    else if (s[0] === "Environment" && /LD_PRELOAD/.test(s[1])) out.push({ n: lines[i].n, text: s[1], program: "" })
  }
  return out
}

// The paths the second command asks pacman about.
function inspectArgs(scan) {
  var set = {}
  var out = []
  function add(p) {
    if (!validPath(p) || p === "/dev/null" || set[p]) return
    if (out.length >= MAX_PATHS) { miss(scan, p); return }
    set[p] = true
    out.push(p)
  }
  for (var i = 0; i < scan.order.length; i++) {
    var file = scan.files[scan.order[i]]
    var r = role(file)
    if (r === "skip") continue
    add(file.type === "l" ? resolveLink(file.path, file.link) : file.path)
    var cmds = commandsOf(file, linesOf(scan, file.path))
    for (var j = 0; j < cmds.length; j++) {
      var p = cmds[j].program
      if (p.charAt(0) === "/") add(normalize(p))
      else if (/^[A-Za-z0-9._+-]{1,100}$/.test(p)) add("/usr/bin/" + p)
    }
  }
  return out
}

function ownerOf(insp, path) { return path && insp.owner[path] ? insp.owner[path] : null }

function programOwner(insp, program) {
  if (!program) return null
  if (program.charAt(0) === "/") return ownerOf(insp, normalize(program))
  return ownerOf(insp, "/usr/bin/" + program)
}

function isPath(p) { return /^(\/|~\/|\$HOME\/|\$\{HOME\}\/)/.test(str(p)) }

function addReason(e, code) { if (e.reasons.indexOf(code) < 0) e.reasons.push(code) }

function levelOf(reasons) {
  var level = 0
  for (var i = 0; i < reasons.length; i++) level = Math.max(level, RED.indexOf(reasons[i]) >= 0 ? 2 : 1)
  return level
}

function baseEntry(kind, path) {
  return { key: "", hash: "0", kind: kind, user: false, path: path, name: "", desc: "", when: 0, line: 0,
    level: 0, reasons: [], commands: [], owner: "", program: "", programOwner: "", unit: "",
    target: "", running: null }
}

// One entry for a file, or null when there is nothing to judge.
function fileEntry(scan, insp, file, packagedUnits, systemAutostart) {
  var r = role(file)
  if (r === "skip") return null
  var e = baseEntry(r === "unit" || r === "enable" || r === "dropin" ? r : quadletKind(file.kind) ? "quadlet" : file.kind, file.path)
  e.user = userScope(file)
  e.when = file.mtime
  e.name = basename(file.path)
  var real = file.type === "l" ? resolveLink(file.path, file.link) : file.path
  if (file.type === "l") {
    if (real === "/dev/null") return null           // masked: switched off
    e.target = real
  }
  var lines = linesOf(scan, file.path)
  e.hash = file.type === "l" ? hash(real) : (scan.hashes[file.path] || "0").slice(0, 16)
  e.key = e.kind + ":" + hash(file.path)
  var owner = ownerOf(insp, real)
  e.owner = owner ? owner.pkg : ""
  var desc = field(lines, "Description") || field(lines, "Name")
  e.desc = clean(desc, 120)

  if (r === "enable") {
    // The unit it enables is judged on its own; an enable link is worth a
    // look only when it lets other computers in, or points somewhere odd.
    if (/^\/usr\//.test(file.path)) return null
    if (REMOTE_NAMES.test(e.name)) addReason(e, "remoteAccess")
    var where = placeOf(real)
    if (where !== "" || (e.target && !/^\/(usr|etc|home|root)\//.test(e.target) && e.target !== "/dev/null")) addReason(e, "linkOut")
    e.unit = unitName(e.name)
    e.level = levelOf(e.reasons)
    return e
  }

  if (file.kind === "autostart") {
    if (/^true$/i.test(field(lines, "Hidden").trim())) return null        // switches one off
    if (/^false$/i.test(field(lines, "X-GNOME-Autostart-enabled").trim())) return null
  }

  var cmds = commandsOf(file, lines)
  e.commands = cmds.slice(0, 4).map(function(c) { return { n: c.n, text: clean(c.text) } })
  if (cmds.length > 0 && cmds[0].program) {
    e.program = clean(cmds[0].program, 200)
    var po = programOwner(insp, cmds[0].program)
    e.programOwner = po ? po.pkg : ""
  }
  if (r === "unit") e.unit = unitName(e.name)
  if (quadletKind(file.kind)) e.unit = unitName(quadletService(file.path))

  var packaged = !!owner
  var foreign = packaged && !!insp.foreign[owner.pkg]
  var digest = insp.digest[real]
  var mine = scan.hashes[file.path]
  var altered = packaged && file.type !== "l" && !!digest && !!mine && digest !== mine

  // A file a package put there and nobody changed is trusted as it is.
  var trusted = packaged && !foreign && !altered

  // A copy of a system autostart file that runs the same thing.
  if (!packaged && file.kind === "autostart" && e.user) {
    var sys = systemAutostart[e.name]
    if (sys !== undefined && sys === field(lines, "Exec")) return null
  }

  if (packaged) {
    if (foreign) addReason(e, "aur")
    if (altered) addReason(e, "changed")
  } else {
    if ((file.kind === "udev" || r === "dropin") && cmds.length === 0) return null   // runs nothing
    if (file.kind === "generator") addReason(e, "generator")
    else if (/^\/usr\//.test(real) && !/^\/usr\/local\//.test(real)) addReason(e, "systemFolder")
    else addReason(e, "unowned")
    if ((r === "unit") && SYSTEM_NAMES.test(e.name) && !packagedUnits[e.name]) addReason(e, "imitates")
    if (file.type === "l" && placeOf(real) !== "") addReason(e, "linkOut")
  }

  if (!trusted) {
    for (var i = 0; i < cmds.length; i++) {
      var found = patterns(cmds[i].text)
      for (var k = 0; k < found.length; k++) addReason(e, found[k])
      var place = placeOf(cmds[i].program)
      if (place === "temp") addReason(e, "tempDir")
      else if (place === "hidden") addReason(e, "hiddenDir")
    }
    if (file.kind === "profile") {
      for (var j = 0; j < lines.length; j++) {
        var more = patterns(lines[j].text)
        for (var q = 0; q < more.length; q++) addReason(e, more[q])
      }
    }
    if (isPath(e.program) && !e.programOwner && !packaged) addReason(e, "programUnowned")
  }
  if (file.kind === "generator" && placeOf(real) !== "") addReason(e, "hiddenDir")
  e.level = levelOf(e.reasons)
  return e
}

// The kinds read line by line, and which lines count.
function lineEntry(item, insp) {
  var t = item.text
  if (/^\s*(#|--|;|$)/.test(t)) return null
  var kind = item.kind
  if (kind === "sysrc") {
    // System files: a package owns them; only what malware does counts.
    kind = "rc"
  }
  if (kind === "cron" && /^\s*[A-Za-z_][A-Za-z0-9_]*\s*=/.test(t)) return null     // a variable, not a job
  var e = baseEntry(kind, item.path)
  e.line = item.n
  e.commands = [{ n: item.n, text: clean(t) }]
  e.key = kind + ":" + hash(item.path) + ":" + hash(t.trim())
  e.hash = "1"
  var found = patterns(t)
  for (var i = 0; i < found.length; i++) addReason(e, found[i])
  if (kind === "hypr") addReason(e, "hyprStart")
  else if (kind === "cron") addReason(e, "cron")
  else if (kind === "sshrc") addReason(e, "sshRc")
  else if (kind === "preload") addReason(e, "preload")
  else if (kind === "sshkey") {
    var k = /(?:^|\s)((?:sk-)?(?:ssh|ecdsa)-[A-Za-z0-9@.-]+)\s+([A-Za-z0-9+\/=]{16,})(?:\s+(.*))?$/.exec(t)
    if (!k) return null
    e.name = clean(k[1] + " …" + k[2].replace(/=+$/, "").slice(-12) + (k[3] ? " " + k[3] : ""), 120)
    e.commands = []
    addReason(e, insp.sshd ? "sshKey" : "sshKeyIdle")
  }
  e.level = levelOf(e.reasons)
  return e.level > 0 ? e : null
}

// Every entry worth showing, judged: [{...}] sorted red first, newest first.
// null when pacman couldn't be asked: without it every file would look
// unowned, and that must not turn into a screen of red alerts.
function build(scan, insp) {
  if (!scan || !insp || !insp.ok) return null
  var usr = false
  for (var u = 0; u < scan.order.length && !usr; u++) usr = /^\/usr\//.test(scan.order[u])
  if (usr && Object.keys(insp.owner).length === 0) return null
  var packagedUnits = {}
  var systemAutostart = {}
  for (var i = 0; i < scan.order.length; i++) {
    var f = scan.files[scan.order[i]]
    if (unitKind(f.kind) && /^\/usr\/lib\/systemd\//.test(f.path)) packagedUnits[basename(f.path)] = true
    if (f.kind === "autostart" && /^\/etc\/xdg\/autostart\//.test(f.path)) systemAutostart[basename(f.path)] = field(linesOf(scan, f.path), "Exec")
  }
  var out = []
  for (var j = 0; j < scan.order.length; j++) {
    var e = fileEntry(scan, insp, scan.files[scan.order[j]], packagedUnits, systemAutostart)
    if (e && e.level > 0) out.push(e)
  }
  for (var k = 0; k < scan.lines.length; k++) {
    var l = lineEntry(scan.lines[k], insp)
    if (l) out.push(l)
  }
  for (var w = 0; w < scan.weird.length; w++) {
    var x = baseEntry("weird", scan.weird[w].dir)
    x.key = "weird:" + hash(scan.weird[w].dir)
    x.hash = "1"
    x.name = scan.weird[w].dir
    addReason(x, "weirdName")
    x.level = 2
    out.push(x)
  }
  return sort(out)
}

function sort(list) {
  return list.slice().sort(function(a, b) { return b.level - a.level || b.when - a.when || (a.path < b.path ? -1 : a.path > b.path ? 1 : a.line - b.line) })
}

// ---- What's running

// The units to look at: those about to be shown, and those whose program
// isn't from a package (they turn red if they also talk to the network).
function runtimeKey(e) {
  if (!e.unit || (e.kind !== "unit" && e.kind !== "quadlet" && e.kind !== "enable")) return ""
  return (e.user ? "u:" : "s:") + e.unit
}

function runtimeArgs(entries) {
  var out = []
  for (var i = 0; i < entries.length && out.length < 60; i++) {
    var a = runtimeKey(entries[i])
    if (a === "") continue
    if (out.indexOf(a) < 0) out.push(a)
  }
  return out
}

function loopback(host) {
  return /^(127\.|\[?::1\]?$|\[::ffff:127\.|localhost)/.test(host)
}

function hostOf(addr) {
  var i = addr.lastIndexOf(":")
  return i > 0 ? addr.slice(0, i) : addr
}

function parseRuntime(text) {
  var out = { units: {}, sockets: [], incomplete: false, missed: [] }
  var raw = str(text)
  if (raw.length > MAX_INPUT) { miss(out, ""); return out }
  var parts = raw.split("\n" + SECTION + "\n")
  var rows = parts[0].split("\n")
  var exe = {}
  var last = null
  for (var i = 0; i < rows.length; i++) {
    var f = rows[i].split("\t")
    if (f[0] === "U" && f.length >= 4) {
      var pids = f[3].trim() === "" ? [] : f[3].trim().split(/\s+/).filter(function(p) { return /^\d{1,9}$/.test(p) })
      last = { state: clean(f[2], 20), pids: pids.slice(0, MAX_PIDS), exes: [] }
      out.units[f[1]] = last
    } else if (f[0] === "E" && f.length >= 3 && last) {
      last.exes.push({ pid: f[1], exe: clean(f.slice(2).join(" "), 200) })
    } else if (f[0] === "!") {
      miss(out, f.slice(1).join(" "))
    }
  }
  var lines = (parts[1] || "").split("\n")
  for (var j = 0; j < lines.length; j++) {
    if (lines[j].slice(0, 2) === "!\t") { miss(out, lines[j].slice(2)); continue }
    var w = lines[j].trim().split(/\s+/)
    if (w.length < 6) continue
    var users = w.slice(6).join(" ")
    var ids = []
    var re = /pid=(\d+)/g
    var m
    while ((m = re.exec(users)) !== null && ids.length < 20) ids.push(m[1])
    out.sockets.push({ proto: w[0], state: w[1], local: w[4], peer: w[5], pids: ids })
  }
  return out
}

// Notes the services the runtime step gave no answer for.
function checkRuntime(entries, runtime) {
  for (var i = 0; i < entries.length; i++) {
    var a = runtimeKey(entries[i])
    if (a !== "" && !runtime.units[a]) miss(runtime, entries[i].unit)
  }
  return runtime
}

// What each unit is doing: running, connected to, listening on.
function applyRuntime(entries, runtime) {
  var out = []
  for (var i = 0; i < entries.length; i++) {
    var e = entries[i]
    var copy = {}
    for (var k in e) copy[k] = e[k]
    copy.reasons = e.reasons.slice()
    var u = runtime && e.unit ? runtime.units[(e.user ? "u:" : "s:") + e.unit] : null
    if (u) {
      var pidSet = {}
      for (var p = 0; p < u.pids.length; p++) pidSet[u.pids[p]] = true
      var peers = []
      var ports = []
      for (var s = 0; s < runtime.sockets.length; s++) {
        var sock = runtime.sockets[s]
        var mine = false
        for (var q = 0; q < sock.pids.length; q++) if (pidSet[sock.pids[q]]) mine = true
        if (!mine) continue
        if (sock.state === "ESTAB" && !loopback(hostOf(sock.peer)) && peers.length < 6) peers.push(clean(sock.peer, 60))
        if ((sock.state === "LISTEN" || (sock.proto === "udp" && sock.state === "UNCONN")) && !loopback(hostOf(sock.local)) && ports.length < 6) {
          var port = sock.local.slice(sock.local.lastIndexOf(":") + 1)
          if (/^\d+$/.test(port) && ports.indexOf(port) < 0) ports.push(port)
        }
      }
      var deleted = false
      for (var x = 0; x < u.exes.length; x++) if (/ \(deleted\)$/.test(u.exes[x].exe)) deleted = true
      copy.running = { state: u.state, count: u.pids.length, peers: peers, ports: ports, deleted: deleted }
      if (deleted) addReason(copy, "deleted")
      if ((peers.length > 0 || ports.length > 0) && isPath(copy.program) && !copy.programOwner) addReason(copy, "netUnowned")
      copy.level = levelOf(copy.reasons)
    }
    if (copy.level > 0) out.push(copy)
  }
  return sort(out)
}

// ---- "It's mine" and "Got it"

function emptySeen() { return { ok: {} } }

function validKey(k) { return typeof k === "string" && /^[a-z-]{2,20}:[0-9a-f]{16}(:[0-9a-f]{16})?$/.test(k) }
function validHash(h) { return typeof h === "string" && /^[0-9a-f]{1,16}$/.test(h) }

function parseSeen(text) {
  var data
  try { data = JSON.parse(str(text).slice(0, 65536)) } catch (e) { return emptySeen() }
  var out = emptySeen()
  if (!data || typeof data !== "object" || !data.ok || typeof data.ok !== "object") return out
  var keys = Object.keys(data.ok)
  for (var i = 0; i < keys.length && i < MAX_SEEN; i++) if (validKey(keys[i]) && validHash(data.ok[keys[i]])) out.ok[keys[i]] = data.ok[keys[i]]
  return out
}

function seenJson(seen) {
  var ok = {}
  var keys = seen && seen.ok ? Object.keys(seen.ok) : []
  for (var i = Math.max(0, keys.length - MAX_SEEN); i < keys.length; i++) if (validKey(keys[i]) && validHash(seen.ok[keys[i]])) ok[keys[i]] = seen.ok[keys[i]]
  return JSON.stringify({ ok: ok })
}

// The entries the user hasn't said are theirs: what the bar shows.
function pending(entries, seen) {
  var ok = seen && seen.ok ? seen.ok : {}
  return entries.filter(function(e) { return ok[e.key] !== e.hash })
}

// Marks entries as the user's. Got it passes only the yellow ones, so one
// click can't hide a red alert.
function acknowledge(seen, list) {
  var ok = {}
  var old = seen && seen.ok ? seen.ok : {}
  for (var k in old) ok[k] = old[k]
  for (var i = 0; i < list.length; i++) {
    delete ok[list[i].key]
    ok[list[i].key] = list[i].hash
  }
  var keys = Object.keys(ok)
  var out = {}
  for (var j = Math.max(0, keys.length - MAX_SEEN); j < keys.length; j++) out[keys[j]] = ok[keys[j]]
  return { ok: out }
}

// ---- What to do about it: commands to copy

function sudo(e) { return e.user && /^\/(home\/[^\/]+|root)\//.test(e.path) ? "" : "sudo " }

function lookCommands(e) {
  var ctl = e.user ? "systemctl --user" : "systemctl"
  if (e.kind === "unit" || e.kind === "enable") return [ctl + " cat " + quote(e.unit), ctl + " status " + quote(e.unit)]
  if (e.kind === "quadlet") return ["cat " + quotePath(e.path), ctl + " status " + quote(e.unit)]
  if (e.kind === "generator") return ["ls -l " + quotePath(e.path), "file " + quotePath(e.path)]
  if (e.kind === "weird") return ["ls -la " + quotePath(e.path)]
  if (e.path === "crontab") return ["crontab -l"]
  if (e.line > 0) return ["sed -n " + quote(e.line + "p") + " " + quotePath(e.path)]
  return ["cat " + quotePath(e.path)]
}

function stopCommands(e) {
  var s = sudo(e)
  var ctl = e.user ? "systemctl --user" : "sudo systemctl"
  var reload = e.user ? "systemctl --user daemon-reload" : "sudo systemctl daemon-reload"
  if (e.kind === "unit") return [ctl + " disable --now " + quote(e.unit), s + "rm -- " + quotePath(e.path) + " && " + reload]
  if (e.kind === "enable") return [ctl + " disable --now " + quote(e.unit)]
  if (e.kind === "dropin") return [s + "rm -- " + quotePath(e.path) + " && " + reload]
  if (e.kind === "quadlet") return [ctl + " stop " + quote(e.unit), s + "rm -- " + quotePath(e.path) + " && " + reload]
  if (e.kind === "udev") return ["sudo rm -- " + quotePath(e.path) + " && sudo udevadm control --reload"]
  if (e.kind === "hook" || e.kind === "generator" || e.kind === "profile") return ["sudo rm -- " + quotePath(e.path)]
  if (e.kind === "preload") return ["sudo rm -- " + quotePath(e.path)]
  if (e.kind === "autostart") return [s + "rm -- " + quotePath(e.path)]
  if (e.path === "crontab") return ["crontab -e"]
  if (e.kind === "cron") return ["sudoedit " + quotePath(e.path)]
  if (e.line > 0) return ["${EDITOR:-nvim} +" + e.line + " " + quotePath(e.path)]
  return []
}

// The red-alert steps' commands.
function evidenceCommand(e) {
  var src = e.path === "crontab" ? "" : " && cp -a -- " + quotePath(e.path) + " ~/foothold-evidence/"
  return "mkdir -p ~/foothold-evidence" + src + " && ps auxf > ~/foothold-evidence/processes.txt && ss -tunap > ~/foothold-evidence/connections.txt"
}

function day(ms) {
  if (!(ms > 0)) return ""
  var d = new Date(ms)
  function two(n) { return n < 10 ? "0" + n : "" + n }
  return d.getFullYear() + "-" + two(d.getMonth() + 1) + "-" + two(d.getDate())
}

function historyCommand(e) {
  var d = day(e.when)
  return d ? "grep -F " + quote("[" + d) + " /var/log/pacman.log | grep -E 'installed|upgraded'" : "tail -n 40 /var/log/pacman.log"
}

var DISCONNECT = "rfkill block wlan"
