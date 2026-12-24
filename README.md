# Foothold

An Omarchy bar widget that tells you when something new sets itself up to run by itself. That's the first thing malware does once it's in: make sure it survives a reboot. Foothold stays out of your bar while everything that starts on its own came from a package, and shows up when something else does.

![Foothold demo](demo.gif)

## What it watches

The places a program can make itself start again, all readable without root:

- **systemd** services, timers, sockets and path units, for the system and for your user, the drop-ins that change them, and the links that switch them on
- **podman quadlets**: containers that start by themselves
- **Desktop autostart** files
- **pacman hooks**, which run as root on every update
- **udev rules** that run a program when a device is plugged in
- **systemd generators**, which run as root early in every boot
- **Shell startup**: `~/.bashrc`, `~/.profile`, zsh and fish files, `/etc/profile.d`
- **Hyprland** start lines (`o.exec_on_start`, `o.launch_on_start`, `exec-once`)
- **cron**, **SSH**: `~/.ssh/authorized_keys` and `~/.ssh/rc`
- **`/etc/ld.so.preload`**

## How it judges

Each thing it finds gets one of three levels, and the card lists the reasons, so you can judge for yourself:

- **Normal** (never shown): it came from a package in your repos (not the AUR), and the file still matches the checksum that package recorded.
- **Look**: no package installed it (you or a script wrote it), it came from the AUR, or it was changed after its package installed it. Also: a new Hyprland start line, a cron job, a service that lets other computers connect, or an SSH key while no SSH server is running.
- **Red alert**: it does something malware usually does:
  - runs a program from `/tmp`, `/dev/shm`, `~/.cache` or a hidden folder
  - downloads a script and runs it (`curl … | sh`)
  - hides what it runs in encoded text (`base64 -d`)
  - opens a shell for another computer (`/dev/tcp`, `nc -e`, `socat exec:`)
  - uses `LD_PRELOAD` or `/etc/ld.so.preload`, or makes a program setuid
  - sits in a folder only packages write to, but no package installed it
  - has a system-sounding name, but no package installed it
  - is a systemd generator no package installed
  - is running from a program file that was deleted after it started
  - runs a program that isn't from a package, and is using the network
  - is an SSH key while an SSH server is running
  - has a file name with hidden control characters in it

A file from a package that still matches it is trusted, even when its command looks odd, so the rules above don't fire on what your distribution shipped.

For services it also shows whether they're running, what they're connected to, and which ports they're listening on for other computers.

## What it tells you to do

Every entry has commands to copy, with paths quoted. Foothold never runs a fix itself.

- **Look**: if you set it up, press **It's mine**. If you didn't, the commands to see what it is and switch it off.
- **Red alert**, in order:
  1. Disconnect from the internet (`rfkill block wlan`), which cuts off a remote shell
  2. Save a copy of it, with what's running and connected, before deleting anything
  3. See what was installed the same day (`/var/log/pacman.log`), which is often how it got in
  4. Remove it
  5. If it really was malicious: change your passwords from another device, replace your SSH keys, and reinstall

**Got it** marks every yellow entry as yours. Red alerts need **It's mine** on each, so one click can't hide them. An entry you marked comes back if its file changes.

## Install

```bash
omarchy plugin add https://github.com/taatzone/omarchy-foothold --enable
```

The first time, it shows what already starts on its own that didn't come from a package. Press **It's mine** or **Got it** for what's yours. After that it shows up only when something new appears.

Bind a key to open the card, even while the icon is hidden, or to check right away:

```
omarchy-shell io.github.taatzone.foothold toggle
omarchy-shell io.github.taatzone.foothold check
```

## What it runs

Nothing leaves your machine and nothing needs root. It checks when the shell starts, every 10 minutes, and when the card opens. On the machine it was written on, a check takes about two seconds of CPU. The commands are fixed and are in [Model.js](Model.js) (`SCAN`, `INSPECT`, `RUNTIME`). Paths and service names are passed to them as arguments, never spliced into a script:

1. `find` over the folders above, a short `perl` script (`READER`) that takes the checksum of each file and picks out the lines that run something, and `crontab -l`, under `timeout 30`. It reads at most 1 MB of a unit, hook, rule or autostart file, 16 MB of a systemd generator (those are programs) and 256 KB of a shell, Hyprland, cron or SSH file. The limit applies to the file that was opened, so it holds for links too.
2. `pacman -Qo` for those files and the programs they run, `pacman -Qmq` (packages not from the official repos), `systemctl is-active sshd.service sshd.socket`, and the checksums in `/var/lib/pacman/local/*/mtree` of the packages that own them, under `timeout 30`.
3. Only for the services it's about to show: `systemctl show` (state and cgroup), the processes in that cgroup, `readlink /proc/<pid>/exe`, and `ss -tunap`, under `timeout 15`.

Copy uses `wl-copy`. The one file it writes is `~/.local/state/io.github.taatzone.foothold/seen.json` (under `$XDG_STATE_HOME` if you set it): hashes of the entries you said are yours.

Each command's whole output is cut in the shell before the plugin reads it: every line to about 4 KB and the total to 4 MB (1), 8 MB (2) and 1 MB (3). On the machine it was written on they produce about 0.4 MB, 0.3 MB and a few KB.

If a file or folder can't be read, a file is over its limit, a command inside a check fails, or there's more output than a limit allows, the card says the check isn't complete and names what it couldn't read. What it did find still shows. If pacman can't be asked, it says the check failed and judges nothing new, rather than calling every file unowned. Either way it tries again after a minute, and if that fails too, the icon shows in the bar.

It saves `seen.json` only into a real folder that belongs to you. If `io.github.taatzone.foothold` in your state folder is a link, nothing is saved.

## What it can't do

- It notices; it doesn't block. Anything that runs before you look has already run.
- The rules catch common malware patterns. Someone careful can write something that looks clean, and some developer tools will get a yellow.
- Without root it can't read other users' crontabs or root's shell files.
- It checks unit files and hooks against their packages, not the programs they run. `pacman -Qkk` does that.
- An attacker who already has root can hide from anything running as your user, this included.

It's an early warning, not an antivirus.

## Tests

```bash
node tests/model.test.js
```

The tests run the real scan script against a fake system with backdoors planted in it, and check the real scan of a Dell Inspiron 7347 running Omarchy (the user name replaced). On that machine it finds four things its owner set up, nothing red, and 737 packaged files that match their packages. The rest are made-up cases for each rule, including lines that only look suspicious, like `eval "$(mise activate bash)"`.

## Remove

```bash
omarchy plugin remove io.github.taatzone.foothold
rm -rf ~/.local/state/io.github.taatzone.foothold
```

## License

MIT
