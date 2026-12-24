# clux-cli

The BYOC ("bring your own compute") host agent for [Clux](https://app.clux.space).
Run it on any machine — a spare desktop, a home server, a cloud VM you
already pay for — to offer its CPU, memory, and disk as a workspace host.

## Install

The CLI is the only thing to install: no Go toolchain, and no Docker either
(`clux host start` sets up a Docker engine itself if there is none, see
*Docker engine*). The install script grabs a prebuilt binary for your OS and
architecture (macOS/Linux, amd64/arm64):

```
curl -fsSL https://clux.space/install.sh | sh
```

It installs to `/usr/local/bin` (or `~/.local/bin` if that isn't writable).
Set `CLUX_INSTALL_DIR` to pick another location, or `CLUX_VERSION=vX.Y.Z` to
pin a release.

**Manual download:** grab the archive for your platform from the
[releases page](https://github.com/eduardkumskyi/clux-cli/releases), unpack it,
and move the `clux` binary onto your `PATH`. On Windows, download the `.zip`.

**From source** (needs Go 1.23+):

```
go install github.com/eduardkumskyi/clux-cli/cmd/clux@latest
```

## Usage

```
clux host start      # connect this computer (confirm in the browser) and keep it online
clux host status     # is it running, which host, which backend
clux host logs -f    # follow ~/.clux/logs/host.log
clux host stop       # stop the background service
```

The first `clux host start` in a terminal walks through everything once:

1. **Connect.** Without stored credentials it prints a link and a code,
   opens the browser, and waits while you confirm the code in the Clux app
   (Ctrl+C cancels). `clux login` does the same on its own. If the stored
   credentials no longer work (the computer was removed on the website, or
   its token revoked), it says so and runs the same login once, then carries
   on with the new token.
2. **Docker engine.** Container workspaces need one; if Docker is not
   running it is started, and if there is none it is set up (see *Docker
   engine*). On Linux that asks for your sudo password once.
3. **Native runtime (Mac).** Offers to set up the native macOS runtime for
   iOS/Xcode workspaces (see *Native macOS runtime*).
4. **Background.** Asks "Keep this computer online in the background
   (starts when you log in)? [Y/n]". Yes installs a per-user service and
   returns your terminal; no keeps it in the foreground as before. The answer
   is remembered (`"service"` in `~/.clux/config.json`).

**One computer = one host.** The CLI identifies the machine with a
`machine_id` (a SHA-256 of the OS machine id and your OS user; the raw id is
never sent) plus a random `machine_secret` kept in `~/.clux/machine-key`
(0600, survives `clux logout`). Logging in again on the same computer gets
the same host back, with its projects, instead of a new one; the guessable
id alone is never enough. Deleting `machine-key` makes the computer connect
as a new host.

Servers and CI without a browser: create a host in the dashboard and run
`clux login --token <PAT>`, then `clux host start` (non-interactive runs
never prompt and stay in the foreground).

Run `clux help` for the full command list.

## Commands

| Command | Flags | Description |
| --- | --- | --- |
| `clux login` | `--token <PAT>` (optional)<br>`--backend-url <url>` (default `https://api.clux.space`, or the one stored before) | Without `--token`: browser login. Prints `To connect this computer, open: <url> and confirm the code ABCD-EFGH`, opens the browser (not over SSH), polls until you confirm, deny, or the code expires (10 min). On a computer that was connected before, the backend returns the same host. With `--token`: verifies the token by registering once. Either way it stores credentials in `~/.clux/config.json` and restarts the background service if it runs. |
| `clux logout` | none | Stops and removes the background service, then removes stored credentials (your answers to the one-time questions are kept). |
| `clux whoami` | none | Shows the identity of the currently configured host (dials the backend to re-verify stored credentials). While `clux host start` or the background service runs, it answers from local config instead, since a second register would replace the live tunnel; `clux doctor` then only checks that the backend is reachable. |
| `clux doctor` | none | Checks the local environment: which Docker engine is used (an already running Docker, Docker Desktop, OrbStack, or the clux-managed engine) and whether it runs, whether the Docker daemon can actually run privileged, CPU/memory resource-limited containers with their own cgroup namespace (catches daemons that refuse `--privileged` and cgroup v2 "threaded mode" setups that reject `--cpus`/`--memory`, before a workspace start fails the same way), stored credentials, system info collection, and backend connectivity. |
| `clux host start` | `--foreground` (stay in this terminal, never offer the service; what the service runs)<br>`--background` (use the service even after an earlier "no")<br>`--interval <duration>` (default `30s`)<br>`--no-native-prompt` (macOS: don't offer the native runtime)<br>`--no-engine-setup` (don't start or install a Docker engine; also `CLUX_NO_ENGINE_SETUP=1`) | Registers this machine and keeps it online: first makes sure a Docker engine runs (see *Docker engine*), then opens the tunnel, sends heartbeats on the given interval, and answers workspace lifecycle commands from the backend. Reconnects automatically (see *Connection resilience*). In a terminal it first logs in if needed and offers the background service (see *Usage*); if the service already runs it says so and exits 0. Only one instance runs per machine (`~/.clux/host.lock`). Exits cleanly on SIGINT/SIGTERM; running workspace containers are left running. |
| `clux host stop` | none | Stops the background service and removes it, so it does not start at the next login. If a `clux host start` runs in a terminal, says so (stop it with Ctrl+C there). |
| `clux host status` | none | Local summary (does not dial the backend): background service state and pid, a terminal instance if any, host name/id, backend, CLI version, last connection event from the log, native runtime slots and the workspaces they hold. |
| `clux host logs` | `-f` (follow, across log rotation)<br>`-n N` (default 100) | Prints the end of `~/.clux/logs/host.log`. |
| `clux engine status` / `start` / `stop` / `reset` | none | The Docker engine container workspaces run on. `status`: which engine and whether it runs (exit 1 if none runs). `start`: what `clux host start` does first (start the installed engine, or set one up). `stop`: stops the clux-managed engine's VM (workspace containers stop with it); other engines are left to you. `reset` (terminal, asks first): deletes the clux-managed engine's VM, with the volumes of every workspace in it; the next start creates a fresh one. |
| `clux native install` | `--owner <user>` (default: the account that ran `sudo`)<br>`--slots N` (agent users to have now; default: keep the installed ones, 1 at first; the pool also grows and shrinks by itself) | macOS, root. Sets up the native runtime for iOS/Xcode workspaces (see *Native macOS runtime*). Idempotent. From v0.7.0 on the daemons follow `clux update` by themselves (see *Updates*); an older install needs this once. |
| `clux native uninstall` | `--purge` (also delete workspace files) | macOS, root. Removes the daemons, pf anchor, config and runtime. Deleting the hidden account needs Full Disk Access; without it the exact commands to finish are printed. |
| `clux native status` | none | Shows the native runtime's state: account, daemons, pf, Seatbelt self-check, running workspaces. |
| `clux update` | `--check` (only say whether a newer release exists)<br>`--version vX.Y.Z` (install that release, also to go back) | Downloads the release archive for this OS/architecture from GitHub, checks the release's signed `checksums.txt` (see *Release signing*) and the archive against it, and swaps the binary in place (temp file in the same directory, then rename, so a failure leaves the old one). If that directory needs admin rights (`/usr/local/bin`) it uses `sudo` in a terminal, or says what to run. Restarts the background service if installed; a `clux host start` in a terminal is pointed out. With the native runtime installed, it then has the root daemon update the native runtime's own copy too, without sudo (see *Native macOS runtime > Updates*). Homebrew installs: `brew upgrade clux`. `clux host start` prints a one-line notice when the backend reports a newer release. |
| `clux version` | none | Prints the CLI version. |
| `clux help` (also `-h`, `--help`) | none | Prints usage. |

Running `clux` with no arguments also prints usage and exits non-zero.

## How it works

`clux host start` dials out to the Clux backend over a WebSocket and keeps
it open — no inbound ports need to be exposed on your network. It reports
this machine's logical CPU count, total memory, and free disk space on
register, then again on every heartbeat, so the backend knows how much
capacity is actually available to schedule workspaces onto.

See [`internal/tunnel`](internal/tunnel) for the wire protocol.

## Docker engine

Container workspaces run on a Docker engine. `clux host start` makes sure
one runs before it connects, and every workspace start checks it again
(a stopped engine is started; a failing one is retried with backoff);
nothing has to be installed besides the CLI.

- **Docker already runs** (`docker info` answers): it is used as is.
- **macOS, Docker Desktop or OrbStack installed but not running:** it is
  opened and given up to 2 minutes to come up.
- **macOS, nothing installed:** clux sets up its own engine, with no admin
  password and no Homebrew: pinned releases of [Colima](https://github.com/abiosoft/colima)
  0.10.3, [Lima](https://github.com/lima-vm/lima) 2.3.0 and the static Docker
  CLI 29.10.0 for your Mac's architecture, each checked against a SHA-256
  built into the clux binary (a mismatch is refused), unpacked under
  `~/.clux/engine/` (a versioned directory, renamed into place only when
  complete). It runs one Linux VM (Colima profile `clux`, Apple's
  Virtualization framework) with half your CPUs (2-8) and half your memory
  (2-16 GiB) and a 100 GiB sparse disk. No folder of your Mac is shared
  with it (`--mount none`); clux checks that after every start and refuses
  a VM that mounts anything. The first start downloads a VM image of a few
  hundred MB (usually 2-5 minutes); later starts take under a minute. Needs
  macOS 13 or newer (older: install Docker Desktop).
- **Once the clux-managed engine exists it stays the engine**, started on
  every `clux host start` if stopped, even when Docker Desktop or another
  engine is running: workspace volumes live in its VM, and switching engines
  would hide them. The CLI's own docker calls (and host commands the backend
  runs) use that engine's docker binary and socket
  (`~/.clux/engine/vm/clux/docker.sock`); your own `docker` command and
  `~/.docker` are not touched. Only one clux at a time starts, creates or
  deletes the VM (a lock in `~/.clux/engine`). A VM whose first start was
  interrupted (it never started, fails to start, and Lima reports no usable
  instance) is recreated automatically; any other VM that fails to start is
  left alone, since it may hold workspaces. `clux engine stop` stops the VM; `clux engine
  reset` deletes it after asking (the volumes of every workspace in it are
  lost); deleting `~/.clux/engine` removes everything.
- **Linux, a Docker engine is already there:** it is started, never
  installed over. `DOCKER_HOST` set: that engine is left to you. Docker
  Desktop for Linux: `systemctl --user start docker-desktop`. The docker
  snap: `sudo snap start docker`. Docker Engine: `sudo systemctl enable
  --now docker` (`sudo service docker start` without systemd). A docker CLI
  without an engine: clux tells you instead of installing.
- **Linux, no Docker at all:** clux says what it is about to do and asks
  `Install Docker Engine now? [Y/n]`; then it runs Docker's official
  install script (`https://get.docker.com`, downloaded to a temp file, run
  with `sudo sh`), starts Docker and adds you to the `docker` group (`sudo
  usermod -aG docker $USER`). The new group normally needs a new login;
  instead clux restarts itself under it: `sg docker -c 'exec sg <your
  group> -c "exec clux ..."'` (no password for groups you belong to). The
  second `sg` makes your own group primary again, so files clux creates are
  not owned by group `docker`; if a system's `sg` drops the docker group in
  that step, clux restarts once more with plain `sg docker` (then its new
  files do get group `docker`). Running as root skips sudo and the group.
  Rootless Docker is not an option: workspaces run privileged (see
  `SECURITY.md`).
- **Windows:** not automatic; install Docker Desktop with the WSL 2 backend.

Ctrl+C during a setup step interrupts it (SIGINT, then 30 s to stop)
rather than killing it, so a VM start or the install script can clean up.

The background service and other runs without a terminal never prompt and
never use sudo: they start an installed engine (the clux-managed VM,
Docker Desktop, OrbStack, Docker Desktop for Linux; other Linux engines
only when running as root), wait up to 90 s for a Linux daemon that is
still starting at boot, or log one line saying what to run. A Linux
service started before you joined the `docker` group restarts itself
under the group too. If the setup fails, the error is logged with a retry
hint and the host stays online (on a Mac the native runtime may still
serve workspaces). Manage Docker yourself? Pass `--no-engine-setup` (a
background service installed by that run gets it too) or set
`CLUX_NO_ENGINE_SETUP=1`: clux then starts and installs nothing and uses
whatever engine answers (if the clux-managed VM is stopped and another
engine runs, it uses that one and warns that the VM's workspaces are not
on it).

## Background service

`clux host start` answered with "yes" (or `--background`) installs a
per-user service that runs `<clux binary> host start --foreground
--no-native-prompt` (plus `--no-engine-setup` if you gave it) with a stable path to the binary you ran: the symlink
you started it by or `clux` on your `PATH` (e.g. `/opt/homebrew/bin/clux`,
which survives `brew upgrade`), not the versioned Cellar path behind it. A
binary in a temp dir or Go build cache is refused (the host keeps running
in the foreground):

- **macOS:** LaunchAgent `~/Library/LaunchAgents/space.clux.host.plist` in
  your `gui/<uid>` domain (`launchctl bootstrap`), no root. Starts at login
  (`RunAtLoad`), restarted after an error exit (`KeepAlive.SuccessfulExit =
  false`, at most every 10 s), not after a clean stop.
- **Linux:** systemd user unit `~/.config/systemd/user/clux-host.service`
  (`systemctl --user enable` + restart), `Restart=on-failure`,
  `RestartSec=10`. A user service runs while you are logged in; for a server
  that should stay online after logout, run `loginctl enable-linger $USER`.
- **Windows:** not supported yet; `clux host start` says so and runs in
  the foreground.

The service gets your `PATH` from install time (so it finds `docker`; Docker
Desktop's and OrbStack's own CLI locations are tried too) and
`CLUX_SERVICE=1`. It writes `~/.clux/logs/host.log` (its raw stdout/stderr
go to `~/.clux/logs/service.log`). It never prompts. Not logged in or CLI
too old: it waits for a login or an updated binary instead of restarting in
a loop. Token rejected (computer removed or revoked): it logs `token
rejected: run "clux host start" in a terminal to connect this computer
again` and exits cleanly, so launchd/systemd leave it stopped; `clux host
status` shows the same hint, and the next `clux host start` in a terminal
logs in again and brings the service back. `clux host stop` and
`clux logout` remove it. It never touches the native runtime's root daemons.

## Linux container workspaces

A workspace is the same Linux image as a cloud workspace, started the same
way: `docker run --privileged --cgroupns=private`, with `/workspace` (and the
workspace's own Docker data under `/workspace/.docker-data`) in a named
Docker volume per workspace, on the `clux-sandbox` bridge network, limited
by `--cpus`/`--memory`. Privileged is what lets `docker` and
`docker compose` work inside the workspace. On Docker Desktop that is
confined to Docker Desktop's Linux VM; on a Linux host it is
root-equivalent on the host (see `SECURITY.md`). Every start removes the
workspace's container and runs it again, so a workspace created by an older
CLI (unprivileged, no Docker inside) gets Docker on its first start after
`clux update`.

Next to it there is a second container, `clux-ws-<id>-disk`, that is created
but never started: it uses no CPU or memory. While a workspace sleeps it has no
container of its own, and the `-disk` one keeps Docker from counting its volume
as unused, so a cleanup of unused volumes does not delete the project's files.
Removing stopped containers removes it too; the next start makes it again.
Deleting the workspace removes both.

## Native macOS runtime (iOS development)

By default a workspace is a Linux container on your Docker daemon, which
means no Xcode, no iOS Simulator. On a Mac you can additionally offer the
**native macOS runtime**: the workspace's sidecar and the claude CLI run
directly on macOS, can use `xcodebuild` and the iOS Simulator, and are
isolated by macOS itself.

```
sudo clux native install     # once; then restart `clux host start`
clux native status
clux doctor                  # includes native checks
```

**Setup from `clux host start`.** When native mode is not installed and
`clux host start` runs in a terminal (stdin and stdout are TTYs), it asks
once, default Yes (`[Y/n]`). Yes runs `sudo clux native install` on your
terminal (sudo asks for the password), then host start continues; if the
install fails, the error is printed and the host runs Docker workspaces
only. No is remembered in `~/.clux/config.json` (`native_prompt_declined`)
and not asked again; `--no-native-prompt` skips the question for one run.
Without Xcode (`xcode-select -p` fails) it says native mode needs Xcode and
does not ask. Non-interactive runs (launchd, CI) never prompt: they log one
line suggesting `sudo clux native install`. When native mode is installed
but the supervisor or pf firewall is not healthy, it logs one warning
pointing at `clux doctor`.

What `install` sets up:

- **A pool of hidden agent users ("slots")** `_clux<n>` (1 at install,
  up to 32; uid/gid from 400-499, each with its own primary
  group, not in `staff` or `admin`, no password, home
  `/private/var/clux/slots/<n>`, mode 700). Each native workspace is
  assigned a free slot on its first start and keeps it until it is deleted;
  everything it runs -- sidecar, claude CLI, builds, simulators and the apps
  in them -- runs as that slot's user, started by the slot's LaunchDaemon
  (`space.clux.native.supervisor.<n>`, outside your login session). So a
  workspace has no access to your home, Keychain, clipboard, apps or
  desktop, nor to another workspace's files, processes or environment.
  Its files live in `/private/var/clux/slots/<n>/workspaces/<id>`.
  The pool follows the workspaces: when a new native workspace finds no
  free slot, the root daemon adds one (a new account, home, supervisor and
  pf coverage, in that order; only your account may ask, up to 32), and
  when a workspace is deleted root wipes its slot (files, simulators,
  DerivedData, caches) and removes it again, keeping one slot so the first
  workspace starts at once. macOS only lets a process with Full Disk Access
  delete account records; an account the daemon can't delete stays hidden,
  passwordless and blocked by pf, is reused by the next slot of that number,
  and the next `sudo clux native install` (from a terminal with Full Disk
  Access) deletes it. Deletes that happen while the computer is off are
  caught up at the next `clux host start`: the backend sends the list of
  this host's native workspaces at registration, and slots of workspaces
  not on it are wiped and removed (only slots this host assigned; a slot of
  another clux account on the same Mac is never touched). Each slot
  assignment records the backend URL and host id it was made for:
  after a login to another backend (or as another host), a workspace of
  the same id never reaches the earlier workspace's files (assignments
  from before this was recorded belong to the backend you were logged in
  to). A workspace missing from the backend's list is only wiped when a
  registration at least 10 minutes after the first miss still misses it
  and it is not running, so one wrong list can't wipe live workspaces.
  `native.json` stays format version 2 while the pool is numbered 1..N;
  gaps or retired accounts make it version 3, which older daemons refuse
  (fail closed): `clux update --version <older>` then stops at its check;
  re-run `sudo clux native install` with the older clux to rewrite it.
  `sudo clux native install` stops the pf daemon (the slot keeper) for its
  duration and holds the native config lock, so it never reshapes the pool
  while slots are claimed, added or removed; an interrupt (Ctrl-C) is
  reported and the install finishes. It refuses to run on a `native.json`
  it can't read (move it aside to set up from scratch: slot accounts whose
  homes hold workspaces are then kept in the pool, never wiped).
  An older clux's installer rewrites pf without slots it doesn't know
  (numbers with gaps, retired accounts); every supervisor checks every few
  seconds that pf still covers its uid and stops its running workspaces if
  not, so nothing runs unconfined -- re-run the newer installer to bring
  them back. Root never writes
  inside a slot's home: it only creates the home itself, the slot's
  supervisor fills it.
- **A pf firewall anchor** (`com.apple/clux`, root LaunchDaemon
  `space.clux.native.pf`, which also enables pf at boot and keeps its pf
  reference token): every TCP and UDP packet a slot user sends is refused,
  IPv4 and IPv6, except TCP to the egress proxy on
  `127.0.0.1:<port>` and to that slot's own loopback listeners (dev
  servers, the sidecar). Your own localhost services (databases, dev
  servers) and other workspaces' listeners are unreachable for it; you can
  still reach its listeners (port previews). Known limits (outside the
  Seatbelt sandbox only, i.e. simulator apps; see SECURITY.md): DNS
  lookups through the system resolver and ICMP can't be blocked per user
  without a system extension. The daemon re-checks every few
  seconds that pf still holds these rules and that the main ruleset still
  evaluates `com.apple/*`, repairs either, and publishes its status in the
  root-owned `/private/var/run/clux-native/`; a supervisor refuses to start
  a workspace unless that status is current and covers its uid.
- **An egress proxy** inside `clux host start` (running as you): the only
  way out. Each workspace has an allow list (from the project, e.g.
  `api.anthropic.com`, `*.github.com`); a request to any other host is held
  for up to 60 s while you're asked in the Clux UI (allow once / allow for
  the project / deny), then denied. Host names -- listed, wildcard, approved
  in a prompt or in "open" mode -- only ever reach public addresses (the
  resolved address is checked when dialing, so DNS rebinding can't point
  them at your network). Private/LAN, CGNAT, link-local (incl. cloud
  metadata) and ULA addresses are reachable only by an explicit IP or CIDR
  entry (`192.168.1.20`, `10.0.0.0/8:5432`); loopback never. Every
  connection is logged to the backend.
- **A Seatbelt sandbox** per workspace (generated profile, deny by default:
  read/write only the workspace and the slot's `Library`, no git hooks,
  network to localhost only, no system DNS resolver). A self-check runs at
  supervisor start; the result (`sandbox: active|unavailable`) is reported
  to the dashboard.
- `/etc/clux/native.json` (config), `/private/var/clux-runtime` (sidecar
  runtimes: bundle, Python 3.12 venv, claude CLI; written by you, read-only
  for the slots via group `_cluxslots`), logs in
  `/private/var/log/clux-native/` (`pf.log`, `supervisor-<n>.log`).

An install of the earlier single-user layout (`_clux`) is migrated by
re-running `sudo clux native install`: its daemon and processes are
stopped, its home (the old workspaces) is moved to
`/private/var/clux-legacy-<time>` (root only), and the account is deleted
when macOS allows it (otherwise it stays hidden, without password, with
nothing running). Native workspaces start fresh in their new slots.

The sidecar runtime is installed on the first native workspace start: the
backend's sidecar bundle (sha256-checked), a pinned and sha256-checked `uv`,
Python 3.12, and the bundle's hashed requirements lock (wheels only). The
two most recent runtimes are kept.

**Updates.** The daemons run their own root-owned copy of `clux`. You only
ever update the CLI: `clux update`, and `clux host start` whenever the
daemons run an older version than itself, ask the root pf daemon (over the
slot keeper's owner-only socket) to move to that release. Root never takes
a binary from you: it downloads the release from GitHub itself, requires a
valid signature and checksum, runs the new binary once to check it is that
release and can read this installation, then swaps it atomically and
records the version in `/etc/clux/native.json`. Supervisors of idle slots
restart onto it at once; a slot running a workspace switches when that
workspace stops, so no turn is cut off. The root daemon restarts itself last,
once no slot is busy. It only moves forward, unless you pass an explicit
`clux update --version` (still signed releases only). Daemons installed
before v0.7.0 can't do this yet: run `sudo clux native install` once.

**Uninstall:** `sudo clux native uninstall` (add `--purge` to also delete
workspace files). It stops every slot, releases pf, and removes the
daemons, config, runtime, logs and your egress proxy key/policies and slot
assignments in `~/.clux`. Without `--purge` the slot homes are kept but
made root-only (no leftover uid owns reachable files). macOS only lets a
process with Full Disk Access delete account records; without it
everything else is removed and the remaining `dscl` commands are printed.

## Host commands

Sometimes the agent in a workspace needs something its sandbox or container
can't do, such as `brew install android-commandlinetools`. It can ask for a
host command: you see the exact command, its folder and the agent's reason in
the chat, and choose Allow, Deny or "I'll do it myself". Nothing runs without
an answer (or a rule you set per computer in the clux settings), and a
request with no answer is denied.

On Allow, `clux host start` runs the command on this computer:

- as you (the user running `clux host start`, never root), in your login
  shell (`$SHELL -lc`), from your home folder unless a folder was given;
- with stdin on `/dev/null`, so nothing can prompt. Commands that need a
  password (`sudo`, `su`, `doas`, `pkexec`) are refused: run those yourself;
- for at most 15 minutes (the backend may set up to 1 hour); on timeout the
  command and everything it started are stopped;
- keeping the last 64 KiB of its output, which goes back to the agent with
  the exit code.

Every host command is logged to `host.log` (command with secrets redacted,
exit code, duration; never its output). At most 4 run at once.

## Connection resilience

`clux host start` is built for laptops on unreliable networks:

- **Dead-connection detection.** The agent pings the backend every 15s and
  treats 45s without any frame or pong as a dead connection (half-open TCP,
  captive portal, silent Wi-Fi loss), instead of waiting minutes for TCP.
- **Sleep / network switch.** A wake from sleep (wall clock jumping ahead of
  the monotonic clock) or a change of the machine's IP addresses triggers an
  immediate reconnect, or a 5s liveness probe if the tunnel's own address
  survived.
- **Backoff.** The first retry is immediate, then 1s, 2s, 4s ... capped at
  30s with ±20% jitter; a session that stayed up 60s resets it. A network
  change or wake cuts a pending wait short.
- **No half-done Docker work.** `workspace.start/stop/delete` keep running
  across a disconnect; their result is re-sent after the next registration if
  the connection died before it went out.
- **Logs.** Every line is timestamped, repeated identical errors collapse into
  one line, and everything is also written to `~/.clux/logs/host.log`
  (rotated at 5 MB, 3 old files kept).

## Release signing

Every release from v0.7.0 on has `checksums.txt.sig`: an ed25519 signature
over `"clux-release-v1\n" + tag + "\n" + checksums.txt`, so it also pins the
release it belongs to. The release workflow makes it with
`tools/releasesign` from the GitHub Actions secret `CLUX_RELEASE_SIGNING_KEY`
(base64 ed25519 seed). The public keys live in
`internal/selfupdate/signature.go` (`trustedKeysBase64`). `clux update`
refuses a release from v0.7.0 on with a missing or bad signature, and
accepts older releases on their checksum alone, with a warning. The native
root daemon never accepts an unsigned release. To check a release by hand:

```sh
go run ./tools/releasesign verify -tag vX.Y.Z -in checksums.txt -sig checksums.txt.sig
```

**Key rotation.** The old key has to sign the release that introduces the
new one, since installed binaries only trust the keys they embed.

1. `go run ./tools/releasesign keygen -out new.key` prints the new public
   key. Add it to `trustedKeysBase64` next to the old one, and release
   (still signed with the old secret).
2. Once most installs have that release, store the new key:
   `gh secret set CLUX_RELEASE_SIGNING_KEY < new.key`, then delete
   `new.key`. Release.
3. Later, remove the old key from `trustedKeysBase64` and release.

If the old key leaks, do steps 1 to 3 back to back and drop the old key in
the same release. If it is lost, binaries that only trust it can't take
signed releases any more: reinstall with `install.sh`, then run
`sudo clux native install` for the native runtime. `tools/releasesign sign`
refuses a key that the binary doesn't trust, so a wrong secret fails the
release before anything is published.

## License

MIT
