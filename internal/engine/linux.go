package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// Linux: use what is there (another engine named by DOCKER_HOST, Docker
// Desktop for Linux, the snap, an installed Docker Engine) and only install
// Docker Engine when there is no Docker at all, after asking.

func (s *Setup) dockerdInstalled() bool {
	if _, err := s.lookPath("dockerd"); err == nil {
		return true
	}
	return s.exists("/usr/bin/dockerd") || s.exists("/usr/sbin/dockerd") || s.exists("/usr/local/bin/dockerd")
}

// desktopLinuxInstalled: Docker Desktop for Linux (a per-user VM, started
// with the user's systemd, no sudo).
func (s *Setup) desktopLinuxInstalled() bool {
	return s.exists("/opt/docker-desktop")
}

func (s *Setup) snapDocker(ctx context.Context) bool {
	if _, err := s.lookPath("snap"); err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, err := s.run(ctx, cmdSpec{name: "snap", args: []string{"list", "docker"}})
	return err == nil
}

// asRoot prefixes sudo unless this process is root.
func (s *Setup) asRoot(name string, args ...string) (cmdSpec, error) {
	if s.euid == 0 {
		return cmdSpec{name: name, args: args}, nil
	}
	sudo, err := s.lookPath("sudo")
	if err != nil {
		return cmdSpec{}, errors.New("sudo is not installed; run `clux host start` as root once to set up Docker")
	}
	return cmdSpec{name: sudo, args: append([]string{name}, args...)}, nil
}

// canSudo: only a terminal run may ask for a password; root needs none.
func (s *Setup) canSudo() bool { return s.interactive || s.euid == 0 }

func (s *Setup) ensureLinux(ctx context.Context, sys Endpoint, st state, probeErr error) (Endpoint, error) {
	if h := s.getenv("DOCKER_HOST"); h != "" {
		return sys, &HintError{Msg: fmt.Sprintf("Docker engine at DOCKER_HOST=%s does not answer (%v); start that engine, or unset DOCKER_HOST so clux uses (or sets up) a local one", h, probeErr)}
	}
	switch {
	case s.desktopLinuxInstalled():
		return s.startLinux(ctx, sys, "Docker Desktop", cmdSpec{name: "systemctl", args: []string{"--user", "start", "docker-desktop"}}, false)
	case s.snapDocker(ctx):
		return s.startLinux(ctx, sys, "Docker (snap)", cmdSpec{name: "snap", args: []string{"start", "docker"}}, true)
	case s.dockerdInstalled():
		if st == stateDown {
			c := cmdSpec{name: "service", args: []string{"docker", "start"}}
			if s.exists("/run/systemd/system") {
				c = cmdSpec{name: "systemctl", args: []string{"enable", "--now", "docker"}}
			}
			return s.startLinux(ctx, sys, "Docker", c, true)
		}
		return s.finishLinux(ctx, sys, info{}, st, probeErr)
	}
	if _, err := s.lookPath("docker"); err == nil {
		return sys, &HintError{Msg: fmt.Sprintf("a docker CLI is installed but no Docker engine answers (%v); start the engine it points at (see `docker context ls`), or remove that CLI so clux can install Docker Engine", probeErr)}
	}
	if !s.interactive {
		return sys, &HintError{Msg: NeedTerminal}
	}
	if err := s.installLinux(ctx); err != nil {
		return sys, err
	}
	sys = s.systemEndpoint()
	i, st, err := s.probe(ctx, sys)
	if st == stateDown {
		return s.startLinux(ctx, sys, "Docker", cmdSpec{name: "systemctl", args: []string{"enable", "--now", "docker"}}, true)
	}
	return s.finishLinux(ctx, sys, i, st, err)
}

// startLinux starts an installed engine (needsRoot: through sudo, so a run
// without a terminal only waits for it: at boot it may still be coming up).
func (s *Setup) startLinux(ctx context.Context, sys Endpoint, name string, c cmdSpec, needsRoot bool) (Endpoint, error) {
	if needsRoot && !s.canSudo() {
		i, st, err := s.waitReady(ctx, sys, bootWait)
		if st == stateDown {
			return sys, &HintError{Msg: fmt.Sprintf("%s is installed but not running (%v); start it (`sudo %s`), or run `clux host start` in a terminal once", name, err, c)}
		}
		return s.finishLinux(ctx, sys, i, st, err)
	}
	if needsRoot {
		var err error
		if c, err = s.asRoot(c.name, c.args...); err != nil {
			return sys, err
		}
	}
	s.say("%s is installed but not running; starting it (%s)...", name, c)
	if err := s.stream(ctx, c); err != nil {
		return sys, fmt.Errorf("starting %s (%s): %w", name, c, err)
	}
	wait := linuxWait
	if !needsRoot {
		wait = appWait // Docker Desktop boots a VM
	}
	i, st, err := s.waitReady(ctx, s.systemEndpoint(), wait)
	return s.finishLinux(ctx, s.systemEndpoint(), i, st, err)
}

// finishLinux turns the last probe into the result, joining the docker
// group if the daemon refuses this user.
func (s *Setup) finishLinux(ctx context.Context, sys Endpoint, i info, st state, err error) (Endpoint, error) {
	if st == statePermission && s.euid != 0 {
		// Returns only if it could not re-exec.
		return sys, s.joinDockerGroup(ctx, err)
	}
	if st != stateOK {
		return sys, fmt.Errorf("Docker was started but does not answer: %v", err)
	}
	sys.Kind = kindFromOS(i.OS)
	s.say("Docker engine ready (%s)", i)
	return sys, nil
}

const getDockerURL = "https://get.docker.com"

func (s *Setup) installLinux(ctx context.Context) error {
	s.say("Docker is not installed. clux can install Docker Engine with Docker's official install script (%s), start it, and let you use it without sudo (adds you to the docker group). sudo asks for your password; it usually takes 1-3 minutes.", getDockerURL)
	if !s.confirm(ctx, "Install Docker Engine now?", true) {
		return &HintError{Msg: "Docker not installed (you said no); container workspaces need it: run `clux host start` again to install it, or install Docker yourself (https://docs.docker.com/engine/install/)"}
	}
	f, err := os.CreateTemp(s.tmpDir, "clux-get-docker-*.sh")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = s.download(ctx, getDockerURL, f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("downloading Docker's install script: %w", err)
	}
	c, err := s.asRoot("sh", f.Name())
	if err != nil {
		return err
	}
	if err := s.stream(ctx, c); err != nil {
		return fmt.Errorf("Docker's install script failed: %w (see its output above; https://docs.docker.com/engine/install/ covers this distribution by hand)", err)
	}
	return nil
}

// joinDockerGroup gives this process the docker socket: adds the user to
// the docker group (sudo, terminal only), then re-executes the process so
// the group applies now, without logging in again.
//
// How: `sg docker` adds docker to the process's groups but also makes it
// the primary group, so every file the host then creates (~/.clux, logs)
// would belong to group docker. So the first restart is
// `sg docker -c 'exec sg <primary> -c "exec clux ..."'`: shadow's sg keeps
// the current supplementary groups (now including docker) and adds the
// target, so the primary group is the user's own again and docker stays a
// supplementary one. If an sg build drops supplementary groups, the
// restarted clux still lacks the socket and restarts once more with plain
// `sg docker` (primary group docker: works, documented). sg asks no
// password for a group the user is a member of, so a background service
// whose session predates the group change does the same. setpriv or
// setgroups(2) would need root (CAP_SETGID).
func (s *Setup) joinDockerGroup(ctx context.Context, cause error) error {
	g, err := s.group("docker")
	if err != nil {
		return fmt.Errorf("Docker refuses this user (%v) and the docker group could not be checked: %w", cause, err)
	}
	if g.inProcess && s.reexecLevel == 0 {
		return fmt.Errorf("Docker refuses this user although it is in the docker group: %v", cause)
	}
	if !g.inDB {
		if !s.interactive {
			return &HintError{Msg: NeedTerminal}
		}
		s.say("Adding %s to the docker group, so clux (and you) can use Docker without sudo...", g.user)
		c, err := s.asRoot("usermod", "-aG", "docker", g.user)
		if err != nil {
			return err
		}
		if err := s.stream(ctx, c); err != nil {
			return fmt.Errorf("adding %s to the docker group (%s): %w", g.user, c, err)
		}
	}
	if s.reexecLevel >= 2 {
		return &HintError{Msg: "Docker still refuses this user after joining the docker group; log out and back in (or reboot), then run `clux host start` again"}
	}
	if s.noReexec {
		// A repair inside the running host must not replace it.
		return &HintError{Msg: "Docker refuses this clux process: you are in the docker group, but this process started before that; restart it (`clux host stop` then `clux host start`, or log out and back in)"}
	}
	sg, err := s.lookPath("sg")
	if err != nil {
		return &HintError{Msg: "You were added to the docker group; log out and back in (or run `newgrp docker`), then run `clux host start` again"}
	}
	self, err := s.self()
	if err != nil {
		return fmt.Errorf("locating the clux binary: %w", err)
	}
	level, primary := s.reexecLevel+1, g.primary
	if level == 2 || primary == "" || primary == "docker" {
		primary, level = "", 2
	}
	argv := sgArgv(sg, primary, self, s.args)
	s.say("Restarting clux with the docker group (no need to log out)...")
	if s.beforeReexec != nil {
		s.beforeReexec()
	}
	env := append(os.Environ(), fmt.Sprintf("%s=%d", reexecEnv, level))
	if err := s.reexec(sg, argv, env); err != nil {
		return fmt.Errorf("restarting under the docker group: %w; log out and back in, then run `clux host start` again", err)
	}
	return nil
}

// sgArgv is `sg docker -c 'exec <self> <args...>'`, or with primary:
//
//	sg docker -c 'if sg <primary> -c true; then
//	    exec sg <primary> -c "exec <self> <args...>"
//	else exec env CLUX_ENGINE_REEXEC=2 <self> <args...>; fi'
//
// The inner sg is tried with `true` first: once exec'd, a failing sg could
// no longer fall back, and `sg ... || <self>` would rerun clux whenever
// clux itself exits non-zero. If it fails, clux runs with docker as its
// primary group (the level-2 form). sg runs its command with /bin/sh, so
// every word is single-quoted, and exec leaves no shell behind.
func sgArgv(sg, primary, self string, args []string) []string {
	words := make([]string, 0, len(args)+1)
	for _, a := range append([]string{self}, args...) {
		words = append(words, shellQuote(a))
	}
	run := strings.Join(words, " ")
	cmd := "exec " + run
	if primary != "" {
		inner := shellQuote(sg) + " " + shellQuote(primary)
		cmd = "if " + inner + " -c true; then exec " + inner + " -c " + shellQuote("exec "+run) +
			"; else exec env " + reexecEnv + "=2 " + run + "; fi"
	}
	return []string{sg, "docker", "-c", cmd}
}

// shellQuote quotes s for a POSIX shell.
func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	safe := true
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("@%+=:,./_-", c)) {
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
