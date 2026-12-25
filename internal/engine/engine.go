// Package engine makes sure there is a Docker engine for container
// workspaces, so the clux CLI is the only thing a user has to install.
//
// Setup.Ensure, called early in `clux host start`, picks:
//
//  1. macOS, the clux-managed engine once it is installed or has a VM:
//     always, started if stopped, even when another engine answers.
//     Workspace volumes live in its VM; switching engines would hide them
//     (a start would create an empty volume of the same name, a delete
//     would "succeed" and leak the real one);
//  2. any Docker engine that already answers `docker info`;
//  3. macOS: Docker Desktop or OrbStack, if installed (opened); otherwise
//     the clux-managed engine is installed and started: pinned Colima +
//     Lima + static docker CLI release assets, each checked against a
//     SHA-256 compiled into this binary (fail closed), under ~/.clux/engine,
//     no sudo and no Homebrew. It runs one Linux VM (Colima profile "clux",
//     Apple Virtualization.framework) with no host directory mounted,
//     verified after every start. A VM whose first start never finished is
//     recreated; a broken one points at `clux engine reset`;
//  4. Linux: an engine already there is started, never installed over:
//     DOCKER_HOST, Docker Desktop for Linux, the docker snap, an installed
//     Docker Engine. With no Docker at all, after a [Y/n] question, Docker
//     Engine from Docker's official script (get.docker.com) with sudo, the
//     user added to the docker group, and the CLI re-executed under the new
//     group (`sg`, see joinDockerGroup) so it works without a new login.
//     Rootless Docker is not an option: workspaces run --privileged;
//  5. Windows: a hint (Docker Desktop with the WSL 2 backend).
//
// Runs without a terminal (the background service, scripts) never prompt
// and never use sudo: they start what is already installed (a Linux daemon
// that is still booting is waited for) or log one actionable line. Ensure
// never stops host start; the caller logs its error and carries on (the
// native macOS runtime may still serve workspaces). Keeper re-checks the
// engine before every workspace.start. --no-engine-setup /
// CLUX_NO_ENGINE_SETUP=1 turns starting and installing off.
//
// Every docker invocation in the CLI goes through Current/Command (and the
// backend's host shells get ShellEnv), so the managed engine's own docker
// binary and DOCKER_HOST are used whenever it is the engine in use.
package engine

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Kind says which engine is in use, for `clux doctor` and log lines.
type Kind string

const (
	KindNone     Kind = ""
	KindDocker   Kind = "docker" // an engine that answers but is not one of the below (Linux Docker Engine, ...)
	KindDesktop  Kind = "docker-desktop"
	KindOrbStack Kind = "orbstack"
	KindManaged  Kind = "clux-managed"
)

// Label is the human name of k.
func (k Kind) Label() string {
	switch k {
	case KindDocker:
		return "Docker"
	case KindDesktop:
		return "Docker Desktop"
	case KindOrbStack:
		return "OrbStack"
	case KindManaged:
		return "clux-managed engine (Colima " + colimaVersion + ")"
	}
	return "no Docker engine"
}

// EnvDisable turns engine setup off, like `host start --no-engine-setup`.
const EnvDisable = "CLUX_NO_ENGINE_SETUP"

// DisabledByEnv reports whether EnvDisable is set to a true-ish value.
func DisabledByEnv() bool {
	switch os.Getenv(EnvDisable) {
	case "1", "true", "yes", "TRUE", "YES", "True":
		return true
	}
	return false
}

// Endpoint is how to run docker against an engine: the CLI binary and the
// variables added to the process environment (DOCKER_HOST and
// DOCKER_CONFIG for the managed engine; nothing for the others).
type Endpoint struct {
	Kind   Kind
	Docker string
	Env    []string
}

var (
	curMu sync.Mutex
	cur   *Endpoint
)

// Use makes e the endpoint every later docker invocation uses.
func Use(e Endpoint) {
	if e.Docker == "" {
		e.Docker = "docker"
	}
	curMu.Lock()
	cur = &e
	curMu.Unlock()
}

// Current is the endpoint set by Use, or, before any Use (a command that
// did not run Ensure or Detect), the managed engine if it is installed and
// its socket exists, else the docker on PATH.
func Current() Endpoint {
	curMu.Lock()
	defer curMu.Unlock()
	if cur == nil {
		e := New(Options{}).defaultEndpoint()
		cur = &e
	}
	return *cur
}

// waitDelay is how long a docker command may keep its output open after it
// was ended or exited.
const waitDelay = 5 * time.Second

// Command is exec.CommandContext for `docker args...` against the current
// endpoint. A caller adding variables appends them to cmd.Env (which is
// already set when the endpoint has any; later entries win).
func Command(ctx context.Context, args ...string) *exec.Cmd {
	e := Current()
	cmd := exec.CommandContext(ctx, e.Docker, args...)
	// Docker Desktop's docker is a wrapper: ending it on a timeout leaves its
	// child holding the output pipe, and without this Wait never returns. A
	// Docker that hung (full disk) stopped the heartbeats that way.
	cmd.WaitDelay = waitDelay
	if len(e.Env) > 0 {
		cmd.Env = append(os.Environ(), e.Env...)
	}
	return cmd
}

// HasDockerHost reports whether e pins the daemon itself (DOCKER_HOST), so
// callers need not resolve the active docker context.
func (e Endpoint) HasDockerHost() bool {
	for _, kv := range e.Env {
		if strings.HasPrefix(kv, "DOCKER_HOST=") {
			return true
		}
	}
	return false
}

// Managed-engine layout under Root (~/.clux/engine):
//
//	<key>/bin/{colima,docker}   pinned binaries, one dir per pinned set
//	<key>/lima/{bin,libexec,share}
//	<key>/.ready                written last, then the dir is renamed in
//	vm/                         COLIMA_HOME: the VM and its disk (kept across versions)
//	vm/clux/docker.sock         the engine's socket (DOCKER_HOST)
//	vm/.clux-ready              the VM's first start finished (an existing
//	                            VM without it is a half-built one)
//	docker-config/              DOCKER_CONFIG for the managed docker CLI
const (
	profile     = "clux"
	readyFile   = ".ready"
	vmDirName   = "vm"
	dockerCfgNm = "docker-config"
)

// DefaultRoot is ~/.clux/engine.
func DefaultRoot() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(".", ".clux", "engine")
	}
	return filepath.Join(home, ".clux", "engine")
}

func (s *Setup) vmHome() string    { return filepath.Join(s.root, vmDirName) }
func (s *Setup) socket() string    { return filepath.Join(s.vmHome(), profile, "docker.sock") }
func (s *Setup) dockerCfg() string { return filepath.Join(s.root, dockerCfgNm) }
func (s *Setup) colimaYAML() string {
	return filepath.Join(s.vmHome(), profile, "colima.yaml")
}
func (s *Setup) vmReady() string { return filepath.Join(s.vmHome(), ".clux-ready") }
func (s *Setup) limactl(key string) string {
	return filepath.Join(s.limaBin(key), "limactl")
}
func (s *Setup) binDir(key string) string  { return filepath.Join(s.root, key, "bin") }
func (s *Setup) limaBin(key string) string { return filepath.Join(s.root, key, "lima", "bin") }

// managedEndpoint is docker against the managed engine's socket, with a
// config dir of its own (a leftover ~/.docker naming a missing credential
// helper would otherwise break pulls).
func (s *Setup) managedEndpoint(key string) Endpoint {
	return Endpoint{
		Kind:   KindManaged,
		Docker: filepath.Join(s.binDir(key), "docker"),
		Env: []string{
			"DOCKER_HOST=unix://" + s.socket(),
			"DOCKER_CONFIG=" + s.dockerCfg(),
		},
	}
}

// colimaEnv is the environment for colima: limactl, lima and docker on
// PATH (colima looks them up there), everything kept under Root. COLIMA_HOME
// must exist before colima runs, or it falls back to ~/.colima.
func (s *Setup) colimaEnv(key string) []string {
	path := s.limaBin(key) + string(os.PathListSeparator) + s.binDir(key)
	if p := s.getenv("PATH"); p != "" {
		path += string(os.PathListSeparator) + p
	}
	return []string{
		"PATH=" + path,
		"COLIMA_HOME=" + s.vmHome(),
		"LIMA_HOME=" + filepath.Join(s.vmHome(), "_lima"),
		"DOCKER_CONFIG=" + s.dockerCfg(),
	}
}

func (s *Setup) colimaCmd(key string, args ...string) cmdSpec {
	return cmdSpec{name: filepath.Join(s.binDir(key), "colima"), args: args, env: s.colimaEnv(key)}
}

// managedChosen: once the managed engine is installed or has a VM, it is
// the engine, whatever else answers. Workspace volumes live in its VM;
// switching engines would hide them (a start would make an empty volume of
// the same name, a delete would "succeed" and leak the real one).
func (s *Setup) managedChosen() bool {
	_, ok := s.installedKey()
	return ok || s.exists(s.colimaYAML())
}

// defaultEndpoint: no probes, only files (Current must be cheap).
func (s *Setup) defaultEndpoint() Endpoint {
	if s.goos != "darwin" { // the managed engine is macOS-only
		return s.systemEndpoint()
	}
	if key, ok := s.installedKey(); ok {
		return s.managedEndpoint(key)
	}
	return s.systemEndpoint()
}

// ShellEnv is what a shell the host runs for the backend (internal/hostexec)
// adds to its environment so a plain `docker` there reaches the engine in
// use: for the managed engine its DOCKER_HOST/DOCKER_CONFIG (which point
// any docker CLI at it) and its docker binary on PATH (for machines with no
// other docker; a login profile may move it behind another one); nothing
// for the others.
func ShellEnv() []string {
	e := Current()
	if e.Kind != KindManaged {
		return nil
	}
	env := append([]string{}, e.Env...)
	path := filepath.Dir(e.Docker)
	if p := os.Getenv("PATH"); p != "" {
		path += string(os.PathListSeparator) + p
	}
	return append(env, "PATH="+path)
}

// reexecLevel is how often this process was restarted under the docker
// group (Linux, see joinDockerGroup). Read once and removed from the
// environment, so nothing this process starts inherits it.
var reexecLevel = takeReexecMarker()

func takeReexecMarker() int {
	v := os.Getenv(reexecEnv)
	_ = os.Unsetenv(reexecEnv)
	n, _ := strconv.Atoi(v)
	return n
}
