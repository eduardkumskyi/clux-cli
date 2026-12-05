package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/eduardkumskyi/clux-cli/internal/sysinfo"
)

// Options configure a Setup; the zero value is a quiet, non-interactive one.
type Options struct {
	Interactive bool // stdin and stdout are terminals: may install, may sudo
	Disabled    bool // --no-engine-setup / CLUX_NO_ENGINE_SETUP
	// Out receives the output of the commands Setup runs (colima, sudo,
	// the Docker install script); nil discards it.
	Out io.Writer
	// Logf receives the progress lines ("Downloading ...", "ready").
	Logf func(string, ...any)
	// BeforeReexec runs right before the process is replaced by itself
	// under `sg docker` (Linux): flush logs, release locks.
	BeforeReexec func()
}

// HintError is a condition the user resolves (a terminal run, an install
// only they can do); its message is the whole actionable line.
type HintError struct{ Msg string }

func (e *HintError) Error() string { return e.Msg }

// NeedTerminal is logged by runs without a terminal when only a terminal
// run (password, consent) can set Docker up.
const NeedTerminal = "Docker engine not available: run `clux host start` in a terminal once to set up Docker"

const windowsHint = "Docker engine not available: install Docker Desktop with the WSL 2 backend (https://docs.docker.com/desktop/setup/install/windows-install/), start it, then run `clux host start` again"

const reexecEnv = "CLUX_ENGINE_REEXEC"

// Wait limits: Docker Desktop and the managed VM can take a while after
// their start command returns (first start of Desktop, VM boot).
const (
	appWait     = 2 * time.Minute
	managedWait = 2 * time.Minute
	linuxWait   = 30 * time.Second
	pollEvery   = 2 * time.Second
	colimaLimit = 20 * time.Minute // first start downloads the VM image
)

// cmdSpec is one external command; env is added to the process
// environment (later entries win).
type cmdSpec struct {
	name string
	args []string
	env  []string
}

func (c cmdSpec) String() string { return strings.TrimSpace(c.name + " " + strings.Join(c.args, " ")) }

// Setup finds, starts or installs the Docker engine. Every command,
// download and probe goes through a field, so tests run it on fakes.
type Setup struct {
	goos, arch   string
	euid         int
	interactive  bool
	disabled     bool
	root         string
	key          string
	assets       map[string][]asset
	out          io.Writer
	logf         func(string, ...any)
	beforeReexec func()

	// run captures a command's output (probes, quick commands).
	run func(ctx context.Context, c cmdSpec) ([]byte, error)
	// stream runs a long or interactive command with output on out (and
	// the terminal's stdin when interactive, for sudo's password).
	stream   func(ctx context.Context, c cmdSpec) error
	lookPath func(string) (string, error)
	exists   func(string) bool
	// download writes url's body to w.
	download func(ctx context.Context, url string, w io.Writer) error
	sleep    func(ctx context.Context, d time.Duration) bool
	getenv   func(string) string
	home     string
	numCPU   int
	memMB    func() (int64, error)
	// group reports whether the user is in the group by the user database
	// (/etc/group) and whether this process has it.
	group  func(name string) (inDB, inProcess bool, username string, err error)
	self   func() (string, error)
	args   []string // this process's arguments, for re-exec
	reexec func(argv0 string, argv, env []string) error
	tmpDir string
}

// New wires the real system.
func New(o Options) *Setup {
	home, _ := os.UserHomeDir()
	s := &Setup{
		goos:         runtime.GOOS,
		arch:         hostArch(),
		euid:         os.Geteuid(),
		interactive:  o.Interactive,
		disabled:     o.Disabled,
		root:         DefaultRoot(),
		key:          installKey,
		assets:       pinnedAssets,
		out:          o.Out,
		logf:         o.Logf,
		beforeReexec: o.BeforeReexec,
		lookPath:     exec.LookPath,
		exists:       func(p string) bool { _, err := os.Stat(p); return err == nil },
		getenv:       os.Getenv,
		home:         home,
		numCPU:       runtime.NumCPU(),
		memMB:        sysinfo.TotalMemoryMB,
		group:        userGroup,
		self:         selfPath,
		reexec:       execSelf,
		tmpDir:       os.TempDir(),
	}
	if len(os.Args) > 1 {
		s.args = os.Args[1:]
	}
	if s.out == nil {
		s.out = io.Discard
	}
	if s.logf == nil {
		s.logf = func(string, ...any) {}
	}
	s.run = runCaptured
	s.stream = func(ctx context.Context, c cmdSpec) error {
		cmd := exec.CommandContext(ctx, c.name, c.args...)
		if len(c.env) > 0 {
			cmd.Env = append(os.Environ(), c.env...)
		}
		if s.interactive {
			cmd.Stdin = os.Stdin
		}
		cmd.Stdout, cmd.Stderr = s.out, s.out
		return cmd.Run()
	}
	s.download = httpDownload
	s.sleep = func(ctx context.Context, d time.Duration) bool {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return false
		case <-t.C:
			return true
		}
	}
	return s
}

func runCaptured(ctx context.Context, c cmdSpec) ([]byte, error) {
	cmd := exec.CommandContext(ctx, c.name, c.args...)
	if len(c.env) > 0 {
		cmd.Env = append(os.Environ(), c.env...)
	}
	return cmd.CombinedOutput()
}

func httpDownload(ctx context.Context, url string, w io.Writer) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := (&http.Client{Timeout: 30 * time.Minute}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	_, err = io.Copy(w, resp.Body)
	return err
}

func selfPath() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	if r, err := filepath.EvalSymlinks(p); err == nil {
		p = r
	}
	return p, nil
}

func userGroup(name string) (inDB, inProcess bool, username string, err error) {
	u, err := user.Current()
	if err != nil {
		return false, false, "", err
	}
	g, err := user.LookupGroup(name)
	if err != nil {
		return false, false, u.Username, err
	}
	ids, err := u.GroupIds()
	if err != nil {
		return false, false, u.Username, err
	}
	for _, id := range ids {
		if id == g.Gid {
			inDB = true
		}
	}
	gid, _ := strconv.Atoi(g.Gid)
	if os.Getegid() == gid {
		inProcess = true
	}
	if gs, err := os.Getgroups(); err == nil {
		for _, x := range gs {
			if x == gid {
				inProcess = true
			}
		}
	}
	return inDB, inProcess, u.Username, nil
}

// info is what a probe learns from `docker info`.
type info struct {
	OS       string
	Version  string
	CPUs     int
	MemoryMB int64
}

func (i info) String() string {
	var parts []string
	if i.OS != "" {
		parts = append(parts, i.OS)
	}
	if i.Version != "" {
		parts = append(parts, "engine "+i.Version)
	}
	if i.CPUs > 0 && i.MemoryMB > 0 {
		parts = append(parts, fmt.Sprintf("%d CPUs, %.1f GiB", i.CPUs, float64(i.MemoryMB)/1024))
	}
	return strings.Join(parts, ", ")
}

type state int

const (
	stateOK         state = iota
	stateDown             // no CLI, no daemon, not answering
	statePermission       // the daemon is there; this user may not use its socket
)

// probe runs `docker info` against e.
func (s *Setup) probe(ctx context.Context, e Endpoint) (info, state, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	out, err := s.run(ctx, cmdSpec{
		name: e.Docker,
		args: []string{"info", "--format", "{{.OperatingSystem}}|{{.ServerVersion}}|{{.NCPU}}|{{.MemTotal}}"},
		env:  e.Env,
	})
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if strings.Contains(strings.ToLower(msg), "permission denied") {
			return info{}, statePermission, errors.New(lastLine(msg))
		}
		if msg == "" {
			msg = err.Error()
		}
		return info{}, stateDown, errors.New(lastLine(msg))
	}
	// Output is combined: daemon warnings ("WARNING: No swap limit
	// support") can come before or after the formatted line.
	var f []string
	for _, line := range strings.Split(string(out), "\n") {
		if parts := strings.Split(strings.TrimSpace(line), "|"); len(parts) == 4 {
			f = parts
			break
		}
	}
	i := info{}
	if len(f) == 4 {
		i.OS, i.Version = f[0], f[1]
		i.CPUs, _ = strconv.Atoi(f[2])
		if b, err := strconv.ParseInt(f[3], 10, 64); err == nil {
			i.MemoryMB = b / (1024 * 1024)
		}
	}
	return i, stateOK, nil
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		return strings.TrimSpace(s[i+1:])
	}
	return s
}

// waitReady polls e until it answers or limit passes.
func (s *Setup) waitReady(ctx context.Context, e Endpoint, limit time.Duration) (info, state, error) {
	var (
		i   info
		st  state
		err error
	)
	for n := 0; ; n++ {
		i, st, err = s.probe(ctx, e)
		if st != stateDown || time.Duration(n)*pollEvery >= limit {
			return i, st, err
		}
		if !s.sleep(ctx, pollEvery) {
			return i, st, ctx.Err()
		}
	}
}

func kindFromOS(osName string) Kind {
	switch {
	case strings.Contains(osName, "Docker Desktop"):
		return KindDesktop
	case strings.Contains(osName, "OrbStack"):
		return KindOrbStack
	}
	return KindDocker
}

// systemEndpoint is the docker CLI on PATH. On macOS a background service's
// PATH may miss where Docker Desktop and OrbStack put it, so their own
// locations are tried too.
func (s *Setup) systemEndpoint() Endpoint {
	if p, err := s.lookPath("docker"); err == nil {
		return Endpoint{Kind: KindDocker, Docker: p}
	}
	if s.goos == "darwin" {
		for _, p := range []string{
			"/usr/local/bin/docker",
			"/opt/homebrew/bin/docker",
			"/Applications/Docker.app/Contents/Resources/bin/docker",
			filepath.Join(s.home, ".orbstack", "bin", "docker"),
		} {
			if s.exists(p) {
				return Endpoint{Kind: KindDocker, Docker: p}
			}
		}
	}
	return Endpoint{Kind: KindDocker, Docker: "docker"}
}

// Ensure returns a working endpoint, starting or installing an engine as
// described in the package doc. On error the returned endpoint is still
// the best guess (the system docker) for the caller to Use.
func (s *Setup) Ensure(ctx context.Context) (Endpoint, error) {
	if key, ok := s.installedKey(); ok {
		e := s.managedEndpoint(key)
		if _, st, _ := s.probe(ctx, e); st == stateOK {
			return e, nil
		}
	}
	sys := s.systemEndpoint()
	i, st, err := s.probe(ctx, sys)
	if st == stateOK {
		sys.Kind = kindFromOS(i.OS)
		return sys, nil
	}
	if s.disabled {
		return sys, &HintError{Msg: fmt.Sprintf("Docker engine not reachable (%v); engine setup is off (--no-engine-setup / %s), so start Docker yourself", err, EnvDisable)}
	}
	switch s.goos {
	case "darwin":
		return s.ensureMac(ctx, sys)
	case "linux":
		return s.ensureLinux(ctx, sys, st)
	case "windows":
		return sys, &HintError{Msg: windowsHint}
	}
	return sys, &HintError{Msg: fmt.Sprintf("Docker engine not reachable (%v); automatic setup is not available on %s, install Docker yourself", err, s.goos)}
}

// say is a progress line.
func (s *Setup) say(format string, a ...any) { s.logf(format, a...) }

// ---- macOS ----

// app is Docker Desktop or OrbStack, installed on this Mac.
type app struct {
	kind   Kind
	start  cmdSpec
	docker string
}

func (s *Setup) installedApp(name string) bool {
	return s.exists(filepath.Join("/Applications", name+".app")) ||
		(s.home != "" && s.exists(filepath.Join(s.home, "Applications", name+".app")))
}

// desktopApp is the engine app the user already has, if any. With both,
// the one the docker CLI's current context names wins, else Docker Desktop.
func (s *Setup) desktopApp(sys Endpoint) *app {
	desktop, orb := s.installedApp("Docker"), s.installedApp("OrbStack")
	if !desktop && !orb {
		return nil
	}
	useOrb := orb && !desktop
	if desktop && orb {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		out, err := s.run(ctx, cmdSpec{name: sys.Docker, args: []string{"context", "show"}})
		cancel()
		useOrb = err == nil && strings.TrimSpace(string(out)) == "orbstack"
	}
	if useOrb {
		a := &app{kind: KindOrbStack, start: cmdSpec{name: "open", args: []string{"-a", "OrbStack"}}, docker: sys.Docker}
		orbCLI := filepath.Join(s.home, ".orbstack", "bin", "orb")
		if p, err := s.lookPath("orb"); err == nil {
			a.start = cmdSpec{name: p, args: []string{"start"}}
		} else if s.exists(orbCLI) {
			a.start = cmdSpec{name: orbCLI, args: []string{"start"}}
		}
		if sys.Docker == "docker" {
			a.docker = filepath.Join(s.home, ".orbstack", "bin", "docker")
		}
		return a
	}
	a := &app{kind: KindDesktop, start: cmdSpec{name: "open", args: []string{"-a", "Docker"}}, docker: sys.Docker}
	if sys.Docker == "docker" {
		a.docker = "/Applications/Docker.app/Contents/Resources/bin/docker"
	}
	return a
}

func (s *Setup) ensureMac(ctx context.Context, sys Endpoint) (Endpoint, error) {
	if key, ok := s.installedKey(); ok {
		if key != s.key && s.interactive {
			// A newer pinned set: install it next to the old one (the VM is kept).
			if nk, err := s.installManaged(ctx); err == nil {
				key = nk
			} else {
				s.say("Could not update the clux Docker engine (%v); starting the installed one", err)
			}
		}
		return s.startManaged(ctx, key)
	}
	if a := s.desktopApp(sys); a != nil {
		return s.startApp(ctx, *a)
	}
	if !s.interactive {
		return sys, &HintError{Msg: NeedTerminal}
	}
	if err := s.macSupported(ctx); err != nil {
		return sys, err
	}
	key, err := s.installManaged(ctx)
	if err != nil {
		return sys, err
	}
	return s.startManaged(ctx, key)
}

// macSupported: the managed engine uses Virtualization.framework (vz),
// which Lima supports from macOS 13.
func (s *Setup) macSupported(ctx context.Context) error {
	out, err := s.run(ctx, cmdSpec{name: "sw_vers", args: []string{"-productVersion"}})
	if err != nil {
		return fmt.Errorf("reading the macOS version: %w", err)
	}
	v := strings.TrimSpace(string(out))
	major, _ := strconv.Atoi(strings.SplitN(v, ".", 2)[0])
	if major < 13 {
		return &HintError{Msg: fmt.Sprintf("Docker engine not available: clux can set one up on macOS 13 or newer (this is %s); install Docker Desktop instead, start it, then run `clux host start` again", v)}
	}
	if _, ok := s.assets[s.arch]; !ok {
		return &HintError{Msg: fmt.Sprintf("Docker engine not available: no clux-managed engine for %s Macs; install Docker Desktop instead", s.arch)}
	}
	return nil
}

func (s *Setup) startApp(ctx context.Context, a app) (Endpoint, error) {
	e := Endpoint{Kind: a.kind, Docker: a.docker}
	s.say("Docker is not running; starting %s (can take up to %s)...", a.kind.Label(), appWait)
	if out, err := s.run(ctx, a.start); err != nil {
		return e, fmt.Errorf("starting %s (%s): %v %s", a.kind.Label(), a.start, err, strings.TrimSpace(string(out)))
	}
	i, st, err := s.waitReady(ctx, e, appWait)
	if st != stateOK {
		return e, fmt.Errorf("%s did not become ready within %s (%v); if it shows a setup window (its first start asks you to accept its terms), finish it, then run `clux host start` again", a.kind.Label(), appWait, err)
	}
	s.say("%s is running (%s)", a.kind.Label(), i)
	return e, nil
}

// vmSize: half the machine for the VM, at least 2 CPUs / 2 GiB, at most
// 8 CPUs / 16 GiB (it can be changed later with colima itself).
func vmSize(numCPU int, memMB int64) (cpus, memGiB int) {
	cpus = numCPU / 2
	if cpus < 2 {
		cpus = 2
	}
	if cpus > 8 {
		cpus = 8
	}
	if cpus > numCPU && numCPU > 0 {
		cpus = numCPU
	}
	memGiB = int(memMB / 1024 / 2)
	if memGiB < 2 {
		memGiB = 2
	}
	if memGiB > 16 {
		memGiB = 16
	}
	return cpus, memGiB
}

const vmDiskGiB = 100 // a sparse file: only what is used takes space

func (s *Setup) startManaged(ctx context.Context, key string) (Endpoint, error) {
	e := s.managedEndpoint(key)
	for _, d := range []string{s.vmHome(), s.dockerCfg()} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return e, err
		}
	}
	args := []string{"start", "--profile", profile, "--activate=false"}
	if !s.exists(s.colimaYAML()) {
		memMB, _ := s.memMB()
		cpus, mem := vmSize(s.numCPU, memMB)
		args = append(args,
			"--runtime", "docker",
			"--vm-type", "vz",
			"--mount-type", "virtiofs",
			// Workspaces use named volumes only; nothing of the Mac is shared
			// with the (privileged) containers.
			"--mount", "none",
			"--cpus", strconv.Itoa(cpus),
			"--memory", strconv.Itoa(mem),
			"--disk", strconv.Itoa(vmDiskGiB),
		)
		s.say("Starting the clux Docker engine for the first time (a Linux VM with %d CPUs, %d GiB memory, up to %d GiB disk): it downloads a VM image of a few hundred MB, usually 2-5 minutes...", cpus, mem, vmDiskGiB)
	} else {
		s.say("Starting the clux Docker engine (usually under a minute)...")
	}
	cctx, cancel := context.WithTimeout(ctx, colimaLimit)
	defer cancel()
	if err := s.stream(cctx, s.colimaCmd(key, args...)); err != nil {
		return e, fmt.Errorf("starting the clux Docker engine (colima): %w", err)
	}
	i, st, err := s.waitReady(ctx, e, managedWait)
	if st != stateOK {
		return e, fmt.Errorf("the clux Docker engine started but Docker does not answer: %v", err)
	}
	s.say("Docker engine ready: %s (%s)", KindManaged.Label(), i)
	if key == s.key {
		s.pruneOld()
	}
	return e, nil
}

// Stop stops the managed engine's VM (containers stop with it).
func (s *Setup) Stop(ctx context.Context) error {
	key, ok := s.installedKey()
	if !ok {
		return errors.New("the clux-managed Docker engine is not installed (clux only stops the engine it manages)")
	}
	return s.stream(ctx, s.colimaCmd(key, "stop", "--profile", profile))
}

// ---- Linux ----

func (s *Setup) dockerdInstalled() bool {
	if _, err := s.lookPath("dockerd"); err == nil {
		return true
	}
	return s.exists("/usr/bin/dockerd") || s.exists("/usr/sbin/dockerd") || s.exists("/usr/local/bin/dockerd")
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

func (s *Setup) ensureLinux(ctx context.Context, sys Endpoint, st state) (Endpoint, error) {
	root := s.euid == 0
	if !s.dockerdInstalled() {
		if !s.interactive {
			return sys, &HintError{Msg: NeedTerminal}
		}
		if err := s.installLinux(ctx); err != nil {
			return sys, err
		}
		sys = s.systemEndpoint()
		_, st, _ = s.probe(ctx, sys)
	}
	var (
		i   info
		err error
	)
	if st == stateDown {
		if !s.interactive && !root {
			return sys, &HintError{Msg: NeedTerminal}
		}
		if err := s.startLinux(ctx); err != nil {
			return sys, err
		}
		i, st, err = s.waitReady(ctx, s.systemEndpoint(), linuxWait)
		sys = s.systemEndpoint()
	} else {
		i, st, err = s.probe(ctx, sys)
	}
	if st == statePermission && !root {
		// Returns only if it could not re-exec.
		return sys, s.joinDockerGroup(ctx, err)
	}
	if st != stateOK {
		return sys, fmt.Errorf("Docker is installed and was started but does not answer: %v", err)
	}
	sys.Kind = kindFromOS(i.OS)
	s.say("Docker engine ready (%s)", i)
	return sys, nil
}

const getDockerURL = "https://get.docker.com"

func (s *Setup) installLinux(ctx context.Context) error {
	s.say("Docker is not installed. Installing Docker Engine with Docker's official install script (%s), then starting it and letting you use it without sudo. sudo may ask for your password. This usually takes 1-3 minutes.", getDockerURL)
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

func (s *Setup) startLinux(ctx context.Context) error {
	var c cmdSpec
	var err error
	if s.exists("/run/systemd/system") {
		s.say("Docker is installed but not running; starting it and enabling it at boot (systemctl enable --now docker)...")
		c, err = s.asRoot("systemctl", "enable", "--now", "docker")
	} else {
		s.say("Docker is installed but not running; starting it (service docker start)...")
		c, err = s.asRoot("service", "docker", "start")
	}
	if err != nil {
		return err
	}
	if err := s.stream(ctx, c); err != nil {
		return fmt.Errorf("starting Docker (%s): %w", c, err)
	}
	return nil
}

// joinDockerGroup gives this user the docker socket: adds the user to the
// docker group (sudo, terminal only), then re-executes this process under
// `sg docker` so the group applies now, without logging in again. sg needs
// no password for a group the user is a member of, so a background run
// whose session predates the group change does the same.
func (s *Setup) joinDockerGroup(ctx context.Context, cause error) error {
	inDB, inProc, username, err := s.group("docker")
	if err != nil {
		return fmt.Errorf("Docker refuses this user (%v) and the docker group could not be checked: %w", cause, err)
	}
	if inProc {
		return fmt.Errorf("Docker refuses this user although it is in the docker group: %v", cause)
	}
	if !inDB {
		if !s.interactive {
			return &HintError{Msg: NeedTerminal}
		}
		s.say("Adding %s to the docker group, so clux (and you) can use Docker without sudo...", username)
		c, err := s.asRoot("usermod", "-aG", "docker", username)
		if err != nil {
			return err
		}
		if err := s.stream(ctx, c); err != nil {
			return fmt.Errorf("adding %s to the docker group (%s): %w", username, c, err)
		}
	}
	if s.getenv(reexecEnv) == "1" {
		return &HintError{Msg: "Docker still refuses this user after joining the docker group; log out and back in (or reboot), then run `clux host start` again"}
	}
	sg, err := s.lookPath("sg")
	if err != nil {
		return &HintError{Msg: "You were added to the docker group; log out and back in (or run `newgrp docker`), then run `clux host start` again"}
	}
	self, err := s.self()
	if err != nil {
		return fmt.Errorf("locating the clux binary: %w", err)
	}
	argv := sgArgv(sg, self, s.args)
	s.say("Restarting clux with the docker group (no need to log out)...")
	if s.beforeReexec != nil {
		s.beforeReexec()
	}
	env := append(os.Environ(), reexecEnv+"=1")
	if err := s.reexec(sg, argv, env); err != nil {
		return fmt.Errorf("restarting under the docker group: %w; log out and back in, then run `clux host start` again", err)
	}
	return nil
}

// sgArgv is `sg docker -c 'exec <self> <args...>'`: sg runs the command
// with /bin/sh, so every word is single-quoted; exec leaves no shell
// behind.
func sgArgv(sg, self string, args []string) []string {
	words := make([]string, 0, len(args)+1)
	for _, a := range append([]string{self}, args...) {
		words = append(words, shellQuote(a))
	}
	return []string{sg, "docker", "-c", "exec " + strings.Join(words, " ")}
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

// LineWriter turns written output into one logf call per line, for runs
// whose only output is the log.
func LineWriter(logf func(string, ...any)) io.Writer { return &lineWriter{logf: logf} }

type lineWriter struct {
	logf func(string, ...any)
	buf  bytes.Buffer
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.buf.Write(p)
	for {
		i := bytes.IndexAny(w.buf.Bytes(), "\r\n")
		if i < 0 {
			break
		}
		line := strings.TrimSpace(string(w.buf.Next(i + 1)))
		if line != "" {
			w.logf("  %s", line)
		}
	}
	return len(p), nil
}
