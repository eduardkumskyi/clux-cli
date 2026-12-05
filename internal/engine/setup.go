package engine

import (
	"bytes"
	"context"
	"encoding/json"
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
	Interactive bool // stdin and stdout are terminals: may ask, may sudo
	Disabled    bool // --no-engine-setup / CLUX_NO_ENGINE_SETUP
	// Out receives the output of the commands Setup runs (colima, sudo,
	// the Docker install script) and its questions; nil discards it.
	Out io.Writer
	// In answers questions (interactive only); nil is os.Stdin.
	In io.Reader
	// Logf receives the progress lines ("Downloading ...", "ready").
	Logf func(string, ...any)
	// BeforeReexec runs right before the process is replaced by itself
	// under `sg docker` (Linux): flush logs.
	BeforeReexec func()
	// NoReexec: never replace the process (a repair inside a running host,
	// engine.Keeper); a missing docker group is reported instead.
	NoReexec bool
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
// their start command returns (first start of Desktop, VM boot); a Linux
// daemon may still be starting while a service starts at boot.
const (
	appWait     = 2 * time.Minute
	managedWait = 2 * time.Minute
	linuxWait   = 30 * time.Second
	bootWait    = 90 * time.Second
	pollEvery   = 2 * time.Second
	colimaLimit = 20 * time.Minute // first start downloads the VM image
	// cancelGrace: on Ctrl+C a command gets SIGINT and this long to stop
	// (colima stops its VM start cleanly, sudo forwards it to the script)
	// before it is killed.
	cancelGrace = 30 * time.Second
)

// cmdSpec is one external command; env is added to the process
// environment (later entries win).
type cmdSpec struct {
	name string
	args []string
	env  []string
}

func (c cmdSpec) String() string { return strings.TrimSpace(c.name + " " + strings.Join(c.args, " ")) }

// groupInfo is the user's standing in a group.
type groupInfo struct {
	inDB      bool   // member by the user database (/etc/group)
	inProcess bool   // this process has the group
	user      string // login name
	primary   string // the user's primary group name
}

// Setup finds, starts or installs the Docker engine. Every command,
// download, probe, clock and question goes through a field, so tests run
// it on fakes.
type Setup struct {
	goos, arch   string
	euid         int
	interactive  bool
	disabled     bool
	root         string
	key          string
	assets       map[string][]asset
	out          io.Writer
	in           io.Reader
	pending      chan lineRead           // the read in progress, if any (readLine)
	diskUsed     func(path string) int64 // tests; nil = allocated blocks on disk
	logf         func(string, ...any)
	beforeReexec func()
	noReexec     bool
	reexecLevel  int

	// run captures a command's output (probes, quick commands).
	run func(ctx context.Context, c cmdSpec) ([]byte, error)
	// stream runs a long or interactive command with output on out (and
	// the terminal's stdin when interactive, for sudo's password).
	stream   func(ctx context.Context, c cmdSpec) error
	lookPath func(string) (string, error)
	exists   func(string) bool
	// download writes url's body to w.
	download func(ctx context.Context, url string, w io.Writer) error
	now      func() time.Time
	sleep    func(ctx context.Context, d time.Duration) bool
	getenv   func(string) string
	home     string
	numCPU   int
	memMB    func() (int64, error)
	group    func(name string) (groupInfo, error)
	self     func() (string, error)
	args     []string // this process's arguments, for re-exec
	reexec   func(argv0 string, argv, env []string) error
	tmpDir   string
}

// New wires the real system.
func New(o Options) *Setup {
	home, _ := os.UserHomeDir()
	in := o.In
	if in == nil {
		in = os.Stdin
	}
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
		in:           in,
		logf:         o.Logf,
		beforeReexec: o.BeforeReexec,
		noReexec:     o.NoReexec,
		reexecLevel:  reexecLevel,
		lookPath:     exec.LookPath,
		exists:       func(p string) bool { _, err := os.Stat(p); return err == nil },
		now:          time.Now,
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
		cmd := command(ctx, c)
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

// command is exec.CommandContext that, when ctx ends, interrupts instead
// of killing: SIGKILL in the middle of `colima start` or Docker's install
// script leaves a half-made VM or a half-configured package manager.
func command(ctx context.Context, c cmdSpec) *exec.Cmd {
	cmd := exec.CommandContext(ctx, c.name, c.args...)
	if len(c.env) > 0 {
		cmd.Env = append(os.Environ(), c.env...)
	}
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	cmd.WaitDelay = cancelGrace
	return cmd
}

func runCaptured(ctx context.Context, c cmdSpec) ([]byte, error) {
	return command(ctx, c).CombinedOutput()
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

func userGroup(name string) (groupInfo, error) {
	u, err := user.Current()
	if err != nil {
		return groupInfo{}, err
	}
	gi := groupInfo{user: u.Username}
	if pg, err := user.LookupGroupId(u.Gid); err == nil {
		gi.primary = pg.Name
	}
	g, err := user.LookupGroup(name)
	if err != nil {
		return gi, err
	}
	ids, err := u.GroupIds()
	if err != nil {
		return gi, err
	}
	for _, id := range ids {
		if id == g.Gid {
			gi.inDB = true
		}
	}
	gid, _ := strconv.Atoi(g.Gid)
	if os.Getegid() == gid {
		gi.inProcess = true
	}
	if gs, err := os.Getgroups(); err == nil {
		for _, x := range gs {
			if x == gid {
				gi.inProcess = true
			}
		}
	}
	return gi, nil
}

type lineRead struct {
	line string
	err  error
}

// readLine reads one answer, giving up when ctx ends (Ctrl+C at a
// question). One read is pending at a time, byte by byte up to the
// newline: nothing past the answer is consumed (the next question, e.g.
// host start's background-service offer, reads stdin itself). A read left
// pending by a cancel delivers to the next question.
func (s *Setup) readLine(ctx context.Context) (string, error) {
	if s.pending == nil {
		ch, in := make(chan lineRead, 1), s.in
		s.pending = ch
		go func() {
			line, err := readLineUnbuffered(in)
			ch <- lineRead{line, err}
		}()
	}
	select {
	case l := <-s.pending:
		s.pending = nil
		return l.line, l.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func readLineUnbuffered(r io.Reader) (string, error) {
	var line []byte
	b := make([]byte, 1)
	for {
		n, err := r.Read(b)
		if n == 1 {
			line = append(line, b[0])
			if b[0] == '\n' {
				return string(line), nil
			}
		}
		if err != nil {
			return string(line), err
		}
	}
}

// confirm asks a yes/no question on the terminal; no answer (EOF) and
// Ctrl+C are no.
func (s *Setup) confirm(ctx context.Context, question string, defaultYes bool) bool {
	hint := "[Y/n]"
	if !defaultYes {
		hint = "[y/N]"
	}
	fmt.Fprintf(s.out, "%s %s ", question, hint)
	for {
		line, err := s.readLine(ctx)
		if ctx.Err() != nil {
			fmt.Fprintln(s.out)
			return false
		}
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "y", "yes":
			return true
		case "n", "no":
			return false
		case "":
			if err != nil {
				fmt.Fprintln(s.out)
				return false
			}
			return defaultYes
		}
		if err != nil {
			fmt.Fprintln(s.out)
			return false
		}
		fmt.Fprint(s.out, "Please answer y or n: ")
	}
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
	i := info{}
	for _, line := range strings.Split(string(out), "\n") {
		if f := strings.Split(strings.TrimSpace(line), "|"); len(f) == 4 {
			i.OS, i.Version = f[0], f[1]
			i.CPUs, _ = strconv.Atoi(f[2])
			if b, err := strconv.ParseInt(f[3], 10, 64); err == nil {
				i.MemoryMB = b / (1024 * 1024)
			}
			break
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

// waitReady polls e until it answers, refuses this user, or limit has
// passed (elapsed time: a hanging probe counts against the limit too).
func (s *Setup) waitReady(ctx context.Context, e Endpoint, limit time.Duration) (info, state, error) {
	deadline := s.now().Add(limit)
	pctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	for {
		i, st, err := s.probe(pctx, e)
		if st != stateDown || !s.now().Before(deadline) || pctx.Err() != nil {
			return i, st, err
		}
		if !s.sleep(pctx, pollEvery) {
			return i, st, err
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
// the one to Use (the managed engine once chosen, else the system docker).
func (s *Setup) Ensure(ctx context.Context) (Endpoint, error) {
	if s.goos == "darwin" && s.managedChosen() {
		if s.disabled {
			return s.ensureDisabledManaged(ctx)
		}
		return s.ensureManaged(ctx)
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
		return s.ensureLinux(ctx, sys, st, err)
	case "windows":
		return sys, &HintError{Msg: windowsHint}
	}
	return sys, &HintError{Msg: fmt.Sprintf("Docker engine not reachable (%v); automatic setup is not available on %s, install Docker yourself", err, s.goos)}
}

// ensureDisabledManaged: --no-engine-setup means "start nothing, use what
// answers": the managed engine if it runs, else an engine that answers
// (with a warning: workspaces in the managed VM are not visible there).
func (s *Setup) ensureDisabledManaged(ctx context.Context) (Endpoint, error) {
	e := s.managedEndpointOrNone()
	if _, st, _ := s.probe(ctx, e); st == stateOK {
		return e, nil
	}
	sys := s.systemEndpoint()
	if i, st, _ := s.probe(ctx, sys); st == stateOK {
		sys.Kind = kindFromOS(i.OS)
		s.say("WARNING: using %s because engine setup is off (--no-engine-setup / %s) and the clux Docker engine is stopped; workspaces created in the clux engine's VM are not visible on it until `clux engine start`", sys.Kind.Label(), EnvDisable)
		return sys, nil
	}
	return e, &HintError{Msg: fmt.Sprintf("no Docker engine is running and engine setup is off (--no-engine-setup / %s): start Docker yourself, or the clux engine with `clux engine start`", EnvDisable)}
}

// managedEndpointOrNone is the managed endpoint of the best install, or of
// the pinned one when the binaries are gone (the VM is still there).
func (s *Setup) managedEndpointOrNone() Endpoint {
	key, ok := s.installedKey()
	if !ok {
		key = s.key
	}
	return s.managedEndpoint(key)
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

// ensureMac: no managed engine yet (see managedChosen).
func (s *Setup) ensureMac(ctx context.Context, sys Endpoint) (Endpoint, error) {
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

// ensureManaged keeps using the managed engine: running, it is used as is;
// stopped, it is started (even when another engine answers).
func (s *Setup) ensureManaged(ctx context.Context) (Endpoint, error) {
	key, ok := s.installedKey()
	if ok {
		if _, st, _ := s.probe(ctx, s.managedEndpoint(key)); st == stateOK {
			return s.managedEndpoint(key), nil
		}
	}
	if (!ok || key != s.key) && s.interactive {
		// Binaries missing (the VM is kept) or a newer pinned set: install
		// it next to the old one.
		if nk, err := s.installManaged(ctx); err == nil {
			key, ok = nk, true
		} else if ok {
			s.say("Could not update the clux Docker engine (%v); starting the installed one", err)
		} else {
			return s.managedEndpoint(s.key), err
		}
	}
	if !ok {
		return s.managedEndpoint(s.key), &HintError{Msg: NeedTerminal}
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

const resetHint = "`clux engine reset` deletes and recreates the VM (workspace volumes inside it are lost)"

// lockVM serializes everything that starts, creates or deletes the managed
// VM across clux processes (`clux host start`, the service, `clux engine
// start|reset`): a second one waits instead of, say, deleting the VM the
// first is still creating. Wait is bounded by colimaLimit (a first start).
func (s *Setup) lockVM(ctx context.Context) (func(), error) {
	if err := os.MkdirAll(s.root, 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(s.root, ".lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	deadline := s.now().Add(colimaLimit)
	said := false
	for {
		busy, err := tryFlock(f)
		if err != nil {
			f.Close()
			return nil, fmt.Errorf("locking %s: %w", f.Name(), err)
		}
		if !busy {
			return func() { f.Close() }, nil // closing releases the lock
		}
		if !said {
			s.say("Another clux is starting the clux Docker engine; waiting for it...")
			said = true
		}
		if !s.now().Before(deadline) || !s.sleep(ctx, pollEvery) {
			f.Close()
			if ctx.Err() != nil {
				return nil, fmt.Errorf("stopped waiting for another clux to finish with the clux Docker engine: %w", ctx.Err())
			}
			return nil, errors.New("another clux has been starting the clux Docker engine for too long; try again later")
		}
	}
}

func (s *Setup) startManaged(ctx context.Context, key string) (Endpoint, error) {
	e := s.managedEndpoint(key)
	for _, d := range []string{s.vmHome(), s.dockerCfg()} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return e, err
		}
	}
	unlock, err := s.lockVM(ctx)
	if err != nil {
		return e, err
	}
	defer unlock()
	// Whoever held the lock may have started it meanwhile.
	if i, st, _ := s.probe(ctx, e); st == stateOK {
		s.markReady(key)
		return e, s.useStarted(ctx, key, e, i)
	}
	err = s.colimaStart(ctx, key)
	if err != nil && !s.exists(s.vmReady()) && s.exists(s.colimaYAML()) && s.halfBuilt(ctx, key) {
		// Never fully started, and Lima says it is not a usable VM: an
		// interrupted create. It holds no workspaces: recreate it.
		s.say("The clux Docker engine's VM was never fully set up (an earlier first start was interrupted); recreating it...")
		if derr := s.stream(ctx, s.colimaCmd(key, "delete", "--profile", profile, "--force")); derr != nil {
			return e, fmt.Errorf("removing the half-built clux Docker engine VM: %w", derr)
		}
		err = s.colimaStart(ctx, key)
	}
	if err != nil {
		if inst, ierr := s.limaInstance(ctx, key); ierr == nil && inst.Status == "Broken" {
			return e, fmt.Errorf("starting the clux Docker engine: %w; its VM is broken (%s), %s", err, strings.Join(inst.Errors, "; "), resetHint)
		}
		return e, fmt.Errorf("starting the clux Docker engine (colima): %w; if this keeps happening, %s", err, resetHint)
	}
	if err := s.verifyNoMounts(ctx, key); err != nil {
		_ = s.stream(ctx, s.colimaCmd(key, "stop", "--profile", profile))
		return e, err
	}
	// colima start succeeded with a safe VM: it is a real VM from now on
	// (written before waiting for Docker, so a slow first boot is never
	// mistaken for a half-built VM later).
	s.markReady(key)
	i, st, err := s.waitReady(ctx, e, managedWait)
	if st != stateOK {
		return e, fmt.Errorf("the clux Docker engine started but Docker does not answer: %v; if this keeps happening, %s", err, resetHint)
	}
	return e, s.useStarted(ctx, key, e, i)
}

func (s *Setup) useStarted(ctx context.Context, key string, e Endpoint, i info) error {
	s.say("Docker engine ready: %s (%s)", KindManaged.Label(), i)
	if key == s.key {
		s.pruneOld()
	}
	return nil
}

// markReady records that the VM started at least once (see vmReady).
func (s *Setup) markReady(key string) {
	if !s.exists(s.vmReady()) {
		if err := os.WriteFile(s.vmReady(), []byte(key+"\n"), 0o600); err != nil {
			s.say("could not write %s: %v", s.vmReady(), err)
		}
	}
}

// halfBuilt: Lima has no usable instance (none, or never initialized, or
// broken). A stopped instance may hold data: never treated as half-built.
func (s *Setup) halfBuilt(ctx context.Context, key string) bool {
	inst, err := s.limaInstance(ctx, key)
	switch {
	case errors.Is(err, errNoInstance):
	case err != nil:
		return false
	case inst.Status != "" && inst.Status != "Uninitialized" && inst.Status != "Broken" && inst.Status != "Installing":
		return false
	}
	// And it holds (almost) nothing: workspace data lives in the instance's
	// writable disk and Colima's data disk (Lima's _disks). The read-only
	// base image is not counted. When in doubt, the caller points at
	// `clux engine reset` instead.
	lima := filepath.Join(s.vmHome(), "_lima")
	used := s.allocated(filepath.Join(lima, limaInstance, "diffdisk")) + s.allocated(filepath.Join(lima, "_disks"))
	return used < halfBuiltMaxBytes
}

// halfBuiltMaxBytes: a VM whose disks hold more than this may hold
// workspaces and is never deleted automatically.
const halfBuiltMaxBytes = 500 << 20

// allocated is the space really used by a file or a directory tree
// (sparse disks count only what is written).
func (s *Setup) allocated(path string) int64 {
	if s.diskUsed != nil {
		return s.diskUsed(path)
	}
	var total int64
	_ = filepath.WalkDir(path, func(_ string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if fi, err := d.Info(); err == nil {
				total += allocatedBytes(fi)
			}
		}
		return nil
	})
	return total
}

// colimaStart runs `colima start`, with the creation flags when there is
// no VM yet.
func (s *Setup) colimaStart(ctx context.Context, key string) error {
	args := []string{"start", "--profile", profile, "--activate=false"}
	if !s.exists(s.colimaYAML()) {
		memMB, _ := s.memMB()
		cpus, mem := vmSize(s.numCPU, memMB)
		args = append(args,
			"--runtime", "docker",
			"--vm-type", "vz",
			"--mount-type", "virtiofs",
			// No host directory in the VM: workspaces use named volumes only,
			// and their containers are privileged. Colima turns "none" into
			// a nil mount list, saved as `mounts: null` (an empty list would
			// mean "mount the home directory"); verifyNoMounts checks it.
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
	return s.stream(cctx, s.colimaCmd(key, args...))
}

// limaInst is the part of `limactl list --json` clux reads.
type limaInst struct {
	Name   string   `json:"name"`
	Status string   `json:"status"`
	Errors []string `json:"errors"`
	Config *struct {
		Mounts []struct {
			Location string `json:"location"`
		} `json:"mounts"`
	} `json:"config"`
}

const limaInstance = "colima-" + profile

// limaInstance asks the managed limactl about the VM.
func (s *Setup) limaInstance(ctx context.Context, key string) (limaInst, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := s.run(ctx, cmdSpec{name: s.limactl(key), args: []string{"list", "--json", limaInstance}, env: s.colimaEnv(key)})
	if err != nil {
		// Lima 2.3.0 for an unknown name: `No instance matching colima-clux
		// found.` and "unmatched instances", exit 1 (cmd/limactl/list.go).
		if low := strings.ToLower(string(out)); strings.Contains(low, "no instance") || strings.Contains(low, "unmatched instances") {
			return limaInst{}, errNoInstance
		}
		return limaInst{}, fmt.Errorf("limactl list: %v %s", err, strings.TrimSpace(string(out)))
	}
	for _, line := range strings.Split(string(out), "\n") {
		var inst limaInst
		if json.Unmarshal([]byte(strings.TrimSpace(line)), &inst) == nil && inst.Name == limaInstance {
			return inst, nil
		}
	}
	return limaInst{}, errNoInstance
}

var errNoInstance = errors.New("limactl list: no instance " + limaInstance)

// verifyNoMounts fails closed: a VM whose mounts cannot be read, or that
// mounts any host directory, is not used (its containers are privileged).
func (s *Setup) verifyNoMounts(ctx context.Context, key string) error {
	inst, err := s.limaInstance(ctx, key)
	if err != nil {
		return fmt.Errorf("could not check the clux Docker engine VM's mounts, so it is not used: %w", err)
	}
	if inst.Config == nil {
		return errors.New("could not check the clux Docker engine VM's mounts (no config in limactl's answer), so it is not used")
	}
	if len(inst.Config.Mounts) > 0 {
		var locs []string
		for _, m := range inst.Config.Mounts {
			locs = append(locs, m.Location)
		}
		return fmt.Errorf("the clux Docker engine VM shares host directories (%s) with its privileged containers; it was stopped and is not used. %s", strings.Join(locs, ", "), resetHint)
	}
	return nil
}

// Stop stops the managed engine's VM (containers stop with it).
func (s *Setup) Stop(ctx context.Context) error {
	key, ok := s.installedKey()
	if !ok || s.goos != "darwin" {
		return errors.New("the clux-managed Docker engine is not installed (clux only stops the engine it manages)")
	}
	return s.stream(ctx, s.colimaCmd(key, "stop", "--profile", profile))
}

// Reset deletes the managed engine's VM after the user confirms; the next
// start creates a fresh one. Terminal only.
func (s *Setup) Reset(ctx context.Context) error {
	key, ok := s.installedKey()
	if !ok || s.goos != "darwin" {
		return errors.New("the clux-managed Docker engine is not installed (clux only resets the engine it manages)")
	}
	if !s.interactive {
		return errors.New("`clux engine reset` asks for confirmation: run it in a terminal")
	}
	fmt.Fprintln(s.out, "This deletes the clux Docker engine's VM with everything in it: the containers and the volumes of every workspace on this computer (their files are lost). The next `clux host start` creates a fresh VM.")
	if !s.confirm(ctx, "Delete the VM?", false) {
		return errors.New("not deleted")
	}
	unlock, err := s.lockVM(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.stream(ctx, s.colimaCmd(key, "delete", "--profile", profile, "--force")); err != nil {
		return fmt.Errorf("deleting the VM: %w", err)
	}
	_ = os.Remove(s.vmReady())
	s.say("Deleted the clux Docker engine's VM; `clux engine start` (or `clux host start`) creates a new one")
	return nil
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
