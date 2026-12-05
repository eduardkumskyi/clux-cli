package engine

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeSys stands in for the machine. It knows which engine is up
// ("system" = the docker on PATH, "managed" = the clux VM), so tests
// assert which engine was chosen, not only that something answered.
type fakeSys struct {
	t     *testing.T
	mu    sync.Mutex // Keeper tests use the fake from two goroutines
	calls []string
	logs  []string
	out   strings.Builder

	up         map[string]bool
	osName     string
	permDenied bool              // the system daemon refuses this user
	upAfter    map[string]string // command substring -> engine it brings up
	failCmd    map[string]error
	failOnce   map[string]error // like failCmd, for the first match only
	files      map[string]bool
	onPath     map[string]string
	env        map[string]string
	snap       bool
	limaJSON   string // limactl list --json answer
	limaErr    error
	group      groupInfo
	downloads  map[string][]byte
	probeCost  time.Duration // fake time one probe takes
	clock      time.Time
	reexecArgv []string
	reexecEnv  []string
}

var errReexeced = errors.New("re-executed")

const noMountsJSON = `{"name":"colima-clux","status":"Running","config":{"cpus":5}}`

func newFake(t *testing.T, goos string) (*Setup, *fakeSys) {
	t.Helper()
	if runtime.GOOS == "windows" && goos != "windows" {
		// The macOS engine and the Linux install never run on Windows
		// (TestWindowsNeverReachesMacOrLinuxPaths); their fakes use Unix
		// paths, file modes and flock.
		t.Skip("macOS/Linux engine behavior; never runs on Windows")
	}
	f := &fakeSys{
		t: t, up: map[string]bool{}, osName: "Ubuntu 24.04 LTS", upAfter: map[string]string{},
		failCmd: map[string]error{}, failOnce: map[string]error{}, files: map[string]bool{}, onPath: map[string]string{},
		env: map[string]string{}, downloads: map[string][]byte{}, limaJSON: noMountsJSON,
		group: groupInfo{user: "alice", primary: "alice"}, clock: time.Unix(1_700_000_000, 0),
	}
	s := &Setup{
		goos: goos, arch: "arm64", euid: 1000, interactive: true,
		root: t.TempDir(), key: installKey, assets: pinnedAssets,
		out: &f.out, in: bufio.NewReader(strings.NewReader("")), home: "/Users/u", numCPU: 10,
		memMB: func() (int64, error) { return 16384, nil },
		logf:  func(format string, a ...any) { f.logs = append(f.logs, fmt.Sprintf(format, a...)) },
		args:  []string{"host", "start"},
	}
	s.run = func(ctx context.Context, c cmdSpec) ([]byte, error) { return f.exec(s, c) }
	s.stream = func(ctx context.Context, c cmdSpec) error { _, err := f.exec(s, c); return err }
	s.lookPath = func(name string) (string, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if p, ok := f.onPath[name]; ok {
			return p, nil
		}
		return "", errors.New("not found")
	}
	s.exists = func(p string) bool {
		f.mu.Lock()
		known := f.files[p]
		f.mu.Unlock()
		if known {
			return true
		}
		if !strings.HasPrefix(p, s.root) { // never this machine's real apps
			return false
		}
		_, err := os.Stat(p)
		return err == nil
	}
	s.getenv = func(k string) string { return f.env[k] }
	s.now = func() time.Time { f.mu.Lock(); defer f.mu.Unlock(); return f.clock }
	s.sleep = func(_ context.Context, d time.Duration) bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.clock = f.clock.Add(d)
		return true
	}
	s.download = func(ctx context.Context, url string, w io.Writer) error {
		f.calls = append(f.calls, "GET "+url)
		b, ok := f.downloads[url]
		if !ok {
			return fmt.Errorf("unexpected download %s", url)
		}
		_, err := w.Write(b)
		return err
	}
	s.group = func(string) (groupInfo, error) { return f.group, nil }
	s.self = func() (string, error) { return "/usr/local/bin/clux", nil }
	s.reexec = func(argv0 string, argv, env []string) error {
		f.reexecArgv, f.reexecEnv = argv, env
		return errReexeced
	}
	s.tmpDir = t.TempDir()
	return s, f
}

func answer(s *Setup, text string) {
	s.in, s.pending = bufio.NewReader(strings.NewReader(text)), nil
}

func (f *fakeSys) exec(s *Setup, c cmdSpec) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	line := c.String()
	if len(c.args) > 0 && c.args[0] == "info" {
		f.clock = f.clock.Add(f.probeCost)
		managed := false
		for _, kv := range c.env {
			if kv == "DOCKER_HOST=unix://"+s.socket() {
				managed = true
			}
		}
		if managed {
			f.calls = append(f.calls, "probe managed")
			if f.up["managed"] {
				return []byte("Ubuntu 24.04|29.1.0|5|8589934592\n"), nil
			}
			return []byte("Cannot connect to the Docker daemon"), errors.New("exit status 1")
		}
		f.calls = append(f.calls, "probe system")
		if f.up["system"] && f.permDenied {
			return []byte("permission denied while trying to connect to the Docker daemon socket"), errors.New("exit status 1")
		}
		if f.up["system"] {
			return []byte(f.osName + "|29.1.0|8|8589934592\nWARNING: No swap limit support\n"), nil
		}
		return []byte("Cannot connect to the Docker daemon at unix:///var/run/docker.sock"), errors.New("exit status 1")
	}
	f.calls = append(f.calls, line)
	for sub, err := range f.failOnce {
		if strings.Contains(line, sub) {
			delete(f.failOnce, sub)
			return []byte("boom"), err
		}
	}
	for sub, err := range f.failCmd {
		if strings.Contains(line, sub) {
			return []byte("boom"), err
		}
	}
	for sub, eng := range f.upAfter {
		if strings.Contains(line, sub) {
			f.up[eng] = true
		}
	}
	switch {
	case strings.Contains(line, "limactl list --json"):
		return []byte(f.limaJSON), f.limaErr
	case strings.Contains(line, "colima delete"):
		_ = os.Remove(s.colimaYAML())
		delete(f.files, s.colimaYAML())
		f.limaJSON, f.limaErr = noMountsJSON, nil // the new VM is a clean one
	case strings.Contains(line, "colima start"):
		// colima writes its config on the first start.
		_ = os.MkdirAll(filepath.Dir(s.colimaYAML()), 0o755)
		_ = os.WriteFile(s.colimaYAML(), []byte("mounts: null\n"), 0o644)
	case strings.Contains(line, "usermod"):
		f.group.inDB = true
	case strings.HasPrefix(line, "snap list docker"):
		if !f.snap {
			return []byte("error: no matching snaps installed"), errors.New("exit status 1")
		}
	case strings.HasPrefix(line, "sw_vers"):
		return []byte("15.6\n"), nil
	}
	return nil, nil
}

func (f *fakeSys) has(sub string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if strings.Contains(c, sub) {
			return true
		}
	}
	return false
}

func (f *fakeSys) count(sub string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if strings.Contains(c, sub) {
			n++
		}
	}
	return n
}

func (f *fakeSys) logged(sub string) bool {
	for _, l := range f.logs {
		if strings.Contains(l, sub) {
			return true
		}
	}
	return false
}

// installManagedFiles makes a finished managed install for key.
func installManagedFiles(t *testing.T, s *Setup, key string) {
	t.Helper()
	dir := filepath.Join(s.root, key)
	if err := os.MkdirAll(filepath.Join(dir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, readyFile), []byte(key), 0o644); err != nil {
		t.Fatal(err)
	}
}

// existingVM makes a VM whose first start finished.
func existingVM(t *testing.T, s *Setup) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(s.colimaYAML()), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{s.colimaYAML(), s.vmReady()} {
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func isHint(err error, sub string) bool {
	var h *HintError
	return errors.As(err, &h) && strings.Contains(h.Msg, sub)
}

func managedDocker(s *Setup, key string) string { return filepath.Join(s.root, key, "bin", "docker") }

// ---- choosing the engine ----

func TestAlreadyRunningDoesNothing(t *testing.T) {
	for _, goos := range []string{"darwin", "linux", "windows"} {
		s, f := newFake(t, goos)
		f.up["system"] = true
		f.onPath["docker"] = "/usr/bin/docker"
		e, err := s.Ensure(context.Background())
		if err != nil || e.Docker != "/usr/bin/docker" || e.Kind != KindDocker || len(e.Env) != 0 {
			t.Fatalf("%s: e=%+v err=%v", goos, e, err)
		}
		for _, c := range f.calls {
			if !strings.HasPrefix(c, "probe ") {
				t.Fatalf("%s: ran %q although Docker works", goos, c)
			}
		}
	}
}

func TestKindFromDockerInfo(t *testing.T) {
	s, f := newFake(t, "darwin")
	f.up["system"], f.osName = true, "Docker Desktop"
	if e, _ := s.Ensure(context.Background()); e.Kind != KindDesktop {
		t.Fatalf("kind = %q", e.Kind)
	}
	f.osName = "OrbStack"
	if e, _ := s.Ensure(context.Background()); e.Kind != KindOrbStack {
		t.Fatalf("kind = %q", e.Kind)
	}
}

func TestManagedRunningWinsOverSystem(t *testing.T) {
	s, f := newFake(t, "darwin")
	installManagedFiles(t, s, installKey)
	existingVM(t, s)
	f.up["managed"], f.up["system"] = true, true
	e, err := s.Ensure(context.Background())
	if err != nil || e.Kind != KindManaged || e.Docker != managedDocker(s, installKey) {
		t.Fatalf("e=%+v err=%v", e, err)
	}
	if !e.HasDockerHost() || !strings.Contains(strings.Join(e.Env, " "), "DOCKER_HOST=unix://"+filepath.Join(s.root, "vm", "clux", "docker.sock")) {
		t.Fatalf("env = %v", e.Env)
	}
	if f.has("colima") {
		t.Fatalf("started colima although it runs: %q", f.calls)
	}
}

// The engine choice is sticky: a stopped managed VM is started even when
// another engine answers, because the workspace volumes live in the VM.
func TestManagedStoppedSystemUpStaysManaged(t *testing.T) {
	for _, interactive := range []bool{true, false} {
		s, f := newFake(t, "darwin")
		s.interactive = interactive
		installManagedFiles(t, s, installKey)
		existingVM(t, s)
		f.up["system"], f.osName = true, "Docker Desktop"
		if st := s.Detect(context.Background()); st.Kind != KindManaged || st.Running {
			t.Fatalf("Detect = %+v, want the stopped managed engine", st)
		}
		f.upAfter["colima start"] = "managed"
		e, err := s.Ensure(context.Background())
		if err != nil || e.Kind != KindManaged || e.Docker != managedDocker(s, installKey) || !f.up["managed"] {
			t.Fatalf("interactive=%v: e=%+v err=%v calls=%q", interactive, e, err, f.calls)
		}
		if f.has("probe system") {
			t.Fatalf("looked at the system engine: %q", f.calls)
		}
	}
}

func TestManagedVMWithoutBinariesStaysManaged(t *testing.T) {
	s, f := newFake(t, "darwin")
	s.interactive = false
	existingVM(t, s)
	f.up["system"] = true
	e, err := s.Ensure(context.Background())
	if e.Kind != KindManaged || !isHint(err, "in a terminal once") {
		t.Fatalf("e=%+v err=%v", e, err)
	}
	if st := s.Detect(context.Background()); st.Kind != KindManaged || !strings.Contains(st.Detail, "binaries missing") {
		t.Fatalf("Detect = %+v", st)
	}
}

func TestMacStartsStoppedManagedEngine(t *testing.T) {
	s, f := newFake(t, "darwin")
	installManagedFiles(t, s, installKey)
	existingVM(t, s)
	f.files["/Applications/Docker.app"] = true
	f.upAfter["colima start"] = "managed"
	e, err := s.Ensure(context.Background())
	if err != nil || e.Kind != KindManaged {
		t.Fatalf("e=%+v err=%v", e, err)
	}
	if f.has("open -a Docker") || f.has("delete") {
		t.Fatalf("calls = %q", f.calls)
	}
	want := filepath.Join(s.root, installKey, "bin", "colima") + " start --profile clux --activate=false"
	if !f.has(want) || f.has("--vm-type") {
		t.Fatalf("calls = %q, want plain %q", f.calls, want)
	}
}

func TestMacFirstStartFlagsEnvAndMarker(t *testing.T) {
	s, f := newFake(t, "darwin")
	installManagedFiles(t, s, installKey)
	f.upAfter["colima start"] = "managed"
	var env []string
	inner := s.stream
	s.stream = func(ctx context.Context, c cmdSpec) error {
		if strings.Contains(c.String(), "colima start") {
			env = c.env
		}
		return inner(ctx, c)
	}
	if _, err := s.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !f.has("start --profile clux --activate=false --runtime docker --vm-type vz --mount-type virtiofs --mount none --cpus 5 --memory 8 --disk 100") {
		t.Fatalf("calls = %q", f.calls)
	}
	joined := strings.Join(env, "\n")
	for _, want := range []string{
		"PATH=" + filepath.Join(s.root, installKey, "lima", "bin") + ":" + filepath.Join(s.root, installKey, "bin"),
		"COLIMA_HOME=" + filepath.Join(s.root, "vm"),
		"LIMA_HOME=" + filepath.Join(s.root, "vm", "_lima"),
		"DOCKER_CONFIG=" + filepath.Join(s.root, "docker-config"),
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("colima env lacks %q:\n%s", want, joined)
		}
	}
	if !f.has(filepath.Join(s.root, installKey, "lima", "bin", "limactl") + " list --json colima-clux") {
		t.Fatalf("mounts not verified: %q", f.calls)
	}
	if _, err := os.Stat(s.vmReady()); err != nil {
		t.Fatal("first start must leave the ready marker:", err)
	}
	if !f.logged("first time") || !f.logged("minutes") {
		t.Fatalf("no first-start progress line: %q", f.logs)
	}
}

func TestVMWithMountsIsStoppedAndRefused(t *testing.T) {
	s, f := newFake(t, "darwin")
	installManagedFiles(t, s, installKey)
	f.upAfter["colima start"] = "managed"
	f.limaJSON = "{\"name\":\"colima-clux\",\"status\":\"Running\",\"config\":{\"mounts\":[{\"location\":\"~\",\"writable\":true}]}}\n"
	_, err := s.Ensure(context.Background())
	if err == nil || !strings.Contains(err.Error(), "shares host directories (~)") {
		t.Fatalf("err = %v", err)
	}
	if !f.has("colima stop --profile clux") {
		t.Fatalf("VM not stopped: %q", f.calls)
	}
	if _, err := os.Stat(s.vmReady()); err == nil {
		t.Fatal("a refused VM must not be marked ready (the next start recreates it)")
	}
}

func TestMountCheckFailsClosed(t *testing.T) {
	for name, mod := range map[string]func(f *fakeSys){
		"limactl fails": func(f *fakeSys) { f.limaErr = errors.New("exit status 1") },
		"no config":     func(f *fakeSys) { f.limaJSON = `{"name":"colima-clux","status":"Running"}` },
		"no instance":   func(f *fakeSys) { f.limaJSON = `{"name":"other","status":"Running","config":{}}` },
	} {
		s, f := newFake(t, "darwin")
		installManagedFiles(t, s, installKey)
		f.upAfter["colima start"] = "managed"
		mod(f)
		if _, err := s.Ensure(context.Background()); err == nil || !strings.Contains(err.Error(), "not used") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

// A VM that never started (no marker), fails to start, and that Lima does
// not consider a usable instance is an interrupted create: recreated.
func TestHalfBuiltVMIsRecreated(t *testing.T) {
	for _, status := range []string{"Uninitialized", "Broken", ""} {
		s, f := newFake(t, "darwin")
		installManagedFiles(t, s, installKey)
		existingVM(t, s)
		_ = os.Remove(s.vmReady())
		f.failOnce["colima start"] = errors.New("exit status 1")
		f.upAfter["colima start"] = "managed"
		f.limaJSON = `{"name":"colima-clux","status":"` + status + `","config":{}}`
		if _, err := s.Ensure(context.Background()); err != nil {
			t.Fatalf("%q: %v", status, err)
		}
		del := filepath.Join(s.root, installKey, "bin", "colima") + " delete --profile clux --force"
		if !f.has(del) || !f.has("--vm-type vz") || !f.logged("recreating") {
			t.Fatalf("%q: calls = %q", status, f.calls)
		}
		if _, err := os.Stat(s.vmReady()); err != nil {
			t.Fatal(err)
		}
	}
}

// Without a marker but starting fine (a slow first boot that timed out
// before, or a VM from a CLI that wrote no marker): kept, marked.
func TestUnmarkedVMThatStartsIsKept(t *testing.T) {
	s, f := newFake(t, "darwin")
	installManagedFiles(t, s, installKey)
	existingVM(t, s)
	_ = os.Remove(s.vmReady())
	f.upAfter["colima start"] = "managed"
	if _, err := s.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.has("delete") || f.has("--vm-type") {
		t.Fatalf("calls = %q", f.calls)
	}
	if _, err := os.Stat(s.vmReady()); err != nil {
		t.Fatal("marker not written:", err)
	}
}

// A stopped Lima instance may hold workspace data: a failing start never
// deletes it, it points at reset.
func TestUnmarkedStoppedVMIsNeverDeleted(t *testing.T) {
	s, f := newFake(t, "darwin")
	installManagedFiles(t, s, installKey)
	existingVM(t, s)
	_ = os.Remove(s.vmReady())
	f.failCmd["colima start"] = errors.New("exit status 1")
	f.limaJSON = `{"name":"colima-clux","status":"Stopped","config":{}}`
	_, err := s.Ensure(context.Background())
	if err == nil || !strings.Contains(err.Error(), "clux engine reset") || f.has("delete") {
		t.Fatalf("err=%v calls=%q", err, f.calls)
	}
}

// The marker is written as soon as colima start succeeded with a safe VM,
// before waiting for Docker: a slow first boot is not a half-built VM.
func TestMarkerWrittenBeforeDockerAnswers(t *testing.T) {
	s, _ := newFake(t, "darwin")
	installManagedFiles(t, s, installKey)
	_, err := s.Ensure(context.Background()) // Docker never answers
	if err == nil || !strings.Contains(err.Error(), "does not answer") {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(s.vmReady()); err != nil {
		t.Fatal("marker missing after a successful colima start:", err)
	}
}

// Another clux holds the engine lock: wait, and use the VM it started
// instead of starting (or deleting) it again.
func TestVMLockWaitsForOtherProcess(t *testing.T) {
	s, f := newFake(t, "darwin")
	installManagedFiles(t, s, installKey)
	existingVM(t, s)
	other, err := os.OpenFile(filepath.Join(s.root, ".lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if busy, err := tryFlock(other); busy || err != nil {
		t.Fatalf("lock: %v %v", busy, err)
	}
	waits := 0
	s.sleep = func(_ context.Context, d time.Duration) bool {
		f.clock = f.clock.Add(d)
		if waits++; waits == 3 { // the other clux finishes its start
			f.up["managed"] = true
			other.Close()
		}
		return true
	}
	e, err := s.startManaged(context.Background(), installKey)
	if err != nil || e.Kind != KindManaged || f.has("colima") || !f.logged("Another clux") {
		t.Fatalf("e=%+v err=%v calls=%q", e, err, f.calls)
	}
}

func TestVMLockGivesUp(t *testing.T) {
	s, f := newFake(t, "darwin")
	installManagedFiles(t, s, installKey)
	existingVM(t, s)
	other, err := os.OpenFile(filepath.Join(s.root, ".lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if busy, err := tryFlock(other); busy || err != nil {
		t.Fatalf("lock: %v %v", busy, err)
	}
	if _, err := s.startManaged(context.Background(), installKey); err == nil || !strings.Contains(err.Error(), "too long") || f.has("colima") {
		t.Fatalf("err=%v calls=%q", err, f.calls)
	}
	answer(s, "y\n")
	if err := s.Reset(context.Background()); err == nil || f.has("delete") {
		t.Fatalf("reset ran under another process's lock: err=%v calls=%q", err, f.calls)
	}
}

// Ctrl+C at a question: no answer is waited for.
func TestConfirmIsCancellable(t *testing.T) {
	s, _ := newFake(t, "windows") // questions are OS-independent
	r, w := io.Pipe()
	defer w.Close()
	s.in, s.pending = r, nil
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan bool)
	go func() { done <- s.confirm(ctx, "Delete?", true) }()
	cancel()
	select {
	case yes := <-done:
		if yes {
			t.Fatal("cancelled question answered yes")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("confirm ignored the cancellation")
	}
	// The reader stays usable for a later question.
	go func() { _, _ = io.WriteString(w, "y\n") }()
	if !s.confirm(context.Background(), "Again?", false) {
		t.Fatal("later answer lost")
	}
}

func TestBrokenVMPointsAtReset(t *testing.T) {
	s, f := newFake(t, "darwin")
	installManagedFiles(t, s, installKey)
	existingVM(t, s)
	f.failCmd["colima start"] = errors.New("exit status 1")
	f.limaJSON = `{"name":"colima-clux","status":"Broken","errors":["disk missing"]}`
	_, err := s.Ensure(context.Background())
	if err == nil || !strings.Contains(err.Error(), "clux engine reset") || !strings.Contains(err.Error(), "disk missing") {
		t.Fatalf("err = %v", err)
	}
	if f.has("delete") {
		t.Fatal("a VM that finished its first start may hold workspaces: never deleted automatically")
	}
}

func TestReset(t *testing.T) {
	s, f := newFake(t, "darwin")
	installManagedFiles(t, s, installKey)
	existingVM(t, s)
	answer(s, "\n") // default is no
	if err := s.Reset(context.Background()); err == nil || f.has("delete") {
		t.Fatalf("default answer deleted: err=%v", err)
	}
	if !strings.Contains(f.out.String(), "volumes of every workspace") || !strings.Contains(f.out.String(), "[y/N]") {
		t.Fatalf("no warning: %q", f.out.String())
	}
	answer(s, "y\n")
	if err := s.Reset(context.Background()); err != nil || !f.has("colima delete --profile clux --force") {
		t.Fatalf("err=%v calls=%q", err, f.calls)
	}
	if _, err := os.Stat(s.vmReady()); err == nil {
		t.Fatal("marker kept")
	}
	s.interactive = false
	if err := s.Reset(context.Background()); err == nil || !strings.Contains(err.Error(), "terminal") {
		t.Fatalf("non-interactive: %v", err)
	}
}

func TestVMSize(t *testing.T) {
	cases := []struct {
		cpu         int
		mem         int64
		wCPU, wMemG int
	}{
		{10, 16384, 5, 8},
		{2, 4096, 2, 2},
		{1, 2048, 1, 2},
		{32, 131072, 8, 16},
	}
	for _, c := range cases {
		if cpu, mem := vmSize(c.cpu, c.mem); cpu != c.wCPU || mem != c.wMemG {
			t.Errorf("vmSize(%d, %d) = %d, %d; want %d, %d", c.cpu, c.mem, cpu, mem, c.wCPU, c.wMemG)
		}
	}
}

func TestMacOpensDockerDesktop(t *testing.T) {
	s, f := newFake(t, "darwin")
	f.files["/Applications/Docker.app"] = true
	f.upAfter["open -a Docker"] = "system"
	e, err := s.Ensure(context.Background())
	if err != nil || e.Kind != KindDesktop || !f.up["system"] || f.up["managed"] {
		t.Fatalf("e=%+v err=%v", e, err)
	}
	if e.Docker != "/Applications/Docker.app/Contents/Resources/bin/docker" {
		t.Fatalf("docker = %q (no docker on PATH: the app's own CLI)", e.Docker)
	}
	if f.has("GET ") {
		t.Fatal("downloaded although Docker Desktop is installed")
	}
}

func TestMacOpensOrbStack(t *testing.T) {
	s, f := newFake(t, "darwin")
	f.files["/Applications/OrbStack.app"] = true
	f.onPath["orb"] = "/usr/local/bin/orb"
	f.upAfter["orb start"] = "system"
	e, err := s.Ensure(context.Background())
	if err != nil || e.Kind != KindOrbStack || !f.has("/usr/local/bin/orb start") {
		t.Fatalf("e=%+v err=%v calls=%q", e, err, f.calls)
	}
}

func TestMacDesktopNeverReadyGivesHint(t *testing.T) {
	s, f := newFake(t, "darwin")
	f.files["/Applications/Docker.app"] = true
	_, err := s.Ensure(context.Background())
	if err == nil || !strings.Contains(err.Error(), "did not become ready") || !strings.Contains(err.Error(), "clux host start") {
		t.Fatalf("err = %v", err)
	}
	if n := f.count("probe system"); n < 30 || n > 62 {
		t.Fatalf("%d probes in a 2-minute wait at 2s", n)
	}
}

// waitReady's limit is elapsed time: slow probes end it sooner.
func TestWaitReadyCountsElapsedTime(t *testing.T) {
	s, f := newFake(t, "darwin")
	f.probeCost = 20 * time.Second
	start := f.clock
	_, st, _ := s.waitReady(context.Background(), s.systemEndpoint(), appWait)
	if st != stateDown {
		t.Fatalf("state = %d", st)
	}
	if n := f.count("probe system"); n > 6 {
		t.Fatalf("%d probes of 20s each in a 2-minute limit", n)
	}
	if took := f.clock.Sub(start); took > appWait+30*time.Second {
		t.Fatalf("waited %s for a %s limit", took, appWait)
	}
}

func TestMacNonInteractiveNothingInstalledLogsHint(t *testing.T) {
	s, f := newFake(t, "darwin")
	s.interactive = false
	_, err := s.Ensure(context.Background())
	if !isHint(err, "run `clux host start` in a terminal once to set up Docker") {
		t.Fatalf("err = %v", err)
	}
	if f.has("GET ") || f.has("colima") {
		t.Fatalf("non-interactive run installed: %q", f.calls)
	}
}

func TestOptOut(t *testing.T) {
	for _, goos := range []string{"darwin", "linux"} {
		s, f := newFake(t, goos)
		s.disabled = true
		f.files["/Applications/Docker.app"] = true
		f.files["/run/systemd/system"] = true
		f.onPath["dockerd"], f.onPath["sudo"] = "/usr/bin/dockerd", "/usr/bin/sudo"
		_, err := s.Ensure(context.Background())
		if !isHint(err, "--no-engine-setup") {
			t.Fatalf("%s: err = %v", goos, err)
		}
		for _, c := range f.calls {
			if !strings.HasPrefix(c, "probe ") {
				t.Fatalf("%s: opted out but ran %q", goos, c)
			}
		}
	}
	// A chosen managed engine is not started either.
	s, f := newFake(t, "darwin")
	s.disabled = true
	installManagedFiles(t, s, installKey)
	existingVM(t, s)
	if e, err := s.Ensure(context.Background()); e.Kind != KindManaged || !isHint(err, "clux engine start") || f.has("colima") {
		t.Fatalf("e=%+v err=%v calls=%q", e, err, f.calls)
	}
	// ...and an engine that answers is used, with a warning that the
	// managed VM's workspaces are not on it.
	f.up["system"], f.osName = true, "Docker Desktop"
	e, err := s.Ensure(context.Background())
	if err != nil || e.Kind != KindDesktop || f.has("colima") || !f.logged("not visible") {
		t.Fatalf("e=%+v err=%v calls=%q logs=%q", e, err, f.calls, f.logs)
	}
	// A running managed engine still wins.
	f.up["managed"] = true
	if e, _ := s.Ensure(context.Background()); e.Kind != KindManaged {
		t.Fatalf("e = %+v", e)
	}
}

func TestWindowsHint(t *testing.T) {
	s, _ := newFake(t, "windows")
	if _, err := s.Ensure(context.Background()); !isHint(err, "WSL 2") {
		t.Fatalf("err = %v", err)
	}
}

// On Windows the engine only probes and hints: even with leftovers of a
// managed install, Docker Desktop paths or Linux tools around, nothing of
// the macOS or Linux setup runs (no download, colima, sudo, systemctl).
func TestWindowsNeverReachesMacOrLinuxPaths(t *testing.T) {
	s, f := newFake(t, "windows")
	installManagedFiles(t, s, installKey)
	existingVM(t, s)
	f.files["/Applications/Docker.app"] = true
	f.files["/opt/docker-desktop"] = true
	f.onPath["sudo"], f.onPath["dockerd"], f.onPath["snap"], f.onPath["sg"] = "sudo", "dockerd", "snap", "sg"
	f.downloads[getDockerURL] = []byte("#!/bin/sh\n")
	answer(s, "y\ny\n")
	if e, err := s.Ensure(context.Background()); !isHint(err, "WSL 2") || e.Kind == KindManaged {
		t.Fatalf("e=%+v err=%v", e, err)
	}
	if st := s.Detect(context.Background()); st.Kind != KindNone {
		t.Fatalf("Detect = %+v", st)
	}
	if e := s.defaultEndpoint(); e.Kind == KindManaged {
		t.Fatalf("defaultEndpoint = %+v", e)
	}
	if err := s.Stop(context.Background()); err == nil {
		t.Fatal("Stop ran on Windows")
	}
	if err := s.Reset(context.Background()); err == nil {
		t.Fatal("Reset ran on Windows")
	}
	k := &Keeper{New: func() *Setup { return s }}
	_ = k.Ensure(context.Background())
	k.Shutdown(time.Second)
	for _, c := range f.calls {
		if !strings.HasPrefix(c, "probe ") {
			t.Fatalf("ran %q on Windows", c)
		}
	}
}

func TestMacTooOld(t *testing.T) {
	s, f := newFake(t, "darwin")
	inner := s.run
	s.run = func(ctx context.Context, c cmdSpec) ([]byte, error) {
		if c.name == "sw_vers" {
			return []byte("12.7.4\n"), nil
		}
		return inner(ctx, c)
	}
	_, err := s.Ensure(context.Background())
	if !isHint(err, "macOS 13") || !isHint(err, "Docker Desktop") {
		t.Fatalf("err = %v", err)
	}
	if f.has("GET ") {
		t.Fatal("downloaded on an unsupported macOS")
	}
}

func TestDetect(t *testing.T) {
	s, f := newFake(t, "darwin")
	if st := s.Detect(context.Background()); st.Kind != KindNone || st.Running {
		t.Fatalf("nothing: %+v", st)
	}
	f.up["system"], f.osName = true, "Docker Desktop"
	if st := s.Detect(context.Background()); st.Kind != KindDesktop || !st.Running || st.Line() != "Docker Desktop: running (Docker Desktop, engine 29.1.0, 8 CPUs, 8.0 GiB)" {
		t.Fatalf("desktop running: %q", st.Line())
	}
	f.up["system"] = false
	f.files["/Applications/Docker.app"] = true
	if st := s.Detect(context.Background()); st.Kind != KindDesktop || !st.Installed || st.Running {
		t.Fatalf("desktop stopped: %+v", st)
	}
	installManagedFiles(t, s, installKey)
	if st := s.Detect(context.Background()); st.Kind != KindManaged || st.Running || !strings.Contains(st.Line(), "not running") {
		t.Fatalf("managed stopped: %+v", st)
	}
	f.up["managed"] = true
	if st := s.Detect(context.Background()); st.Kind != KindManaged || !st.Running || !strings.Contains(st.Line(), "Colima") {
		t.Fatalf("managed running: %+v %s", st, st.Line())
	}
	for _, c := range f.calls {
		if !strings.HasPrefix(c, "probe ") && !strings.HasPrefix(c, "docker context") {
			t.Fatalf("Detect ran %q", c)
		}
	}
}

func TestDefaultEndpointIsStickyAndCheap(t *testing.T) {
	s, f := newFake(t, "darwin")
	f.onPath["docker"] = "/usr/local/bin/docker"
	if e := s.defaultEndpoint(); e.Docker != "/usr/local/bin/docker" || len(e.Env) != 0 {
		t.Fatalf("e = %+v", e)
	}
	installManagedFiles(t, s, installKey)
	if e := s.defaultEndpoint(); e.Kind != KindManaged {
		t.Fatalf("installed managed engine not used (socket or not): %+v", e)
	}
	if len(f.calls) != 0 {
		t.Fatalf("defaultEndpoint ran %q", f.calls)
	}
}

func TestShellEnv(t *testing.T) {
	Use(Endpoint{Kind: KindDocker, Docker: "/usr/bin/docker"})
	if env := ShellEnv(); env != nil {
		t.Fatalf("non-managed: %v", env)
	}
	docker := filepath.Join(string(filepath.Separator)+"e", "k", "bin", "docker")
	Use(Endpoint{Kind: KindManaged, Docker: docker, Env: []string{"DOCKER_HOST=unix:///e/vm/clux/docker.sock", "DOCKER_CONFIG=/e/docker-config"}})
	t.Cleanup(func() { Use(Endpoint{}) })
	env := strings.Join(ShellEnv(), "\n")
	for _, want := range []string{"DOCKER_HOST=unix:///e/vm/clux/docker.sock", "DOCKER_CONFIG=/e/docker-config", "PATH=" + filepath.Dir(docker) + string(os.PathListSeparator)} {
		if !strings.Contains(env, want) {
			t.Errorf("ShellEnv lacks %q:\n%s", want, env)
		}
	}
}

func TestLineWriter(t *testing.T) {
	var got []string
	w := LineWriter(func(f string, a ...any) { got = append(got, fmt.Sprintf(f, a...)) })
	fmt.Fprint(w, "one\ntw")
	fmt.Fprint(w, "o\r\n\nthree")
	if strings.Join(got, "|") != "  one|  two" {
		t.Fatalf("got %q", got)
	}
}

// ---- Keeper ----

func TestKeeperRepairsWithBackoff(t *testing.T) {
	s, f := newFake(t, "darwin")
	s.interactive = false
	installManagedFiles(t, s, installKey)
	existingVM(t, s)
	f.up["managed"] = true
	Use(s.managedEndpoint(installKey))
	t.Cleanup(func() { Use(Endpoint{}) })
	k := &Keeper{New: func() *Setup { return s }}

	if err := k.Ensure(context.Background()); err != nil || f.has("colima") {
		t.Fatalf("healthy: err=%v calls=%q", err, f.calls)
	}
	// The VM died; it does not come back.
	f.up["managed"] = false
	f.failCmd["colima start"] = errors.New("exit status 1")
	if err := k.Ensure(context.Background()); err == nil || f.count("colima start") != 1 {
		t.Fatalf("first repair: err=%v starts=%d", err, f.count("colima start"))
	}
	if err := k.Ensure(context.Background()); err == nil || !strings.Contains(err.Error(), "next setup attempt") || f.count("colima start") != 1 {
		t.Fatalf("within backoff: err=%v starts=%d", err, f.count("colima start"))
	}
	f.clock = f.clock.Add(keeperMinBackoff + time.Second)
	delete(f.failCmd, "colima start")
	f.upAfter["colima start"] = "managed"
	if err := k.Ensure(context.Background()); err != nil || f.count("colima start") != 2 {
		t.Fatalf("after backoff: err=%v starts=%d", err, f.count("colima start"))
	}
	if Current().Kind != KindManaged {
		t.Fatalf("current = %+v", Current())
	}
}
