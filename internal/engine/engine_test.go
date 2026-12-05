package engine

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeSys records every command and answers probes from its fields.
type fakeSys struct {
	t     *testing.T
	calls []string
	logs  []string

	systemUp   bool // `docker info` on the system docker works
	permDenied bool // ... fails with permission denied
	managedUp  bool // `docker info` on the managed socket works
	osName     string
	upAfter    map[string]bool // a command (prefix) after which the system docker is up
	failCmd    map[string]error
	files      map[string]bool
	onPath     map[string]string
	inGroupDB  bool
	inGroupNow bool
	env        map[string]string
	downloads  map[string][]byte
	reexecArgv []string
}

var errReexeced = errors.New("re-executed")

func newFake(t *testing.T, goos string) (*Setup, *fakeSys) {
	t.Helper()
	f := &fakeSys{t: t, osName: "Ubuntu 24.04 LTS", upAfter: map[string]bool{}, failCmd: map[string]error{},
		files: map[string]bool{}, onPath: map[string]string{}, env: map[string]string{}, downloads: map[string][]byte{}}
	s := &Setup{
		goos: goos, arch: "arm64", euid: 1000, interactive: true,
		root: t.TempDir(), key: installKey, assets: pinnedAssets,
		out: io.Discard, home: "/Users/u", numCPU: 10,
		memMB: func() (int64, error) { return 16384, nil },
		logf:  func(format string, a ...any) { f.logs = append(f.logs, fmt.Sprintf(format, a...)) },
		args:  []string{"host", "start"},
	}
	s.run = func(ctx context.Context, c cmdSpec) ([]byte, error) { return f.exec(s, c) }
	s.stream = func(ctx context.Context, c cmdSpec) error { _, err := f.exec(s, c); return err }
	s.lookPath = func(name string) (string, error) {
		if p, ok := f.onPath[name]; ok {
			return p, nil
		}
		return "", errors.New("not found")
	}
	s.exists = func(p string) bool {
		if f.files[p] {
			return true
		}
		if !strings.HasPrefix(p, s.root) { // never this machine's real apps
			return false
		}
		_, err := os.Stat(p)
		return err == nil
	}
	s.getenv = func(k string) string { return f.env[k] }
	s.sleep = func(context.Context, time.Duration) bool { return true }
	s.download = func(ctx context.Context, url string, w io.Writer) error {
		f.calls = append(f.calls, "GET "+url)
		b, ok := f.downloads[url]
		if !ok {
			return fmt.Errorf("unexpected download %s", url)
		}
		_, err := w.Write(b)
		return err
	}
	s.group = func(string) (bool, bool, string, error) { return f.inGroupDB, f.inGroupNow, "alice", nil }
	s.self = func() (string, error) { return "/usr/local/bin/clux", nil }
	s.reexec = func(argv0 string, argv, env []string) error {
		f.reexecArgv = argv
		return errReexeced
	}
	s.tmpDir = t.TempDir()
	return s, f
}

func (f *fakeSys) exec(s *Setup, c cmdSpec) ([]byte, error) {
	line := c.String()
	if len(c.args) > 0 && c.args[0] == "info" {
		managed := false
		for _, kv := range c.env {
			if strings.HasPrefix(kv, "DOCKER_HOST=unix://"+s.socket()) {
				managed = true
			}
		}
		if managed {
			f.calls = append(f.calls, "probe managed")
			if f.managedUp {
				return []byte("Ubuntu 24.04|29.1.0|5|8589934592\n"), nil
			}
			return []byte("Cannot connect to the Docker daemon"), errors.New("exit status 1")
		}
		f.calls = append(f.calls, "probe "+c.name)
		if f.systemUp && !f.permDenied {
			return []byte(f.osName + "|29.1.0|8|8589934592\nWARNING: No swap limit support\n"), nil
		}
		if f.permDenied {
			return []byte("permission denied while trying to connect to the Docker daemon socket"), errors.New("exit status 1")
		}
		return []byte("Cannot connect to the Docker daemon at unix:///var/run/docker.sock"), errors.New("exit status 1")
	}
	f.calls = append(f.calls, line)
	for prefix, err := range f.failCmd {
		if strings.Contains(line, prefix) {
			return []byte("boom"), err
		}
	}
	for prefix := range f.upAfter {
		if strings.Contains(line, prefix) {
			f.systemUp = true
			if strings.Contains(prefix, "colima") {
				f.managedUp = true
			}
		}
	}
	if strings.Contains(line, "usermod") {
		f.inGroupDB = true
	}
	if strings.HasPrefix(line, "sw_vers") {
		return []byte("15.6\n"), nil
	}
	return nil, nil
}

func (f *fakeSys) has(sub string) bool {
	for _, c := range f.calls {
		if strings.Contains(c, sub) {
			return true
		}
	}
	return false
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

func isHint(err error, sub string) bool {
	var h *HintError
	return errors.As(err, &h) && strings.Contains(h.Msg, sub)
}

func TestAlreadyRunningDoesNothing(t *testing.T) {
	for _, goos := range []string{"darwin", "linux", "windows"} {
		s, f := newFake(t, goos)
		f.systemUp = true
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
	f.systemUp, f.osName = true, "Docker Desktop"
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
	f.managedUp, f.systemUp = true, true
	e, err := s.Ensure(context.Background())
	if err != nil || e.Kind != KindManaged {
		t.Fatalf("e=%+v err=%v", e, err)
	}
	if e.Docker != filepath.Join(s.root, installKey, "bin", "docker") {
		t.Fatalf("docker = %s", e.Docker)
	}
	if !e.HasDockerHost() || !strings.Contains(strings.Join(e.Env, " "), "DOCKER_HOST=unix://"+filepath.Join(s.root, "vm", "clux", "docker.sock")) {
		t.Fatalf("env = %v", e.Env)
	}
}

func TestMacStartsStoppedManagedEngine(t *testing.T) {
	for _, interactive := range []bool{true, false} {
		s, f := newFake(t, "darwin")
		s.interactive = interactive
		installManagedFiles(t, s, installKey)
		f.files[s.colimaYAML()] = true // created before: plain start
		f.files["/Applications/Docker.app"] = true
		f.upAfter["colima start"] = true
		e, err := s.Ensure(context.Background())
		if err != nil || e.Kind != KindManaged {
			t.Fatalf("interactive=%v: e=%+v err=%v", interactive, e, err)
		}
		if f.has("open -a Docker") {
			t.Fatal("opened Docker Desktop although the managed engine is installed")
		}
		want := filepath.Join(s.root, installKey, "bin", "colima") + " start --profile clux --activate=false"
		if f.calls[len(f.calls)-2] != want {
			t.Fatalf("calls = %q, want %q", f.calls, want)
		}
	}
}

func TestMacFirstStartFlagsAndEnv(t *testing.T) {
	s, f := newFake(t, "darwin")
	installManagedFiles(t, s, installKey)
	f.upAfter["colima start"] = true
	var env []string
	inner := s.stream
	s.stream = func(ctx context.Context, c cmdSpec) error { env = c.env; return inner(ctx, c) }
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
	if _, err := os.Stat(filepath.Join(s.root, "vm")); err != nil {
		t.Fatal("COLIMA_HOME must exist before colima runs:", err)
	}
	if !f.logged("first time") || !f.logged("minutes") {
		t.Fatalf("no first-start progress line: %q", f.logs)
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
	f.upAfter["open -a Docker"] = true
	e, err := s.Ensure(context.Background())
	if err != nil || e.Kind != KindDesktop {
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
	f.upAfter["orb start"] = true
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
	_ = f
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
		installManagedFiles(t, s, installKey)
		f.files["/Applications/Docker.app"] = true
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
}

func TestWindowsHint(t *testing.T) {
	s, _ := newFake(t, "windows")
	if _, err := s.Ensure(context.Background()); !isHint(err, "WSL 2") {
		t.Fatalf("err = %v", err)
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

// ---- fresh install (macOS) ----

func tarGz(t *testing.T, entries []tar.Header, bodies map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, h := range entries {
		h := h
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(bodies[h.Name]))
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			if _, err := tw.Write([]byte(bodies[h.Name])); err != nil {
				t.Fatal(err)
			}
		}
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// fakeAssets serves a colima binary, a lima tarball (bin, share/lima,
// relative symlink like the real one) and a docker tgz.
func fakeAssets(t *testing.T, s *Setup, f *fakeSys) {
	t.Helper()
	colima := []byte("#!colima")
	lima := tarGz(t, []tar.Header{
		{Name: "./", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "./bin/", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "./bin/limactl", Typeflag: tar.TypeReg, Mode: 0o755},
		{Name: "./share/lima/lima-guestagent.Linux-aarch64.gz", Typeflag: tar.TypeReg, Mode: 0o644},
		{Name: "./share/lima/templates/", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "./share/doc/lima/templates", Typeflag: tar.TypeSymlink, Linkname: "../../lima/templates"},
	}, map[string]string{"./bin/limactl": "limactl", "./share/lima/lima-guestagent.Linux-aarch64.gz": "agent"})
	docker := tarGz(t, []tar.Header{
		{Name: "docker/", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "docker/docker", Typeflag: tar.TypeReg, Mode: 0o755},
	}, map[string]string{"docker/docker": "docker"})
	s.assets = map[string][]asset{"arm64": {
		{name: "Colima", url: "https://x/colima", sha256: sum(colima), kind: assetBinary, dest: "colima"},
		{name: "Lima", url: "https://x/lima.tgz", sha256: sum(lima), kind: assetLimaTar},
		{name: "Docker CLI", url: "https://x/docker.tgz", sha256: sum(docker), kind: assetDockerTgz},
	}}
	f.downloads["https://x/colima"] = colima
	f.downloads["https://x/lima.tgz"] = lima
	f.downloads["https://x/docker.tgz"] = docker
}

func TestMacFreshInstall(t *testing.T) {
	s, f := newFake(t, "darwin")
	fakeAssets(t, s, f)
	f.upAfter["colima start"] = true
	e, err := s.Ensure(context.Background())
	if err != nil || e.Kind != KindManaged {
		t.Fatalf("e=%+v err=%v calls=%q", e, err, f.calls)
	}
	dir := filepath.Join(s.root, installKey)
	for _, p := range []string{"bin/colima", "bin/docker", "lima/bin/limactl", "lima/share/lima/lima-guestagent.Linux-aarch64.gz", readyFile} {
		if _, err := os.Stat(filepath.Join(dir, p)); err != nil {
			t.Errorf("missing %s: %v", p, err)
		}
	}
	if st, err := os.Stat(filepath.Join(dir, "bin", "colima")); err != nil || st.Mode()&0o100 == 0 {
		t.Errorf("colima not executable: %v", err)
	}
	if target, err := os.Readlink(filepath.Join(dir, "lima", "share", "doc", "lima", "templates")); err != nil || target != "../../lima/templates" {
		t.Errorf("symlink: %q %v", target, err)
	}
	entries, _ := os.ReadDir(s.root)
	for _, en := range entries {
		if strings.HasPrefix(en.Name(), ".install-") {
			t.Errorf("temp dir left behind: %s", en.Name())
		}
	}
	if !f.logged("no admin password") || !f.logged("Docker engine ready") {
		t.Errorf("progress lines missing: %q", f.logs)
	}
	if f.has("sudo") {
		t.Error("the macOS engine must not need sudo")
	}
}

func TestChecksumMismatchFailsClosed(t *testing.T) {
	s, f := newFake(t, "darwin")
	fakeAssets(t, s, f)
	f.downloads["https://x/lima.tgz"] = append([]byte{}, f.downloads["https://x/lima.tgz"]...)
	f.downloads["https://x/lima.tgz"][20] ^= 0xff
	_, err := s.Ensure(context.Background())
	if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("err = %v", err)
	}
	if _, ok := s.installedKey(); ok {
		t.Fatal("a failed install must not look installed")
	}
	entries, _ := os.ReadDir(s.root)
	if len(entries) != 0 {
		t.Fatalf("left behind: %v", entries)
	}
	if f.has("colima start") {
		t.Fatal("started colima after a failed install")
	}
}

func TestExtractRefusesEscapes(t *testing.T) {
	cases := map[string][]tar.Header{
		"dotdot":         {{Name: "../evil", Typeflag: tar.TypeReg, Mode: 0o644}},
		"absolute":       {{Name: "/tmp/evil", Typeflag: tar.TypeReg, Mode: 0o644}},
		"symlink out":    {{Name: "a", Typeflag: tar.TypeSymlink, Linkname: "../../etc"}},
		"symlink abs":    {{Name: "a", Typeflag: tar.TypeSymlink, Linkname: "/etc"}},
		"through a link": {{Name: "x", Typeflag: tar.TypeSymlink, Linkname: "."}, {Name: "x/y", Typeflag: tar.TypeSymlink, Linkname: ".."}},
	}
	for name, hs := range cases {
		dir := t.TempDir()
		err := extractTarGz(bytes.NewReader(tarGz(t, hs, nil)), dir, func(n string) (string, bool) { return n, true })
		if err == nil {
			t.Errorf("%s: extracted", name)
		}
	}
}

func TestUpgradeInstallsNewKeyAndPrunesOld(t *testing.T) {
	s, f := newFake(t, "darwin")
	fakeAssets(t, s, f)
	old := "colima-0.9.0_lima-1.0.0_docker-28.0.0"
	installManagedFiles(t, s, old)
	f.files[s.colimaYAML()] = true
	f.upAfter["colima start"] = true
	e, err := s.Ensure(context.Background())
	if err != nil || e.Docker != filepath.Join(s.root, installKey, "bin", "docker") {
		t.Fatalf("e=%+v err=%v", e, err)
	}
	if _, err := os.Stat(filepath.Join(s.root, old)); !os.IsNotExist(err) {
		t.Fatalf("old install kept: %v", err)
	}
}

func TestNonInteractiveUsesOlderInstallWithoutDownload(t *testing.T) {
	s, f := newFake(t, "darwin")
	s.interactive = false
	old := "colima-0.9.0_lima-1.0.0_docker-28.0.0"
	installManagedFiles(t, s, old)
	f.files[s.colimaYAML()] = true
	f.upAfter["colima start"] = true
	e, err := s.Ensure(context.Background())
	if err != nil || e.Docker != filepath.Join(s.root, old, "bin", "docker") || f.has("GET ") {
		t.Fatalf("e=%+v err=%v calls=%q", e, err, f.calls)
	}
}

// ---- Linux ----

func TestLinuxFreshInstall(t *testing.T) {
	s, f := newFake(t, "linux")
	f.onPath["sudo"] = "/usr/bin/sudo"
	f.onPath["sg"] = "/usr/bin/sg"
	f.files["/run/systemd/system"] = true
	f.downloads[getDockerURL] = []byte("#!/bin/sh\necho install\n")
	// The script installs dockerd and the CLI and starts the daemon; this
	// user is not in the docker group yet.
	inner := s.stream
	s.stream = func(ctx context.Context, c cmdSpec) error {
		if strings.Contains(c.String(), "clux-get-docker-") {
			f.onPath["docker"], f.onPath["dockerd"] = "/usr/bin/docker", "/usr/bin/dockerd"
			f.systemUp, f.permDenied = true, true
		}
		return inner(ctx, c)
	}
	_, err := s.Ensure(context.Background())
	if !errors.Is(err, errReexeced) {
		t.Fatalf("err = %v, calls=%q", err, f.calls)
	}
	if !f.has("GET " + getDockerURL) {
		t.Fatal("did not download get.docker.com")
	}
	var scriptRun bool
	for _, c := range f.calls {
		if strings.HasPrefix(c, "/usr/bin/sudo sh ") && strings.Contains(c, "clux-get-docker-") {
			scriptRun = true
		}
	}
	if !scriptRun || !f.has("/usr/bin/sudo usermod -aG docker alice") {
		t.Fatalf("calls = %q", f.calls)
	}
	if !f.logged("official install script") || !f.logged("password") {
		t.Fatalf("no announcement: %q", f.logs)
	}
	want := []string{"/usr/bin/sg", "docker", "-c", "exec /usr/local/bin/clux host start"}
	if strings.Join(f.reexecArgv, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("argv = %q", f.reexecArgv)
	}
}

func TestLinuxStartsInstalledDocker(t *testing.T) {
	s, f := newFake(t, "linux")
	f.onPath["sudo"], f.onPath["docker"], f.onPath["dockerd"] = "/usr/bin/sudo", "/usr/bin/docker", "/usr/bin/dockerd"
	f.files["/run/systemd/system"] = true
	f.upAfter["systemctl enable --now docker"] = true
	e, err := s.Ensure(context.Background())
	if err != nil || e.Kind != KindDocker || !f.has("/usr/bin/sudo systemctl enable --now docker") {
		t.Fatalf("e=%+v err=%v calls=%q", e, err, f.calls)
	}
	if f.has("GET ") || f.has("usermod") {
		t.Fatalf("calls = %q", f.calls)
	}
}

func TestLinuxNoSystemdUsesService(t *testing.T) {
	s, f := newFake(t, "linux")
	f.onPath["sudo"], f.onPath["docker"], f.onPath["dockerd"] = "/usr/bin/sudo", "/usr/bin/docker", "/usr/bin/dockerd"
	f.upAfter["service docker start"] = true
	if _, err := s.Ensure(context.Background()); err != nil || !f.has("/usr/bin/sudo service docker start") {
		t.Fatalf("err=%v calls=%q", err, f.calls)
	}
}

func TestLinuxRootNeedsNoSudoOrGroup(t *testing.T) {
	s, f := newFake(t, "linux")
	s.euid = 0
	s.interactive = false // root may start an installed engine without a terminal
	f.onPath["docker"], f.onPath["dockerd"] = "/usr/bin/docker", "/usr/bin/dockerd"
	f.files["/run/systemd/system"] = true
	f.upAfter["systemctl enable --now docker"] = true
	if _, err := s.Ensure(context.Background()); err != nil {
		t.Fatalf("err=%v calls=%q", err, f.calls)
	}
	if f.has("sudo") || f.has("usermod") || !f.has("systemctl enable --now docker") {
		t.Fatalf("calls = %q", f.calls)
	}
}

func TestLinuxRootFreshInstallRunsScriptDirectly(t *testing.T) {
	s, f := newFake(t, "linux")
	s.euid = 0
	f.files["/run/systemd/system"] = true
	f.downloads[getDockerURL] = []byte("#!/bin/sh\n")
	inner := s.stream
	s.stream = func(ctx context.Context, c cmdSpec) error {
		if strings.Contains(c.String(), "clux-get-docker-") {
			f.onPath["docker"], f.onPath["dockerd"] = "/usr/bin/docker", "/usr/bin/dockerd"
			f.systemUp = true
		}
		return inner(ctx, c)
	}
	if _, err := s.Ensure(context.Background()); err != nil {
		t.Fatalf("err=%v calls=%q", err, f.calls)
	}
	if f.has("sudo") || f.has("usermod") || f.reexecArgv != nil {
		t.Fatalf("calls = %q", f.calls)
	}
}

func TestLinuxNonInteractiveNeverSudos(t *testing.T) {
	cases := map[string]func(f *fakeSys){
		"not installed": func(f *fakeSys) {},
		"stopped": func(f *fakeSys) {
			f.onPath["docker"], f.onPath["dockerd"] = "/usr/bin/docker", "/usr/bin/dockerd"
		},
		"not in group": func(f *fakeSys) {
			f.onPath["docker"], f.onPath["dockerd"] = "/usr/bin/docker", "/usr/bin/dockerd"
			f.systemUp, f.permDenied = true, true
		},
	}
	for name, mod := range cases {
		s, f := newFake(t, "linux")
		s.interactive = false
		f.onPath["sudo"] = "/usr/bin/sudo"
		mod(f)
		_, err := s.Ensure(context.Background())
		if !isHint(err, "in a terminal once") {
			t.Errorf("%s: err = %v", name, err)
		}
		if f.has("sudo") || f.has("GET ") {
			t.Errorf("%s: calls = %q", name, f.calls)
		}
	}
}

func TestLinuxGroupAddedButSessionOldReexecsWithoutSudo(t *testing.T) {
	// The background service started before usermod: in the group by
	// /etc/group, not in this process. sg needs no password then.
	s, f := newFake(t, "linux")
	s.interactive = false
	s.args = []string{"host", "start", "--foreground", "--no-native-prompt"}
	f.onPath["docker"], f.onPath["dockerd"], f.onPath["sg"] = "/usr/bin/docker", "/usr/bin/dockerd", "/usr/bin/sg"
	f.systemUp, f.permDenied, f.inGroupDB = true, true, true
	_, err := s.Ensure(context.Background())
	if !errors.Is(err, errReexeced) || f.has("sudo") {
		t.Fatalf("err=%v calls=%q", err, f.calls)
	}
	if got := f.reexecArgv[3]; got != "exec /usr/local/bin/clux host start --foreground --no-native-prompt" {
		t.Fatalf("argv = %q", got)
	}
}

func TestLinuxReexecLoopGuard(t *testing.T) {
	s, f := newFake(t, "linux")
	f.env[reexecEnv] = "1"
	f.onPath["docker"], f.onPath["dockerd"], f.onPath["sg"] = "/usr/bin/docker", "/usr/bin/dockerd", "/usr/bin/sg"
	f.systemUp, f.permDenied, f.inGroupDB = true, true, true
	_, err := s.Ensure(context.Background())
	if !isHint(err, "log out and back in") || f.reexecArgv != nil {
		t.Fatalf("err=%v argv=%q", err, f.reexecArgv)
	}
}

func TestLinuxNoSgAsksForRelogin(t *testing.T) {
	s, f := newFake(t, "linux")
	f.onPath["docker"], f.onPath["dockerd"] = "/usr/bin/docker", "/usr/bin/dockerd"
	f.systemUp, f.permDenied, f.inGroupDB = true, true, true
	if _, err := s.Ensure(context.Background()); !isHint(err, "newgrp docker") {
		t.Fatalf("err = %v", err)
	}
}

func TestShellQuoteAndSgArgv(t *testing.T) {
	cases := map[string]string{
		"":                 "''",
		"host":             "host",
		"--interval=30s":   "--interval=30s",
		"/opt/my app/clux": "'/opt/my app/clux'",
		"it's":             `'it'\''s'`,
		"$(rm -rf ~)":      "'$(rm -rf ~)'",
		"a;b":              "'a;b'",
		"`x`":              "'`x`'",
	}
	for in, want := range cases {
		if got := shellQuote(in); got != want {
			t.Errorf("shellQuote(%q) = %s, want %s", in, got, want)
		}
	}
	argv := sgArgv("/usr/bin/sg", "/home/a b/clux", []string{"host", "start", "--interval", "1m"})
	if argv[3] != "exec '/home/a b/clux' host start --interval 1m" {
		t.Fatalf("argv = %q", argv)
	}
}

func TestDetect(t *testing.T) {
	s, f := newFake(t, "darwin")
	if st := s.Detect(context.Background()); st.Kind != KindNone || st.Running {
		t.Fatalf("nothing: %+v", st)
	}
	f.systemUp, f.osName = true, "Docker Desktop"
	if st := s.Detect(context.Background()); st.Kind != KindDesktop || !st.Running || st.Line() != "Docker Desktop: running (Docker Desktop, engine 29.1.0, 8 CPUs, 8.0 GiB)" {
		t.Fatalf("desktop running: %q", st.Line())
	}
	f.systemUp = false
	f.files["/Applications/Docker.app"] = true
	if st := s.Detect(context.Background()); st.Kind != KindDesktop || !st.Installed || st.Running {
		t.Fatalf("desktop stopped: %+v", st)
	}
	installManagedFiles(t, s, installKey)
	if st := s.Detect(context.Background()); st.Kind != KindManaged || st.Running || !strings.Contains(st.Line(), "not running") {
		t.Fatalf("managed stopped: %+v", st)
	}
	f.managedUp = true
	if st := s.Detect(context.Background()); st.Kind != KindManaged || !st.Running || !strings.Contains(st.Line(), "Colima") {
		t.Fatalf("managed running: %+v %s", st, st.Line())
	}
	for _, c := range f.calls {
		if !strings.HasPrefix(c, "probe ") && !strings.HasPrefix(c, "docker context") {
			t.Fatalf("Detect ran %q", c)
		}
	}
}

func TestDefaultEndpointIsCheap(t *testing.T) {
	s, f := newFake(t, "darwin")
	f.onPath["docker"] = "/usr/local/bin/docker"
	if e := s.defaultEndpoint(); e.Docker != "/usr/local/bin/docker" || len(e.Env) != 0 {
		t.Fatalf("e = %+v", e)
	}
	installManagedFiles(t, s, installKey)
	if e := s.defaultEndpoint(); e.Kind == KindManaged {
		t.Fatal("managed without a socket")
	}
	f.files[s.socket()] = true
	if e := s.defaultEndpoint(); e.Kind != KindManaged {
		t.Fatalf("e = %+v", e)
	}
	if len(f.calls) != 0 {
		t.Fatalf("defaultEndpoint ran %q", f.calls)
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
