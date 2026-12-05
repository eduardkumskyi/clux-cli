package engine

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// linuxDocker: Docker Engine installed (CLI + daemon), state set by the test.
func linuxDocker(f *fakeSys) {
	f.onPath["docker"], f.onPath["dockerd"] = "/usr/bin/docker", "/usr/bin/dockerd"
}

func scriptRan(f *fakeSys, prefix string) bool {
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) && strings.Contains(c, "clux-get-docker-") {
			return true
		}
	}
	return false
}

func TestLinuxFreshInstall(t *testing.T) {
	s, f := newFake(t, "linux")
	answer(s, "\n") // default yes
	f.onPath["sudo"], f.onPath["sg"] = "/usr/bin/sudo", "/usr/bin/sg"
	f.files["/run/systemd/system"] = true
	f.downloads[getDockerURL] = []byte("#!/bin/sh\necho install\n")
	// The script installs dockerd and the CLI and starts the daemon; this
	// user is not in the docker group yet.
	inner := s.stream
	s.stream = func(ctx context.Context, c cmdSpec) error {
		if strings.Contains(c.String(), "clux-get-docker-") {
			linuxDocker(f)
			f.up["system"], f.permDenied = true, true
		}
		return inner(ctx, c)
	}
	_, err := s.Ensure(context.Background())
	if !errors.Is(err, errReexeced) {
		t.Fatalf("err = %v, calls=%q", err, f.calls)
	}
	if !f.has("GET "+getDockerURL) || !scriptRan(f, "/usr/bin/sudo sh ") || !f.has("/usr/bin/sudo usermod -aG docker alice") {
		t.Fatalf("calls = %q", f.calls)
	}
	if !f.logged("official install script") || !f.logged("password") || !strings.Contains(f.out.String(), "Install Docker Engine now? [Y/n]") {
		t.Fatalf("no announcement/question: logs=%q out=%q", f.logs, f.out.String())
	}
	// First restart keeps the primary group: sg docker -> sg alice -> clux.
	want := []string{"/usr/bin/sg", "docker", "-c", `if /usr/bin/sg alice -c true; then exec /usr/bin/sg alice -c 'exec /usr/local/bin/clux host start'; else exec env CLUX_ENGINE_REEXEC=2 /usr/local/bin/clux host start; fi`}
	if strings.Join(f.reexecArgv, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("argv = %q", f.reexecArgv)
	}
	if !strings.Contains(strings.Join(f.reexecEnv, "\n"), reexecEnv+"=1") {
		t.Fatal("re-exec marker missing")
	}
}

func TestLinuxInstallDeclined(t *testing.T) {
	for _, in := range []string{"n\n", ""} { // no, and EOF
		s, f := newFake(t, "linux")
		answer(s, in)
		f.onPath["sudo"] = "/usr/bin/sudo"
		_, err := s.Ensure(context.Background())
		if !isHint(err, "Docker not installed") {
			t.Fatalf("%q: err = %v", in, err)
		}
		if f.has("GET ") || f.has("sudo") {
			t.Fatalf("%q: calls = %q", in, f.calls)
		}
	}
}

func TestLinuxNeverInstallsOverOtherDocker(t *testing.T) {
	cases := map[string]struct {
		mod  func(f *fakeSys)
		want string // in the hint, or a command that ran
	}{
		"docker CLI only": {func(f *fakeSys) { f.onPath["docker"] = "/usr/bin/docker" }, "docker context ls"},
		"DOCKER_HOST":     {func(f *fakeSys) { f.env["DOCKER_HOST"] = "tcp://10.0.0.5:2376" }, "unset DOCKER_HOST"},
		"snap": {func(f *fakeSys) {
			f.onPath["snap"], f.snap = "/usr/bin/snap", true
			f.upAfter["snap start docker"] = "system"
		}, "/usr/bin/sudo snap start docker"},
		"Docker Desktop for Linux": {func(f *fakeSys) {
			f.files["/opt/docker-desktop"] = true
			f.upAfter["systemctl --user start docker-desktop"] = "system"
		}, "systemctl --user start docker-desktop"},
	}
	for name, c := range cases {
		s, f := newFake(t, "linux")
		answer(s, "y\n")
		f.onPath["sudo"] = "/usr/bin/sudo"
		c.mod(f)
		_, err := s.Ensure(context.Background())
		if f.has("GET ") || f.has("clux-get-docker") {
			t.Errorf("%s: installed Docker Engine: %q", name, f.calls)
		}
		if !(isHint(err, c.want) || f.has(c.want)) {
			t.Errorf("%s: err=%v calls=%q", name, err, f.calls)
		}
	}
}

func TestLinuxDesktopStartsWithoutSudoEvenUnattended(t *testing.T) {
	s, f := newFake(t, "linux")
	s.interactive = false
	f.files["/opt/docker-desktop"] = true
	f.upAfter["systemctl --user start docker-desktop"] = "system"
	f.osName = "Docker Desktop"
	e, err := s.Ensure(context.Background())
	if err != nil || e.Kind != KindDesktop || f.has("sudo") {
		t.Fatalf("e=%+v err=%v calls=%q", e, err, f.calls)
	}
}

func TestLinuxStartsInstalledDocker(t *testing.T) {
	s, f := newFake(t, "linux")
	linuxDocker(f)
	f.onPath["sudo"] = "/usr/bin/sudo"
	f.files["/run/systemd/system"] = true
	f.upAfter["systemctl enable --now docker"] = "system"
	e, err := s.Ensure(context.Background())
	if err != nil || e.Kind != KindDocker || !f.has("/usr/bin/sudo systemctl enable --now docker") {
		t.Fatalf("e=%+v err=%v calls=%q", e, err, f.calls)
	}
	if f.has("GET ") || f.has("usermod") || strings.Contains(f.out.String(), "[Y/n]") {
		t.Fatalf("calls = %q", f.calls)
	}
}

func TestLinuxNoSystemdUsesService(t *testing.T) {
	s, f := newFake(t, "linux")
	linuxDocker(f)
	f.onPath["sudo"] = "/usr/bin/sudo"
	f.upAfter["service docker start"] = "system"
	if _, err := s.Ensure(context.Background()); err != nil || !f.has("/usr/bin/sudo service docker start") {
		t.Fatalf("err=%v calls=%q", err, f.calls)
	}
}

func TestLinuxRootNeedsNoSudoOrGroup(t *testing.T) {
	s, f := newFake(t, "linux")
	s.euid = 0
	s.interactive = false // root may start an installed engine without a terminal
	linuxDocker(f)
	f.files["/run/systemd/system"] = true
	f.upAfter["systemctl enable --now docker"] = "system"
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
	answer(s, "y\n")
	f.files["/run/systemd/system"] = true
	f.downloads[getDockerURL] = []byte("#!/bin/sh\n")
	inner := s.stream
	s.stream = func(ctx context.Context, c cmdSpec) error {
		if strings.Contains(c.String(), "clux-get-docker-") {
			linuxDocker(f)
			f.up["system"] = true
		}
		return inner(ctx, c)
	}
	if _, err := s.Ensure(context.Background()); err != nil {
		t.Fatalf("err=%v calls=%q", err, f.calls)
	}
	if f.has("sudo") || f.has("usermod") || f.reexecArgv != nil || !scriptRan(f, "sh ") {
		t.Fatalf("calls = %q", f.calls)
	}
}

func TestLinuxNonInteractiveNeverSudos(t *testing.T) {
	cases := map[string]func(f *fakeSys){
		"not installed": func(f *fakeSys) {},
		"stopped":       linuxDocker,
		"not in group": func(f *fakeSys) {
			linuxDocker(f)
			f.up["system"], f.permDenied = true, true
		},
	}
	for name, mod := range cases {
		s, f := newFake(t, "linux")
		s.interactive = false
		f.onPath["sudo"] = "/usr/bin/sudo"
		f.files["/run/systemd/system"] = true
		mod(f)
		_, err := s.Ensure(context.Background())
		var h *HintError
		if !errors.As(err, &h) {
			t.Errorf("%s: err = %v", name, err)
		}
		if f.has("sudo") || f.has("GET ") {
			t.Errorf("%s: calls = %q", name, f.calls)
		}
	}
}

// At boot the service can start before dockerd: it waits instead of
// asking for a terminal.
func TestLinuxUnattendedWaitsForBootingDaemon(t *testing.T) {
	s, f := newFake(t, "linux")
	s.interactive = false
	linuxDocker(f)
	f.files["/run/systemd/system"] = true
	probes := 0
	inner := s.run
	s.run = func(ctx context.Context, c cmdSpec) ([]byte, error) {
		if len(c.args) > 0 && c.args[0] == "info" {
			if probes++; probes == 10 {
				f.up["system"] = true // the daemon came up 18s later
			}
		}
		return inner(ctx, c)
	}
	e, err := s.Ensure(context.Background())
	if err != nil || e.Kind != KindDocker {
		t.Fatalf("e=%+v err=%v", e, err)
	}

	// Never comes up: a hint naming the start command, not "in a terminal" only.
	s2, f2 := newFake(t, "linux")
	s2.interactive = false
	linuxDocker(f2)
	f2.files["/run/systemd/system"] = true
	_, err = s2.Ensure(context.Background())
	if !isHint(err, "sudo systemctl enable --now docker") {
		t.Fatalf("err = %v", err)
	}
	if took := f2.clock.Sub(time.Unix(1_700_000_000, 0)); took < bootWait {
		t.Fatalf("gave up after %s", took)
	}
}

// The service started before the user joined the group: in the group by
// /etc/group, not in this process. sg needs no password then.
func TestLinuxGroupAddedButSessionOldReexecsWithoutSudo(t *testing.T) {
	s, f := newFake(t, "linux")
	s.interactive = false
	s.args = []string{"host", "start", "--foreground", "--no-native-prompt"}
	linuxDocker(f)
	f.onPath["sg"] = "/usr/bin/sg"
	f.up["system"], f.permDenied, f.group.inDB = true, true, true
	_, err := s.Ensure(context.Background())
	if !errors.Is(err, errReexeced) || f.has("sudo") {
		t.Fatalf("err=%v calls=%q", err, f.calls)
	}
	if got := f.reexecArgv[3]; !strings.Contains(got, "then exec /usr/bin/sg alice -c 'exec /usr/local/bin/clux host start --foreground --no-native-prompt'; else") {
		t.Fatalf("argv = %q", got)
	}
}

// If the two-step sg lost the docker group, the second restart uses plain
// `sg docker`; a third is not attempted.
func TestLinuxReexecFallbackAndLoopGuard(t *testing.T) {
	s, f := newFake(t, "linux")
	s.reexecLevel = 1
	linuxDocker(f)
	f.onPath["sg"] = "/usr/bin/sg"
	f.up["system"], f.permDenied, f.group.inDB = true, true, true
	if _, err := s.Ensure(context.Background()); !errors.Is(err, errReexeced) {
		t.Fatalf("err = %v", err)
	}
	if f.reexecArgv[3] != "exec /usr/local/bin/clux host start" || !strings.Contains(strings.Join(f.reexecEnv, "\n"), reexecEnv+"=2") {
		t.Fatalf("argv = %q", f.reexecArgv)
	}

	s2, f2 := newFake(t, "linux")
	s2.reexecLevel = 2
	linuxDocker(f2)
	f2.onPath["sg"] = "/usr/bin/sg"
	f2.up["system"], f2.permDenied, f2.group.inDB, f2.group.inProcess = true, true, true, true
	if _, err := s2.Ensure(context.Background()); !isHint(err, "log out and back in") || f2.reexecArgv != nil {
		t.Fatalf("err=%v argv=%q", err, f2.reexecArgv)
	}
}

func TestLinuxNoSgAsksForRelogin(t *testing.T) {
	s, f := newFake(t, "linux")
	linuxDocker(f)
	f.up["system"], f.permDenied, f.group.inDB = true, true, true
	if _, err := s.Ensure(context.Background()); !isHint(err, "newgrp docker") {
		t.Fatalf("err = %v", err)
	}
}

func TestReexecMarkerIsTakenFromTheEnvironment(t *testing.T) {
	t.Setenv(reexecEnv, "1")
	if n := takeReexecMarker(); n != 1 {
		t.Fatalf("level = %d", n)
	}
	if _, set := os.LookupEnv(reexecEnv); set {
		t.Fatal("marker left for child processes")
	}
}

func TestShellQuoteThroughRealShell(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no /bin/sh")
	}
	words := []string{"", "host", "--interval=30s", "/opt/my app/clux", "it's", "$(touch pwned)", "a;b", "`x`", "\"q\"", "back\\slash", "tab\there", "new\nline", "*", "~"}
	var quoted []string
	for _, w := range words {
		quoted = append(quoted, shellQuote(w))
	}
	out, err := exec.Command("/bin/sh", "-c", `for a in `+strings.Join(quoted, " ")+`; do printf '%s\0' "$a"; done`).Output()
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
	if strings.Join(got, "|") != strings.Join(words, "|") {
		t.Fatalf("round trip:\n got %q\nwant %q", got, words)
	}
}

// sgArgv end to end: a stand-in sg that runs its -c command with /bin/sh
// (as the real one does) and a stand-in clux that prints its arguments.
func TestSgArgvRunsTheSameArguments(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no /bin/sh")
	}
	dir := t.TempDir()
	sg := filepath.Join(dir, "sg")
	if err := os.WriteFile(sg, []byte("#!/bin/sh\n# sg GROUP -c CMD\nexec /bin/sh -c \"$3\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	self := filepath.Join(dir, "my clux's dir", "clux")
	if err := os.MkdirAll(filepath.Dir(self), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(self, []byte("#!/bin/sh\nfor a in \"$@\"; do printf '%s\\0' \"$a\"; done\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	args := []string{"host", "start", "--interval", "1m", "it's $HOME", "`id`"}
	for _, primary := range []string{"", "staff"} {
		argv := sgArgv(sg, primary, self, args)
		out, err := exec.Command(argv[0], argv[1:]...).Output()
		if err != nil {
			t.Fatalf("primary=%q: %v", primary, err)
		}
		got := strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
		if strings.Join(got, "|") != strings.Join(args, "|") {
			t.Fatalf("primary=%q:\n got %q\nwant %q", primary, got, args)
		}
	}
}

// Cancelling a command interrupts it (SIGINT) instead of killing it.
func TestCommandCancelInterrupts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no signals")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := command(ctx, cmdSpec{name: "/bin/sh", args: []string{"-c", `trap 'echo interrupted; exit 3' INT; echo ready; while :; do sleep 0.05; done`}})
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 6)
	if _, err := out.Read(buf); err != nil {
		t.Fatal(err)
	}
	cancel()
	rest := make([]byte, 64)
	n, _ := out.Read(rest)
	_ = cmd.Wait()
	if !strings.Contains(string(rest[:n]), "interrupted") {
		t.Fatalf("not interrupted: %q", rest[:n])
	}
	if cmd.WaitDelay != cancelGrace {
		t.Fatalf("WaitDelay = %s", cmd.WaitDelay)
	}
}
