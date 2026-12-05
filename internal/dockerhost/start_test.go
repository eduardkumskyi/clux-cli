package dockerhost

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// TestStartEnsuresEngineFirst: a dead engine is repaired (or reported)
// before any docker call of a workspace.start.
func TestStartEnsuresEngineFirst(t *testing.T) {
	calls := fakeStartDocker(t)
	t.Cleanup(func() { EnsureEngine = nil })
	EnsureEngine = func(context.Context) error { return errors.New("Docker engine not available: VM stopped") }
	req := StartRequest{ContainerName: "clux-ws-9", VolumeName: "v", Image: "img", SidecarContainerPort: 9100}
	if _, err := Start(context.Background(), req); err == nil || !strings.Contains(err.Error(), "VM stopped") || len(*calls) != 0 {
		t.Fatalf("err=%v calls=%q", err, *calls)
	}
	ensured := 0
	EnsureEngine = func(context.Context) error { ensured++; return nil }
	if _, err := Start(context.Background(), req); err != nil || ensured != 1 {
		t.Fatalf("err=%v ensured=%d", err, ensured)
	}
}

// TestStartPassesSidecarSecret fakes runDocker (a package variable, so no
// docker binary is needed on any CI OS) and checks the `docker run` line.
func TestStartPassesSidecarSecret(t *testing.T) {
	var runArgs []string
	orig := runDocker
	t.Cleanup(func() { runDocker = orig })
	runDocker = func(ctx context.Context, args ...string) (string, error) {
		switch args[0] {
		case "run":
			runArgs = args
			return "0123456789abcdef0123\n", nil
		case "inspect":
			return "true\n", nil
		case "port":
			return "127.0.0.1:34567\n", nil
		}
		return "", nil
	}
	res, err := Start(context.Background(), StartRequest{
		ContainerName: "clux-ws-1", VolumeName: "clux-ws-1-data", Image: "img",
		CPULimit: 1, MemoryLimitMB: 512, SidecarContainerPort: 9100, HMACSecret: "s3cret",
	})
	if err != nil || res.SidecarPort != 34567 {
		t.Fatalf("%+v %v", res, err)
	}
	line := strings.Join(runArgs, " ")
	if !strings.Contains(line, "-e SIDECAR_HMAC_SECRET=s3cret") {
		t.Fatalf("sidecar secret not passed: %s", line)
	}
	if !strings.HasSuffix(line, " img") {
		t.Fatalf("image must stay the last argument: %s", line)
	}
}

// fakeStartDocker records every docker call and answers like a healthy
// daemon.
func fakeStartDocker(t *testing.T) *[]string {
	t.Helper()
	var calls []string
	orig := runDocker
	t.Cleanup(func() { runDocker = orig })
	runDocker = func(ctx context.Context, args ...string) (string, error) {
		calls = append(calls, strings.Join(args, " "))
		switch args[0] {
		case "run":
			return "0123456789abcdef0123\n", nil
		case "inspect":
			return "true\n", nil
		case "port":
			return "127.0.0.1:34567\n", nil
		}
		return "", nil
	}
	return &calls
}

func startOne(t *testing.T) {
	t.Helper()
	if _, err := Start(context.Background(), StartRequest{
		ContainerName: "clux-ws-1", VolumeName: "clux-ws-1-data", Image: "img",
		CPULimit: 1, MemoryLimitMB: 512, SidecarContainerPort: 9100,
	}); err != nil {
		t.Fatal(err)
	}
}

// TestStartRunsPrivilegedLikeTheCloud: the sidecar's inner dockerd needs a
// privileged container with its own cgroup namespace (same as the cloud
// workspace), and the flags must come before the image.
func TestStartRunsPrivilegedLikeTheCloud(t *testing.T) {
	calls := fakeStartDocker(t)
	startOne(t)
	var line string
	for _, c := range *calls {
		if strings.HasPrefix(c, "run -d ") {
			line = c
		}
	}
	for _, want := range []string{" --privileged ", " --cgroupns private ", " -v clux-ws-1-data:/workspace ", " --cpus 1 ", " --memory 512m "} {
		if !strings.Contains(line, want) {
			t.Fatalf("docker run lacks %q: %s", want, line)
		}
	}
	if !strings.HasSuffix(line, " img") {
		t.Fatalf("the image must stay the last argument: %s", line)
	}
}

// TestStartRecreatesAnOldContainer: a container left by an older CLI
// (unprivileged) is removed and run again with the new flags on the next
// start, never reused.
func TestStartRecreatesAnOldContainer(t *testing.T) {
	calls := fakeStartDocker(t)
	startOne(t)
	rm, run := -1, -1
	for i, c := range *calls {
		if c == "rm -f clux-ws-1" && rm < 0 {
			rm = i
		}
		if strings.HasPrefix(c, "run -d ") {
			run = i
		}
	}
	if rm < 0 || run < 0 || rm > run {
		t.Fatalf("expected rm -f of the old container before docker run: %v", *calls)
	}
}
