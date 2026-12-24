package tunnel

import (
	"context"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/eduardkumskyi/clux-cli/internal/sysinfo"
)

type recordingHandler struct {
	nopHandler
	got chan string
}

func (h recordingHandler) HandleCommand(_ context.Context, frameType string, _ map[string]any) {
	h.got <- frameType
}

func TestRegisterCarriesCapabilities(t *testing.T) {
	fb := newFakeBackend(t, "alive")
	caps := map[string]any{"runtimes": []string{"docker", "native_macos"}}
	sess, err := Dial(context.Background(), fb.srv.URL, "tok", "0.3.0", sysinfo.Info{}, caps)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	fb.mu.Lock()
	reg := fb.reg
	fb.mu.Unlock()
	c, _ := reg["capabilities"].(map[string]any)
	rts, _ := c["runtimes"].([]any)
	if len(rts) != 2 || rts[1] != "native_macos" {
		t.Fatalf("register frame %v", reg)
	}

	fb2 := newFakeBackend(t, "alive")
	sess2, err := Dial(context.Background(), fb2.srv.URL, "tok", "0.3.0", sysinfo.Info{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess2.Close()
	fb2.mu.Lock()
	defer fb2.mu.Unlock()
	// No runtimes (docker only, as before), but the feature flags always
	// ride along: a refused register still tells the backend what this CLI
	// can do (e.g. `clux update`).
	c2, _ := fb2.reg["capabilities"].(map[string]any)
	if _, ok := c2["runtimes"]; ok || len(c2) != 1 {
		t.Fatalf("nil capabilities must carry only features: %v", fb2.reg)
	}
	if f, _ := c2["features"].([]any); len(f) == 0 || f[0] != "self_update" {
		t.Fatalf("features missing: %v", fb2.reg)
	}
	if f, _ := c["features"].([]any); len(f) == 0 {
		t.Fatalf("features missing next to runtimes: %v", reg)
	}
	if _, ok := caps["features"]; ok {
		t.Fatal("the caller's map must not be changed")
	}
}

func TestFeaturesAdvertiseDockerInDocker(t *testing.T) {
	// The backend tells a host whose container workspaces run privileged
	// (Docker works inside) from an older one by this flag.
	for _, f := range Features {
		if f == "docker_in_docker" {
			return
		}
	}
	t.Fatalf("docker_in_docker missing from %v", Features)
}

func TestHeartbeatCapabilitiesCarryFeatures(t *testing.T) {
	hb := heartbeatFrame(sysinfo.Info{}, "1", map[string]any{"runtimes": []string{"docker"}})
	c, _ := hb["capabilities"].(map[string]any)
	if f, _ := c["features"].([]string); len(f) == 0 {
		t.Fatalf("heartbeat capabilities replace the stored ones, so they need features too: %v", hb)
	}
	if _, ok := heartbeatFrame(sysinfo.Info{}, "1", nil)["capabilities"]; ok {
		t.Fatal("unchanged capabilities stay out of heartbeats")
	}
}

func TestRegisterAckCarriesLatestVersion(t *testing.T) {
	fb := newFakeBackend(t, "latest")
	sess, err := Dial(context.Background(), fb.srv.URL, "tok", "0.5.2", sysinfo.Info{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	if sess.LatestVersion != "0.6.0" {
		t.Fatalf("LatestVersion = %q", sess.LatestVersion)
	}
	old := newFakeBackend(t, "alive")
	sess2, err := Dial(context.Background(), old.srv.URL, "tok", "0.5.2", sysinfo.Info{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess2.Close()
	if sess2.LatestVersion != "" {
		t.Fatalf("an older backend says nothing: %q", sess2.LatestVersion)
	}
}

func TestRegisterCarriesMachineIDAndPlatform(t *testing.T) {
	id := strings.Repeat("ab", 32)
	secret := strings.Repeat("k", 43)
	for _, tc := range []struct {
		machineID string
		wantID    bool
	}{{id, true}, {"", false}} {
		fb := newFakeBackend(t, "alive")
		sess, err := Dial(context.Background(), fb.srv.URL, "tok", "0.5.0", sysinfo.Info{MachineID: tc.machineID, MachineSecret: secret}, nil)
		if err != nil {
			t.Fatal(err)
		}
		sess.Close()
		fb.mu.Lock()
		reg := fb.reg
		fb.mu.Unlock()
		if got, ok := reg["machine_id"]; ok != tc.wantID || (ok && got != id) {
			t.Fatalf("machine_id %q: register frame %v", tc.machineID, reg)
		}
		if got, ok := reg["machine_secret"]; ok != tc.wantID || (ok && got != secret) {
			t.Fatalf("machine_secret must ride with machine_id: %v", reg)
		}
		if reg["os"] != runtime.GOOS || reg["arch"] != runtime.GOARCH {
			t.Fatalf("os/arch missing: %v", reg)
		}
	}
	hb := heartbeatFrame(sysinfo.Info{MachineID: id, MachineSecret: secret}, "1", nil)
	if _, ok := hb["machine_id"]; ok {
		t.Fatal("machine_id belongs to register only")
	}
	if _, ok := hb["machine_secret"]; ok {
		t.Fatal("machine_secret belongs to register only")
	}
}

func TestHeartbeatCapabilitiesOnlyWhenGiven(t *testing.T) {
	if _, ok := heartbeatFrame(sysinfo.Info{}, "1", nil)["capabilities"]; ok {
		t.Fatal("unchanged capabilities must be omitted")
	}
	if _, ok := heartbeatFrame(sysinfo.Info{}, "1", map[string]any{"runtimes": []string{"docker"}})["capabilities"]; !ok {
		t.Fatal("capabilities missing")
	}
}

// A command frame missing from the reader's list is dropped silently and the
// backend times out waiting for its ack (host_exec.run in v0.8.0).
func TestCommandFramesReachHandleCommand(t *testing.T) {
	fb := newFakeBackend(t, "egress")
	sess := dialFake(t, fb)
	h := recordingHandler{got: make(chan string, 4)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go sess.Run(ctx, h)
	want := map[string]bool{"egress.decision": true, "egress.policy": true, "host_exec.run": true}
	for i := 0; i < 3; i++ {
		select {
		case ft := <-h.got:
			delete(want, ft)
		case <-time.After(3 * time.Second):
			t.Fatalf("command frames not dispatched, still missing %v", want)
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing %v", want)
	}
}

func TestHeartbeatCarriesLoadOnlyWhenKnown(t *testing.T) {
	if _, ok := heartbeatFrame(sysinfo.Info{}, "1", nil)["load"]; ok {
		t.Error("load sent without a reading")
	}
	info := sysinfo.Info{Load: &sysinfo.Load{Memory: sysinfo.MemoryWarning, MemoryFreeMB: 900}}
	load, _ := heartbeatFrame(info, "1", nil)["load"].(map[string]any)
	if load["memory"] != "warning" || load["memory_free_mb"] != int64(900) {
		t.Errorf("load = %v", load)
	}
}
