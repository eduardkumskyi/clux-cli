package hostsession

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/eduardkumskyi/clux-cli/internal/egress"
	"github.com/eduardkumskyi/clux-cli/internal/native"
	"github.com/eduardkumskyi/clux-cli/internal/sidecarrt"
	"github.com/eduardkumskyi/clux-cli/internal/supervisor"
)

type fakeRuntime struct {
	name  string
	calls *[]string
}

func (f fakeRuntime) Start(_ context.Context, frame map[string]any) (map[string]any, error) {
	*f.calls = append(*f.calls, f.name+".start")
	return map[string]any{"sidecar_port": 1234}, nil
}
func (f fakeRuntime) Stop(context.Context, map[string]any) error {
	*f.calls = append(*f.calls, f.name+".stop")
	return nil
}
func (f fakeRuntime) Delete(context.Context, map[string]any) (map[string]any, error) {
	*f.calls = append(*f.calls, f.name+".delete")
	return map[string]any{"freed_storage_gb": 0}, nil
}
func (f fakeRuntime) Status(context.Context, map[string]any) (map[string]any, error) {
	return nil, nil
}

// decode turns a JSON literal into a frame exactly as the tunnel reader does.
func decode(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestDispatchByRuntimeField(t *testing.T) {
	var calls []string
	h := New(context.Background(), nil, nil, Options{Runtimes: map[string]Runtime{
		RuntimeDocker:      fakeRuntime{"docker", &calls},
		RuntimeNativeMacOS: fakeRuntime{"native", &calls},
	}})
	ctx := context.Background()
	// No runtime field = docker (every backend that predates runtimes).
	if _, err := h.dispatch(ctx, "workspace.start", decode(t, `{"container_name":"clux-ws-1"}`)); err != nil {
		t.Fatal(err)
	}
	h.dispatch(ctx, "workspace.stop", decode(t, `{"runtime":"native_macos","workspace_id":1}`))
	h.dispatch(ctx, "workspace.delete", decode(t, `{"runtime":"docker"}`))
	if strings.Join(calls, ",") != "docker.start,native.stop,docker.delete" {
		t.Fatalf("calls %v", calls)
	}
	if _, err := h.dispatch(ctx, "workspace.start", decode(t, `{"runtime":"vm"}`)); err == nil {
		t.Fatal("unknown runtime accepted")
	}
}

type failingRuntime struct{ fakeRuntime }

func (failingRuntime) Start(context.Context, map[string]any) (map[string]any, error) {
	return nil, errors.New("docker run failed: docker run -e SIDECAR_HMAC_SECRET=s3cret " +
		"-e GITHUB_CLONE_URL=https://x-access-token:ghs_1@github.com/o/r img: pull access denied")
}

// A failure reason goes to host.log and back to the backend: readable,
// without secrets.
func TestFailureReplyIsRedacted(t *testing.T) {
	r := NewResults()
	h := New(context.Background(), nil, r, Options{Runtimes: map[string]Runtime{RuntimeDocker: failingRuntime{}}})
	h.HandleCommand(context.Background(), "workspace.start", decode(t, `{"correlation_id":"c1"}`))
	if len(r.pending) != 1 {
		t.Fatalf("pending %d", len(r.pending))
	}
	res := r.pending[0].frame
	reason, _ := res["error"].(string)
	if res["ok"] != false || strings.Contains(reason, "s3cret") || strings.Contains(reason, "ghs_1") {
		t.Fatalf("result %v", res)
	}
	if !strings.Contains(reason, "pull access denied") || !strings.Contains(reason, "SIDECAR_HMAC_SECRET=[REDACTED]") {
		t.Fatalf("reason lost its meaning: %q", reason)
	}
	if long := failureReason(errors.New(strings.Repeat("é", maxReasonBytes))); len(long) > maxReasonBytes+len("…") {
		t.Fatalf("reason not bounded: %d bytes", len(long))
	}
}

func TestNativeUnavailableIsAClearError(t *testing.T) {
	h := New(context.Background(), nil, nil, Options{})
	_, err := h.dispatch(context.Background(), "workspace.start", decode(t, `{"runtime":"native_macos","workspace_id":3}`))
	if err == nil || !strings.Contains(err.Error(), "clux native install") {
		t.Fatalf("got %v", err)
	}
	if _, ok := h.opts.Runtimes[RuntimeDocker].(DockerRuntime); !ok {
		t.Fatal("docker runtime must always be present")
	}
}

func TestEgressCommands(t *testing.T) {
	p := egress.New([]byte("k"), "")
	h := New(context.Background(), nil, nil, Options{Egress: p})
	ctx := context.Background()
	if _, err := h.dispatch(ctx, "egress.policy", decode(t, `{"workspace_id":7,"mode":"allowlist","allow":["*.github.com"]}`)); err != nil {
		t.Fatal(err)
	}
	pol, ok := p.Policy("7")
	if !ok || !pol.Allows("api.github.com", 443) || pol.Allows("example.com", 443) {
		t.Fatalf("policy %+v", pol)
	}
	if _, err := h.dispatch(ctx, "egress.decision", decode(t, `{"workspace_id":7,"request_id":"gone","decision":"allow_project","host":"pypi.org"}`)); err != nil {
		t.Fatal(err)
	}
	if pol, _ := p.Policy("7"); !pol.Allows("pypi.org", 443) {
		t.Fatal("late allow_project not applied")
	}
	if _, err := h.dispatch(ctx, "egress.decision", decode(t, `{"workspace_id":7,"request_id":"x","decision":"allow_forever"}`)); err == nil {
		t.Fatal("unknown decision accepted")
	}
	if _, err := New(ctx, nil, nil, Options{}).dispatch(ctx, "egress.policy", decode(t, `{"workspace_id":7}`)); err == nil {
		t.Fatal("egress.policy without a proxy must fail")
	}
}

func TestEgressWithoutCorrelationIDSendsNoResult(t *testing.T) {
	r := NewResults()
	h := New(context.Background(), nil, r, Options{Egress: egress.New([]byte("k"), "")})
	h.HandleCommand(context.Background(), "egress.policy", decode(t, `{"workspace_id":7,"mode":"open"}`))
	if r.Pending() != 0 {
		t.Fatal("fire-and-forget egress frame produced a result")
	}
	h.HandleCommand(context.Background(), "egress.policy", decode(t, `{"workspace_id":7,"mode":"open","correlation_id":"c1"}`))
	if r.Pending() != 1 {
		t.Fatal("egress frame with correlation_id must be answered")
	}
}

type fakeSupervisor struct {
	reqs     []supervisor.Request
	err      error
	resident []string
}

func (f *fakeSupervisor) Call(_ context.Context, req supervisor.Request) (supervisor.Response, error) {
	f.reqs = append(f.reqs, req)
	if f.err != nil {
		return supervisor.Response{}, f.err
	}
	switch req.Op {
	case supervisor.OpStart:
		return supervisor.Response{OK: true, SidecarPort: 40001}, nil
	case supervisor.OpDelete:
		return supervisor.Response{OK: true, FreedBytes: 3 << 30}, nil
	case supervisor.OpStatus:
		return supervisor.Response{OK: true, Resident: f.resident, Workspaces: []supervisor.WorkspaceStatus{{ID: "5", Running: true, RuntimeVersion: "old"}}}, nil
	}
	return supervisor.Response{OK: true}, nil
}

type fakeInstaller struct {
	bundle sidecarrt.Bundle
	inUse  []string
}

func (f *fakeInstaller) Ensure(_ context.Context, b sidecarrt.Bundle, inUse []string) (sidecarrt.Runtime, error) {
	f.bundle, f.inUse = b, inUse
	return sidecarrt.Runtime{Version: b.Version, Dir: "/rt/" + b.Version, Python: "/rt/py", Sidecar: "/rt/s.py", Claude: "/rt/claude"}, nil
}

const nativeStart = `{"type":"workspace.start","runtime":"native_macos","workspace_id":12,
 "container_name":"clux-ws-12","volume_name":"clux-ws-12-data","image":"ignored","cpu_limit":2,"memory_limit_mb":4096,
 "hmac_secret":"sek","github_clone_url":"https://github.com/o/r.git",
 "sidecar_bundle":{"version":"abc123","sha256":"` + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + `","url":"https://api.clux.space/b/abc123.tar.gz"},
 "egress":{"mode":"allowlist","allow":["api.anthropic.com"]}}`

func TestNativeRuntimeStart(t *testing.T) {
	sup := &fakeSupervisor{}
	inst := &fakeInstaller{}
	p := egress.New([]byte("k"), "")
	kp := &fakeKeeper{}
	n := &NativeRuntime{Supervisor: one(sup), Pool: kp.pool(1), Slots: testSlots(t), Keeper: kp, Installer: inst, Egress: p, ProxyPort: 47821}
	res, err := n.Start(context.Background(), decode(t, nativeStart))
	if err != nil {
		t.Fatal(err)
	}
	if len(kp.log) != 1 || kp.log[0] != "claim 1 12" {
		t.Fatalf("root claim before the start: %v", kp.log)
	}
	if res["sidecar_port"] != 40001 {
		t.Fatalf("result %v", res)
	}
	if inst.bundle.Version != "abc123" || len(inst.inUse) != 1 || inst.inUse[0] != "old" {
		t.Fatalf("installer got %+v in use %v", inst.bundle, inst.inUse)
	}
	start := sup.reqs[len(sup.reqs)-1]
	if start.Op != supervisor.OpStart || start.WorkspaceID != "12" || start.HMACSecret != "sek" ||
		start.GithubCloneURL != "https://github.com/o/r.git" || start.Runtime.Claude != "/rt/claude" {
		t.Fatalf("supervisor request %+v", start)
	}
	if start.ProxyURL != p.URL("12", 47821) {
		t.Fatalf("proxy url %q", start.ProxyURL)
	}
	if pol, ok := p.Policy("12"); !ok || !pol.Allows("api.anthropic.com", 443) || pol.Allows("evil.io", 443) {
		t.Fatalf("policy not installed before start: %+v", pol)
	}
}

func TestNativeRuntimeValidatesInput(t *testing.T) {
	kp := &fakeKeeper{}
	n := &NativeRuntime{Supervisor: one(&fakeSupervisor{}), Pool: kp.pool(2), Slots: testSlots(t), Keeper: kp, Installer: &fakeInstaller{}, Egress: egress.New([]byte("k"), ""), ProxyPort: 47821}
	for _, mut := range []func(map[string]any){
		func(f map[string]any) { delete(f, "sidecar_bundle") },
		func(f map[string]any) { delete(f, "hmac_secret") },
		func(f map[string]any) { f["workspace_id"] = "../../etc" },
		func(f map[string]any) { delete(f, "workspace_id") },
	} {
		f := decode(t, nativeStart)
		mut(f)
		if _, err := n.Start(context.Background(), f); err == nil {
			t.Errorf("accepted %v", f)
		}
	}
}

func TestNativeRuntimeDeleteAndErrors(t *testing.T) {
	sup := &fakeSupervisor{}
	p := egress.New([]byte("k"), "")
	p.SetPolicy("12", egress.Policy{})
	kp := &fakeKeeper{}
	n := &NativeRuntime{Supervisor: one(sup), Pool: kp.pool(3), Slots: testSlots(t), Keeper: kp, Installer: &fakeInstaller{}, Egress: p, ProxyPort: 47821}
	if _, ok, err := n.Slots.Assign("12", Identity{}, []int{1, 2}, nil); err != nil || !ok {
		t.Fatal(err)
	}
	if _, ok, err := n.Slots.Assign("13", Identity{}, []int{1, 2}, nil); err != nil || !ok {
		t.Fatal(err)
	}
	res, err := n.Delete(context.Background(), decode(t, `{"runtime":"native_macos","workspace_id":12}`))
	if err != nil || res["freed_storage_gb"] != 3 {
		t.Fatalf("%v %v", res, err)
	}
	if _, ok := p.Policy("12"); ok {
		t.Fatal("delete must drop the egress policy")
	}
	if _, ok := n.Slots.Lookup("12"); ok || n.Slots.Held() != 1 {
		t.Fatal("delete must free the slot")
	}
	// The wipe is root's; the supervisor (the agent's uid) is not asked.
	// Then the idle slots go back to root, highest first: 3 and 1 are
	// free; 2 is held, and one slot always stays... here 2 (held) is it.
	if got := strings.Join(kp.log, ","); got != "wipe 1 12,remove 3,remove 1" {
		t.Fatalf("keeper calls %v", got)
	}
	for _, r := range sup.reqs {
		if r.Op == supervisor.OpDelete {
			t.Fatal("delete went to the supervisor")
		}
	}
	// Never started: nothing to stop or delete, no supervisor call.
	calls := len(sup.reqs)
	if err := n.Stop(context.Background(), decode(t, `{"workspace_id":99}`)); err != nil {
		t.Fatal(err)
	}
	if res, err := n.Delete(context.Background(), decode(t, `{"workspace_id":99}`)); err != nil || res["freed_storage_gb"] != 0 {
		t.Fatalf("%v %v", res, err)
	}
	if len(sup.reqs) != calls {
		t.Fatal("supervisor called for a workspace without a slot")
	}
	sup.err = errors.New("native supervisor not reachable")
	if err := n.Stop(context.Background(), decode(t, `{"workspace_id":13}`)); err == nil {
		t.Fatal("supervisor error swallowed")
	}
	kp.wipeErr = errors.New("processes of uid 405 keep coming back")
	kp.set(native.SlotState{Slot: 2, Known: true, ClaimedBy: "13"})
	if _, err := n.Delete(context.Background(), decode(t, `{"workspace_id":13}`)); err == nil {
		t.Fatal("wipe error swallowed")
	}
	if _, ok := n.Slots.Lookup("13"); !ok {
		t.Fatal("a failed delete must keep the slot (its files are still there)")
	}
}

// Finding (workspace 618): the host was stopped while workspace.delete
// waited for root's wipe ("native slot 1: context canceled"). Root finished
// the wipe anyway, but the assignment stayed, so the slot counted as taken
// forever. A delete whose wipe call fails while root reports the slot wiped
// and unheld now just drops the assignment; and ReleaseStale (host start)
// drops such assignments without any delete.
func TestNativeRuntimeReleasesSlotsRootAlreadyWiped(t *testing.T) {
	kp := &fakeKeeper{}
	n := &NativeRuntime{Supervisor: one(&fakeSupervisor{}), Pool: kp.pool(3), Slots: testSlots(t), Keeper: kp, Installer: &fakeInstaller{}, Egress: egress.New([]byte("k"), ""), ProxyPort: 47821}
	n.Slots.Assign("618", Identity{}, []int{1}, nil)
	n.Slots.Assign("622", Identity{}, []int{3}, nil)
	n.Slots.Assign("700", Identity{}, []int{2}, nil)
	kp.set(native.SlotState{Slot: 3, Known: true, ClaimedBy: "622"})
	kp.set(native.SlotState{Slot: 2, Known: true}) // dirty: a wipe is due
	// Slot 1: wiped, unheld (state default). The wipe call itself fails.
	kp.wipeErr = context.Canceled
	if _, err := n.Delete(context.Background(), decode(t, `{"workspace_id":618}`)); err != nil {
		t.Fatalf("delete of an already wiped slot: %v", err)
	}
	if _, ok := n.Slots.Lookup("618"); ok {
		t.Fatal("assignment kept although root wiped the slot")
	}
	// A dirty or held slot is never released on a failed wipe.
	if _, err := n.Delete(context.Background(), decode(t, `{"workspace_id":700}`)); err == nil {
		t.Fatal("failed wipe of a dirty slot reported as success")
	}
	kp.wipeErr = nil

	// ReleaseStale: only the assignment root reports wiped and unheld goes.
	m := testSlots(t)
	m.Assign("618", Identity{}, []int{1}, nil)
	m.Assign("622", Identity{}, []int{3}, nil)
	kp.set(native.SlotState{Slot: 1, Known: true, Clean: true})
	n2 := &NativeRuntime{Supervisor: one(&fakeSupervisor{}), Pool: kp.pool(3), Slots: m, Keeper: kp, Installer: &fakeInstaller{}, Egress: egress.New([]byte("k"), ""), ProxyPort: 47821}
	kp.log = nil
	n2.ReleaseStale(context.Background())
	if _, ok := m.Lookup("618"); ok {
		t.Fatal("stale assignment of a wiped slot kept")
	}
	if s, ok := m.Lookup("622"); !ok || s != 3 {
		t.Fatal("live assignment dropped")
	}
	// Slot 2 is dirty (not free): kept; slot 1 is free: handed back.
	if got := strings.Join(kp.log, ","); got != "remove 1" {
		t.Fatalf("keeper calls %v", got)
	}
}

// The pool grows when a new workspace finds no free slot, and an older
// daemon that can't grow it yields a clear message.
func TestNativeRuntimeGrowsThePool(t *testing.T) {
	kp := &fakeKeeper{}
	sups := map[int]*fakeSupervisor{1: {}, 2: {}, 3: {}}
	n := &NativeRuntime{
		Supervisor: func(i int) SupervisorCaller { return sups[i] },
		Pool:       kp.pool(1), Slots: testSlots(t), Keeper: kp, Installer: &fakeInstaller{}, Egress: egress.New([]byte("k"), ""), ProxyPort: 47821,
	}
	n.Registered(prod317, []string{}, nil)
	start := func(id string) error {
		f := decode(t, nativeStart)
		f["workspace_id"] = id
		_, err := n.Start(context.Background(), f)
		return err
	}
	if err := start("12"); err != nil {
		t.Fatal(err)
	}
	if err := start("13"); err != nil {
		t.Fatal(err)
	}
	if s, _ := n.Slots.Lookup("13"); s != 2 {
		t.Fatalf("13 -> slot %d, want the added slot 2", s)
	}
	if got := strings.Join(kp.log, ","); got != "claim 1 12,add 2,claim 2 13" {
		t.Fatalf("keeper calls %v", got)
	}
	if e := n.Slots.Snapshot()["13"]; e.Owner != prod317 {
		t.Fatalf("assignment owner %+v", e.Owner)
	}
	kp.addErr = fmt.Errorf("%w (unknown op)", native.ErrKeeperOpUnsupported)
	err := start("14")
	if err == nil || !strings.Contains(err.Error(), "all 2 native slots in use and the native daemon can't add more") {
		t.Fatalf("old daemon: %v", err)
	}
	kp.addErr = errors.New("the native slot pool is full (32 slots)")
	if err := start("14"); err == nil || !strings.Contains(err.Error(), "pool is full") {
		t.Fatalf("full pool: %v", err)
	}
}

var (
	prod317  = Identity{Backend: "https://api.clux.space", Host: 317}
	prod400  = Identity{Backend: "https://api.clux.space", Host: 400}
	other317 = Identity{Backend: "https://staging.example.test", Host: 317}
)

// Deletes that happened while the Mac was off: the backend's list at
// registration decides. Only assignments recorded for this very backend and
// host and missing from the list are wiped -- and only when a registration
// at least PendingWipeDelay after the first miss still misses them and the
// workspace is not running; another host's or backend's (even with the same
// host id) and not yet adopted ones are left alone; no list means no wipe.
func TestNativeRuntimeReconcile(t *testing.T) {
	kp := &fakeKeeper{}
	clock := time.Date(2026, 12, 14, 22, 0, 0, 0, time.UTC)
	n := &NativeRuntime{Supervisor: one(&fakeSupervisor{}), Pool: kp.pool(7), Slots: testSlots(t), Keeper: kp, Installer: &fakeInstaller{}, Egress: egress.New([]byte("k"), ""), ProxyPort: 47821,
		Now: func() time.Time { return clock }}
	stamped := Identity{Backend: prod317.Backend}
	n.Slots.Assign("10", prod317, []int{1}, nil)  // ours, still exists
	n.Slots.Assign("11", prod317, []int{2}, nil)  // ours, deleted while away
	n.Slots.Assign("12", prod400, []int{3}, nil)  // another host of this backend
	n.Slots.Assign("13", stamped, []int{4}, nil)  // older entry, on the list
	n.Slots.Assign("14", stamped, []int{5}, nil)  // older entry, not on the list
	n.Slots.Assign("16", other317, []int{6}, nil) // same host id, another backend
	for i, id := range []string{"10", "11", "12", "13", "14", "16"} {
		kp.set(native.SlotState{Slot: i + 1, Known: true, ClaimedBy: id})
	}
	before := n.Slots.Snapshot()

	n.Registered(prod317, nil, before) // older backend: no list
	n.Reconcile(context.Background(), nil, before)
	if n.Slots.Held() != 6 || len(kp.log) != 0 {
		t.Fatalf("no list must change nothing: held %d, calls %v", n.Slots.Held(), kp.log)
	}
	list := []string{"10", "13"}
	reconcile := func() {
		before := n.Slots.Snapshot()
		n.Registered(prod317, list, before)
		n.Reconcile(context.Background(), list, before)
	}
	reconcile()
	if _, ok := n.Slots.Lookup("11"); !ok || strings.Contains(strings.Join(kp.log, ","), "wipe") {
		t.Fatalf("the first miss must not wipe: %v", kp.log)
	}
	if _, ok := n.Slots.MissingSince("11"); !ok {
		t.Fatal("first miss not recorded")
	}
	clock = clock.Add(PendingWipeDelay - time.Minute)
	reconcile()
	if strings.Contains(strings.Join(kp.log, ","), "wipe") {
		t.Fatalf("wiped before the delay: %v", kp.log)
	}
	clock = clock.Add(2 * time.Minute)
	reconcile()
	if _, ok := n.Slots.Lookup("11"); ok {
		t.Fatal("deleted workspace's slot kept")
	}
	for _, id := range []string{"10", "12", "13", "14", "16"} {
		if _, ok := n.Slots.Lookup(id); !ok {
			t.Fatalf("workspace %s lost its slot", id)
		}
	}
	if e := n.Slots.Snapshot()["13"]; e.Owner != prod317 {
		t.Fatal("an older entry on the list must be adopted by this host")
	}
	if e := n.Slots.Snapshot()["14"]; e.Owner != stamped {
		t.Fatal("an older entry not on the list must stay unadopted")
	}
	// Idle slots go back to root (7, never used, at the first reconcile).
	if got := strings.Join(kp.log, ","); got != "remove 7,wipe 2 11,remove 2" {
		t.Fatalf("keeper calls %v", got)
	}
	// An assignment made after the snapshot is never touched.
	kp.log = nil
	kp.slots = append(kp.slots, 7)
	n.Slots.Assign("15", prod317, []int{7}, nil)
	kp.set(native.SlotState{Slot: 7, Known: true, ClaimedBy: "15"})
	n.Reconcile(context.Background(), list, before)
	if _, ok := n.Slots.Lookup("15"); !ok || strings.Contains(strings.Join(kp.log, ","), "wipe") {
		t.Fatalf("new assignment touched: %v", kp.log)
	}
}

// A workspace that is back on the list loses its pending wipe; one that
// still runs is never wiped; one root already wiped is released at once.
func TestNativeRuntimeReconcileSafetyNet(t *testing.T) {
	kp := &fakeKeeper{}
	clock := time.Date(2026, 12, 14, 22, 0, 0, 0, time.UTC)
	sups := map[int]*fakeSupervisor{1: {}, 2: {}, 3: {}}
	n := &NativeRuntime{Supervisor: func(i int) SupervisorCaller { return sups[i] }, Pool: kp.pool(3), Slots: testSlots(t), Keeper: kp, Installer: &fakeInstaller{}, Egress: egress.New([]byte("k"), ""), ProxyPort: 47821,
		Now: func() time.Time { return clock }}
	n.Slots.Assign("5", prod317, []int{1}, nil)  // its supervisor reports 5 running
	n.Slots.Assign("20", prod317, []int{2}, nil) // briefly missing, then back
	n.Slots.Assign("30", prod317, []int{3}, nil) // root already wiped it
	kp.set(native.SlotState{Slot: 1, Known: true, ClaimedBy: "5"})
	kp.set(native.SlotState{Slot: 2, Known: true, ClaimedBy: "20"})
	reg := func(list []string) {
		before := n.Slots.Snapshot()
		n.Registered(prod317, list, before)
		n.Reconcile(context.Background(), list, before)
	}
	reg([]string{})
	if _, ok := n.Slots.Lookup("30"); ok {
		t.Fatal("an assignment of a slot root already wiped must go at once")
	}
	reg([]string{"20"})
	if _, ok := n.Slots.MissingSince("20"); ok {
		t.Fatal("back on the list: pending wipe kept")
	}
	clock = clock.Add(time.Hour)
	reg([]string{"20"})
	if _, ok := n.Slots.Lookup("5"); !ok {
		t.Fatal("a running workspace was wiped")
	}
	if strings.Contains(strings.Join(kp.log, ","), "wipe") {
		t.Fatalf("wiped: %v", kp.log)
	}
}

// Workspace ids are only unique within one backend: after a login to
// another backend (or as another host), commands for a colliding id never
// reach the files of the earlier workspace of that id. Older assignments
// are stamped with the backend the agent was logged in to and are that
// backend's only, list or not.
func TestNativeRuntimeRefusesOtherOwnersAssignments(t *testing.T) {
	kp := &fakeKeeper{}
	sup := &fakeSupervisor{}
	n := &NativeRuntime{Supervisor: one(sup), Pool: kp.pool(3), Slots: testSlots(t), Keeper: kp, Installer: &fakeInstaller{}, Egress: egress.New([]byte("k"), ""), ProxyPort: 47821}
	n.Slots.Assign("12", prod317, []int{1}, nil)
	n.Slots.Assign("14", Identity{}, []int{2}, nil)
	if c, err := n.Slots.StampLegacy(prod317.Backend); err != nil || c != 1 {
		t.Fatalf("stamped %d %v", c, err)
	}
	kp.set(native.SlotState{Slot: 1, Known: true, ClaimedBy: "12"})
	kp.set(native.SlotState{Slot: 2, Known: true, ClaimedBy: "14"})

	for _, list := range [][]string{{"12", "14"}, nil} { // with a list, and an older backend without
		n.Registered(other317, list, n.Slots.Snapshot())
		f := decode(t, nativeStart) // workspace 12
		if _, err := n.Start(context.Background(), f); err == nil || !strings.Contains(err.Error(), "belongs to another clux backend") {
			t.Fatalf("start of a colliding id: %v", err)
		}
		f["workspace_id"] = "14"
		if _, err := n.Start(context.Background(), f); err == nil {
			t.Fatal("another backend started a stamped older assignment")
		}
		if err := n.Stop(context.Background(), decode(t, `{"workspace_id":12}`)); err != nil {
			t.Fatal(err)
		}
		if st, err := n.Status(context.Background(), decode(t, `{"workspace_id":12}`)); err != nil || st["running"] != false {
			t.Fatalf("status %v %v", st, err)
		}
		for _, id := range []string{"12", "14"} {
			if res, err := n.Delete(context.Background(), decode(t, `{"workspace_id":`+id+`}`)); err != nil || res["freed_storage_gb"] != 0 {
				t.Fatalf("delete %s: %v %v", id, res, err)
			}
			if _, ok := n.Slots.Lookup(id); !ok {
				t.Fatalf("workspace %s's slot released by another backend's delete", id)
			}
		}
	}
	for _, r := range sup.reqs {
		t.Fatalf("supervisor reached: %+v", r)
	}
	if strings.Contains(strings.Join(kp.log, ","), "wipe") {
		t.Fatalf("keeper wiped: %v", kp.log)
	}
	if e, _ := n.Slots.Entry("14"); e.Owner.Backend != prod317.Backend {
		t.Fatal("owner changed")
	}
	// Its own backend (any host, until one adopts it) may use it.
	n.Registered(prod317, nil, nil)
	if err := n.Stop(context.Background(), decode(t, `{"workspace_id":14}`)); err != nil || len(sup.reqs) != 1 {
		t.Fatalf("stamped entry's own backend: %v %d", err, len(sup.reqs))
	}
}

// Finding: an assignment whose slot root has removed wedged its workspace
// ("no slot N" on every start). Starts drop it and assign another; the
// startup sweep drops it too.
func TestNativeRuntimeRecoversRemovedSlots(t *testing.T) {
	kp := &fakeKeeper{}
	n := &NativeRuntime{Supervisor: one(&fakeSupervisor{}), Pool: kp.pool(2), Slots: testSlots(t), Keeper: kp, Installer: &fakeInstaller{}, Egress: egress.New([]byte("k"), ""), ProxyPort: 47821}
	n.Registered(prod317, []string{}, nil)
	n.Slots.Assign("12", prod317, []int{5}, nil) // slot 5 is not in the pool
	f := decode(t, nativeStart)
	if _, err := n.Start(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	if s, _ := n.Slots.Lookup("12"); s != 1 {
		t.Fatalf("12 -> slot %d, want a slot of the pool", s)
	}
	// Removed between the pool read and the claim.
	kp.claimGone = map[int]bool{2: true}
	n.Slots.Release("12")
	n.Slots.Assign("13", prod317, []int{1}, nil)
	kp.set(native.SlotState{Slot: 1, Known: true, ClaimedBy: "13"})
	n.Slots.Assign("12", prod317, []int{2}, nil)
	if _, err := n.Start(context.Background(), f); err != nil {
		t.Fatalf("start after the claim found no slot: %v", err)
	}
	if !strings.Contains(strings.Join(kp.log, ","), "claim 2 12,add 2,claim 2 12") {
		t.Fatalf("removed slot not replaced: %v", kp.log)
	}
	// Startup sweep.
	m := testSlots(t)
	m.Assign("20", prod317, []int{9}, nil)
	n2 := &NativeRuntime{Supervisor: one(&fakeSupervisor{}), Pool: kp.pool(2), Slots: m, Keeper: kp, Installer: &fakeInstaller{}, Egress: egress.New([]byte("k"), ""), ProxyPort: 47821}
	n2.ReleaseStale(context.Background())
	if _, ok := m.Lookup("20"); ok {
		t.Fatal("assignment of a removed slot kept")
	}
}

// The backend's pending-delete flush (after registering) sends deletes the
// host may already have handled (a reconcile, an earlier delete whose answer
// was lost): those must answer ok, not fail and be retried 10 times.
func TestNativeDeleteIsIdempotent(t *testing.T) {
	kp := &fakeKeeper{}
	n := &NativeRuntime{Supervisor: one(&fakeSupervisor{}), Pool: kp.pool(2), Slots: testSlots(t), Keeper: kp, Installer: &fakeInstaller{}, Egress: egress.New([]byte("k"), ""), ProxyPort: 47821}
	clock := time.Now()
	n.Now = func() time.Time { return clock }
	n.Registered(prod317, []string{}, nil)
	n.Slots.Assign("11", prod317, []int{2}, nil)
	kp.set(native.SlotState{Slot: 2, Known: true, ClaimedBy: "11"})
	n.Reconcile(context.Background(), []string{}, n.Slots.Snapshot())
	clock = clock.Add(PendingWipeDelay)
	n.Reconcile(context.Background(), []string{}, n.Slots.Snapshot())
	if _, ok := n.Slots.Lookup("11"); ok {
		t.Fatal("not reconciled")
	}
	h := New(context.Background(), nil, NewResults(), Options{Runtimes: map[string]Runtime{RuntimeNativeMacOS: n}})
	for i := 0; i < 2; i++ {
		res, err := h.dispatch(context.Background(), "workspace.delete", decode(t, `{"runtime":"native_macos","workspace_id":11}`))
		if err != nil || res["freed_storage_gb"] != 0 {
			t.Fatalf("delete #%d of an already wiped workspace: %v %v", i+1, res, err)
		}
	}
}

// Capacity: up to MaxSlots when root's daemon grows the pool, else the
// installed slots nobody holds.
func TestNativeRuntimeFreeCapacity(t *testing.T) {
	kp := &fakeKeeper{}
	clock := time.Now()
	n := &NativeRuntime{Supervisor: one(&fakeSupervisor{}), Pool: kp.pool(3), Slots: testSlots(t), Keeper: kp, Installer: &fakeInstaller{}, Egress: egress.New([]byte("k"), ""), ProxyPort: 47821,
		Now: func() time.Time { return clock }}
	n.Slots.Assign("12", prod317, []int{1}, nil)
	kp.poolErr = fmt.Errorf("%w (no slot 0)", native.ErrKeeperOpUnsupported)
	n.ProbePool(context.Background())
	if got := n.FreeCapacity(); got != 2 {
		t.Fatalf("old daemon: free %d, want 2", got)
	}
	// Finding: probed only once at start, a keeper that came up later (or
	// was updated) was never noticed. It is asked again, rate-limited.
	kp.poolErr = nil
	if got := n.FreeCapacity(); got != 2 {
		t.Fatalf("re-probed within the rate limit: free %d", got)
	}
	clock = clock.Add(probeEvery)
	if got := n.FreeCapacity(); got != native.MaxSlots-1 {
		t.Fatalf("elastic after a re-probe: free %d", got)
	}
}

// fakeKeeper models root's slot keeper: slots are wiped and free unless
// states says otherwise.
type fakeKeeper struct {
	states    map[int]native.SlotState
	wipeErr   error
	addErr    error
	poolErr   error
	log       []string
	slots     []int
	claimGone map[int]bool // Claim answers "no such slot" (removed meanwhile)
}

func (f *fakeKeeper) inPool(n int) bool {
	if f.slots == nil {
		return true
	}
	for _, s := range f.slots {
		if s == n {
			return true
		}
	}
	return false
}

func (f *fakeKeeper) Pool(context.Context) (native.PoolInfo, error) {
	if f.poolErr != nil {
		return native.PoolInfo{}, f.poolErr
	}
	return native.PoolInfo{Slots: len(f.slots), Max: native.MaxSlots}, nil
}

// pool sets the installed slots to 1..n and returns NativeRuntime.Pool.
func (f *fakeKeeper) pool(n int) func() ([]int, error) {
	f.slots = nil
	for i := 1; i <= n; i++ {
		f.slots = append(f.slots, i)
	}
	return func() ([]int, error) { return append([]int(nil), f.slots...), nil }
}

func (f *fakeKeeper) AddSlot(context.Context) (native.Slot, error) {
	if f.addErr != nil {
		return native.Slot{}, f.addErr
	}
	n := 1
	for ; ; n++ {
		taken := false
		for _, s := range f.slots {
			taken = taken || s == n
		}
		if !taken {
			break
		}
	}
	f.slots = append(f.slots, n)
	f.log = append(f.log, fmt.Sprintf("add %d", n))
	return native.Slot{N: n, User: native.SlotUser(n), UID: 430 + n, GID: 430 + n}, nil
}

func (f *fakeKeeper) RemoveSlot(_ context.Context, n int) error {
	f.log = append(f.log, fmt.Sprintf("remove %d", n))
	for i, s := range f.slots {
		if s == n {
			f.slots = append(f.slots[:i], f.slots[i+1:]...)
			return nil
		}
	}
	return fmt.Errorf("no slot %d", n)
}

func (f *fakeKeeper) state(n int) native.SlotState {
	if st, ok := f.states[n]; ok {
		return st
	}
	return native.SlotState{Slot: n, Known: true, Clean: true}
}

func (f *fakeKeeper) set(st native.SlotState) {
	if f.states == nil {
		f.states = map[int]native.SlotState{}
	}
	f.states[st.Slot] = st
}

func (f *fakeKeeper) State(_ context.Context, n int) (native.SlotState, error) {
	if !f.inPool(n) {
		return native.SlotState{}, fmt.Errorf("%w: slot %d", native.ErrNoSuchSlot, n)
	}
	return f.state(n), nil
}

func (f *fakeKeeper) Claim(_ context.Context, n int, id string) error {
	f.log = append(f.log, fmt.Sprintf("claim %d %s", n, id))
	if f.claimGone[n] || !f.inPool(n) {
		delete(f.claimGone, n)
		for i, s := range f.slots {
			if s == n {
				f.slots = append(f.slots[:i], f.slots[i+1:]...)
				break
			}
		}
		return fmt.Errorf("%w: slot %d", native.ErrNoSuchSlot, n)
	}
	st := f.state(n)
	switch {
	case st.ClaimedBy == id:
		return nil
	case st.ClaimedBy != "" || st.Busy || st.Known && !st.Clean:
		return fmt.Errorf("slot %d not claimable: %+v", n, st)
	}
	st.Known, st.ClaimedBy, st.Clean = true, id, false
	f.set(st)
	return nil
}

func (f *fakeKeeper) Wipe(_ context.Context, n int, id string) (int64, error) {
	f.log = append(f.log, fmt.Sprintf("wipe %d %s", n, id))
	if f.wipeErr != nil {
		return 0, f.wipeErr
	}
	if st := f.state(n); st.ClaimedBy != "" && st.ClaimedBy != id {
		return 0, fmt.Errorf("slot %d held by %s", n, st.ClaimedBy)
	}
	f.set(native.SlotState{Slot: n, Known: true, Clean: true})
	return 3 << 30, nil
}

// Finding: a slot went to the next workspace without root removing what
// the previous agent left (crontab, launchd jobs, processes). A new
// workspace only gets a slot root reports wiped; a slot root has not wiped
// since its last holder is wiped first; slots root reports held or busy,
// or whose wipe fails, are skipped.
func TestNativeRuntimeReusesOnlyRootWipedSlots(t *testing.T) {
	kp := &fakeKeeper{}
	kp.set(native.SlotState{Slot: 1, Known: true, ClaimedBy: "99"}) // held (host map lost)
	kp.set(native.SlotState{Slot: 2, Known: true, Clean: true, Busy: true})
	kp.set(native.SlotState{Slot: 3, Known: true}) // released, never wiped
	sups := map[int]*fakeSupervisor{1: {}, 2: {}, 3: {}, 4: {}}
	n := &NativeRuntime{
		Supervisor: func(i int) SupervisorCaller { return sups[i] },
		Pool:       kp.pool(4), Slots: testSlots(t), Keeper: kp, Installer: &fakeInstaller{}, Egress: egress.New([]byte("k"), ""), ProxyPort: 47821,
	}
	start := func(id string) error {
		f := decode(t, nativeStart)
		f["workspace_id"] = id
		_, err := n.Start(context.Background(), f)
		return err
	}
	if err := start("12"); err != nil {
		t.Fatal(err)
	}
	if s, _ := n.Slots.Lookup("12"); s != 3 {
		t.Fatalf("12 -> slot %d, want 3 (after a wipe)", s)
	}
	if strings.Join(kp.log, ",") != "wipe 3 ,claim 3 12" {
		t.Fatalf("keeper calls %v", kp.log)
	}

	// A dirty slot whose wipe fails is never handed out.
	kp.log = nil
	kp.set(native.SlotState{Slot: 4, Known: true})
	kp.wipeErr = errors.New("wipe failed")
	kp.addErr = errors.New("no more slots")
	if err := start("13"); err == nil {
		t.Fatal("got a slot although the only candidate could not be wiped")
	}
	kp.wipeErr, kp.addErr = nil, nil

	// A pre-keeper slot holding only this workspace's files is continued
	// (Claim adopts), without a wipe.
	kp.log = nil
	kp.set(native.SlotState{Slot: 4})
	sups[4].resident = []string{"14"}
	if err := start("14"); err != nil {
		t.Fatal(err)
	}
	if s, _ := n.Slots.Lookup("14"); s != 4 || strings.Contains(strings.Join(kp.log, ","), "wipe") {
		t.Fatalf("14 -> slot %d, calls %v", s, kp.log)
	}
}

func one(s SupervisorCaller) func(int) SupervisorCaller {
	return func(int) SupervisorCaller { return s }
}

func testSlots(t *testing.T) *SlotMap {
	t.Helper()
	m, err := LoadSlotMap(filepath.Join(t.TempDir(), "native-slots.json"))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// Each workspace gets a slot of its own for its whole life; with all slots
// held, the pool grows.
func TestNativeRuntimeAssignsSlots(t *testing.T) {
	sups := map[int]*fakeSupervisor{1: {}, 2: {resident: []string{"77"}}, 3: {}, 4: {}}
	path := filepath.Join(t.TempDir(), "native-slots.json")
	slots, _ := LoadSlotMap(path)
	kp := &fakeKeeper{}
	n := &NativeRuntime{
		Supervisor: func(i int) SupervisorCaller { return sups[i] },
		Pool:       kp.pool(3), Slots: slots, Keeper: kp, Installer: &fakeInstaller{}, Egress: egress.New([]byte("k"), ""), ProxyPort: 47821,
	}
	start := func(id string) error {
		f := decode(t, nativeStart)
		f["workspace_id"] = id
		_, err := n.Start(context.Background(), f)
		return err
	}
	if err := start("12"); err != nil {
		t.Fatal(err)
	}
	if err := start("13"); err != nil { // slot 2 holds another workspace's files: skipped
		t.Fatal(err)
	}
	if s, _ := slots.Lookup("12"); s != 1 {
		t.Fatalf("12 -> slot %d", s)
	}
	if s, _ := slots.Lookup("13"); s != 3 {
		t.Fatalf("13 -> slot %d, want 3", s)
	}
	if err := start("12"); err != nil { // restart keeps the slot
		t.Fatal(err)
	}
	if s, _ := slots.Lookup("12"); s != 1 {
		t.Fatal("restart moved the workspace")
	}
	if err := start("14"); err != nil {
		t.Fatalf("full pool must grow: %v", err)
	}
	if s, _ := slots.Lookup("14"); s != 4 {
		t.Fatalf("14 -> slot %d, want the added slot 4", s)
	}
	for i, sup := range sups {
		for _, r := range sup.reqs {
			if r.Op == supervisor.OpStart && i != 4 && (i == 1) != (r.WorkspaceID == "12") {
				t.Fatalf("slot %d got start of workspace %s", i, r.WorkspaceID)
			}
			if r.Op == supervisor.OpStart && i == 2 {
				t.Fatal("slot holding another workspace's files got a start")
			}
		}
	}
	// Persisted: a restarted host agent keeps the assignments.
	again, err := LoadSlotMap(path)
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := again.Lookup("13"); s != 3 || again.Held() != 3 {
		t.Fatalf("reloaded: 13 -> %d, held %d", s, again.Held())
	}
}

func TestWorkspaceIDField(t *testing.T) {
	if id, err := workspaceIDField(decode(t, `{"workspace_id":42}`)); err != nil || id != "42" {
		t.Fatalf("%q %v", id, err)
	}
	if id, _ := workspaceIDField(decode(t, `{"workspace_id":"ab-1"}`)); id != "ab-1" {
		t.Fatalf("%q", id)
	}
	for _, bad := range []string{`{}`, `{"workspace_id":1.5}`, `{"workspace_id":-1}`, `{"workspace_id":""}`} {
		if _, err := workspaceIDField(decode(t, bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}
