package hostsession

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"

	"github.com/eduardkumskyi/clux-cli/internal/egress"
	"github.com/eduardkumskyi/clux-cli/internal/native"
	"github.com/eduardkumskyi/clux-cli/internal/sidecarrt"
	"github.com/eduardkumskyi/clux-cli/internal/supervisor"
)

// SupervisorCaller is the slice of supervisor.Client the native runtime
// uses (an interface so tests can fake the agent-user daemons).
type SupervisorCaller interface {
	Call(ctx context.Context, req supervisor.Request) (supervisor.Response, error)
}

// SlotKeeper is the slice of native.KeeperClient (root's slot keeper) the
// native runtime uses.
type SlotKeeper interface {
	State(ctx context.Context, slot int) (native.SlotState, error)
	Claim(ctx context.Context, slot int, id string) error
	Wipe(ctx context.Context, slot int, id string) (int64, error)
	AddSlot(ctx context.Context) (native.Slot, error)
	RemoveSlot(ctx context.Context, slot int) error
}

// RuntimeInstaller is the slice of sidecarrt.Installer the native runtime
// uses.
type RuntimeInstaller interface {
	Ensure(ctx context.Context, b sidecarrt.Bundle, inUse []string) (sidecarrt.Runtime, error)
}

// NativeRuntime runs each workspace as its own agent user ("slot", see
// internal/native) via that slot's supervisor (`clux native supervise
// --slot n`). The owner side does what needs the owner's rights: assigning
// slots, installing the sidecar runtime (needs the host PAT) and the
// egress proxy the workspace's traffic is forced through. Slot reuse is
// root's call: a slot goes to a new workspace only when root's slot keeper
// reports it wiped (or wipes it first), and a deleted workspace's slot is
// freed only after root wiped it -- the slot's supervisor shares the agent's
// uid, so its own cleanup can't be trusted to remove the agent.
//
// The pool is elastic: a workspace that finds no free slot has root add one
// (native.KeeperOpAddSlot), and slots nobody holds any more are handed
// back (shrink) down to native.MinSlots.
type NativeRuntime struct {
	// Supervisor returns slot n's supervisor client.
	Supervisor func(slot int) SupervisorCaller
	// Pool lists the installed slot numbers (read fresh: root changes them).
	Pool      func() ([]int, error)
	Slots     *SlotMap
	Keeper    SlotKeeper
	Installer RuntimeInstaller
	Egress    *egress.Proxy
	ProxyPort int
	// HostID is the backend host this agent is registered as (0: not yet);
	// assignments record it (see SlotMap).
	HostID func() int64
	Logf   func(string, ...any)

	// poolMu serializes changes of who holds which slot with growing and
	// shrinking the pool: an assignment not yet claimed at root looks
	// exactly like a stale one.
	poolMu sync.Mutex
	// reconciling: a Reconcile is running (one at a time).
	reconciling atomic.Bool
}

func (n *NativeRuntime) logf(format string, args ...any) {
	if n.Logf != nil {
		n.Logf(format, args...)
	}
}

func (n *NativeRuntime) hostID() int64 {
	if n.HostID == nil {
		return 0
	}
	return n.HostID()
}

// Start implements Runtime. Docker-only fields (image, volume_name, cpu and
// memory limits) are ignored.
func (n *NativeRuntime) Start(ctx context.Context, frame map[string]any) (map[string]any, error) {
	id, err := n.id(frame)
	if err != nil {
		return nil, err
	}
	bundle, err := sidecarrt.BundleFromFrame(frame["sidecar_bundle"])
	if err != nil {
		return nil, err
	}
	secret := stringField(frame, "hmac_secret")
	if secret == "" {
		return nil, errors.New("hmac_secret is required")
	}
	if n.Keeper == nil {
		return nil, errors.New("native runtime: no slot keeper")
	}
	slot, err := n.assign(ctx, id)
	if err != nil {
		return nil, err
	}
	sup := n.Supervisor(slot)
	// The policy is in place before the sidecar exists, so its very first
	// request is already checked. A start without "egress" keeps what the
	// proxy remembers for the workspace (else: empty allow list).
	pol, known := n.Egress.Policy(id)
	if v, ok := frame["egress"]; ok || !known {
		pol = egress.PolicyFromFrame(v)
	}
	if err := n.Egress.SetPolicy(id, pol); err != nil {
		return nil, err
	}
	rt, err := n.Installer.Ensure(ctx, bundle, n.runtimesInUse(ctx))
	if err != nil {
		return nil, err
	}
	resp, err := sup.Call(ctx, supervisor.Request{
		Op:             supervisor.OpStart,
		WorkspaceID:    id,
		HMACSecret:     secret,
		GithubCloneURL: stringField(frame, "github_clone_url"),
		ProxyURL:       n.Egress.URL(id, n.ProxyPort),
		BackendURL:     backendURLField(frame),
		Runtime: &supervisor.RuntimeSpec{
			Version: rt.Version, Dir: rt.Dir, Python: rt.Python, Sidecar: rt.Sidecar, Claude: rt.Claude,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("native slot %d: %w", slot, err)
	}
	return map[string]any{"sidecar_port": resp.SidecarPort}, nil
}

// assign returns id's slot, claimed at root, growing the pool when no
// slot is free.
func (n *NativeRuntime) assign(ctx context.Context, id string) (int, error) {
	n.poolMu.Lock()
	defer n.poolMu.Unlock()
	usable := func(slot int) bool { return n.usable(ctx, slot, id) }
	pool, err := n.pool()
	if err != nil {
		return 0, err
	}
	slot, ok, err := n.Slots.Assign(id, n.hostID(), pool, usable)
	if err != nil {
		return 0, err
	}
	if !ok {
		added, err := n.Keeper.AddSlot(ctx)
		if errors.Is(err, native.ErrKeeperOpUnsupported) {
			return 0, fmt.Errorf("all %d native slots in use and the native daemon can't add more: run `clux update` (or `sudo clux native install --slots %d`), or delete a native workspace", len(pool), len(pool)+1)
		}
		if err != nil {
			return 0, fmt.Errorf("no free native slot, and adding one failed: %w", err)
		}
		n.logf("native: added slot %d (%s) for workspace %s", added.N, added.User, id)
		if slot, ok, err = n.Slots.Assign(id, n.hostID(), []int{added.N}, usable); err != nil {
			return 0, err
		}
		if !ok {
			return 0, fmt.Errorf("the new native slot %d is not ready (its supervisor does not answer yet); try again", added.N)
		}
	}
	if err := n.Keeper.Claim(ctx, slot, id); err != nil {
		return 0, fmt.Errorf("native slot %d: %w", slot, err)
	}
	return slot, nil
}

func (n *NativeRuntime) pool() ([]int, error) {
	if n.Pool == nil {
		return nil, errors.New("native runtime: no slot pool")
	}
	return n.Pool()
}

// usable vets a free slot for workspace id: its supervisor answers, no
// other workspace's files are in it (e.g. the assignments file was lost),
// and root's keeper reports it wiped -- or wipes it now, when nobody holds
// it but root has not wiped it since its last workspace (or ever).
func (n *NativeRuntime) usable(ctx context.Context, slot int, id string) bool {
	st, err := n.Supervisor(slot).Call(ctx, supervisor.Request{Op: supervisor.OpStatus})
	if err != nil {
		return false
	}
	for _, r := range st.Resident {
		if r != id {
			return false
		}
	}
	ks, err := n.Keeper.State(ctx, slot)
	switch {
	case err != nil || ks.Busy:
		return false
	case ks.Free() || ks.ClaimedBy == id:
		return true
	case ks.ClaimedBy != "":
		return false
	case !ks.Known && len(st.Resident) == 1:
		return true // this workspace's own files, from before the keeper: Claim adopts
	}
	if _, err := n.Keeper.Wipe(ctx, slot, ""); err != nil {
		return false
	}
	return true
}

// runtimesInUse lists the runtime versions running sidecars use (kept by
// the installer's pruning).
func (n *NativeRuntime) runtimesInUse(ctx context.Context) []string {
	var inUse []string
	pool, _ := n.pool()
	for _, slot := range pool {
		st, err := n.Supervisor(slot).Call(ctx, supervisor.Request{Op: supervisor.OpStatus})
		if err != nil {
			continue
		}
		for _, w := range st.Workspaces {
			if w.Running {
				inUse = append(inUse, w.RuntimeVersion)
			}
		}
	}
	return inUse
}

// Stop implements Runtime. The egress policy and the slot are kept for the
// next start; a workspace that never got a slot has nothing to stop.
func (n *NativeRuntime) Stop(ctx context.Context, frame map[string]any) error {
	id, err := n.id(frame)
	if err != nil {
		return err
	}
	slot, ok := n.Slots.Lookup(id)
	if !ok {
		return nil
	}
	_, err = n.Supervisor(slot).Call(ctx, supervisor.Request{Op: supervisor.OpStop, WorkspaceID: id})
	return err
}

// Delete implements Runtime: root's slot keeper wipes the slot (the
// supervisor, which shares the agent's uid, is not asked), then the slot is
// freed and, if the pool has more than it needs, handed back to root. A
// failed wipe keeps the slot assigned -- unless root reports the slot wiped
// and held by nobody: a wipe outlives a caller that gave up (the host was
// stopped mid-delete), and then only the assignment is left to drop.
func (n *NativeRuntime) Delete(ctx context.Context, frame map[string]any) (map[string]any, error) {
	id, err := n.id(frame)
	if err != nil {
		return nil, err
	}
	freed, err := n.wipeAndRelease(ctx, id)
	if err != nil {
		return nil, err
	}
	n.Egress.Forget(id)
	n.shrink(ctx)
	return map[string]any{"freed_storage_gb": int(freed >> 30)}, nil
}

func (n *NativeRuntime) wipeAndRelease(ctx context.Context, id string) (int64, error) {
	slot, ok := n.Slots.Lookup(id)
	if !ok {
		return 0, nil
	}
	if n.Keeper == nil {
		return 0, errors.New("native runtime: no slot keeper")
	}
	freed, err := n.Keeper.Wipe(ctx, slot, id)
	if err != nil {
		st, serr := n.Keeper.State(context.WithoutCancel(ctx), slot)
		if serr != nil || !st.Free() {
			return 0, fmt.Errorf("native slot %d: %w", slot, err)
		}
		n.logf("native: slot %d of workspace %s is already wiped and held by nobody (%v); releasing it", slot, id, err)
	}
	n.poolMu.Lock()
	defer n.poolMu.Unlock()
	if cur, ok := n.Slots.Lookup(id); ok && cur == slot {
		if err := n.Slots.Release(id); err != nil {
			return freed, err
		}
	}
	return freed, nil
}

// shrink hands slots nobody holds back to root, highest number first,
// keeping native.MinSlots. Best effort: failures are logged.
func (n *NativeRuntime) shrink(ctx context.Context) {
	if n.Keeper == nil {
		return
	}
	n.poolMu.Lock()
	defer n.poolMu.Unlock()
	pool, err := n.pool()
	if err != nil {
		return
	}
	sort.Sort(sort.Reverse(sort.IntSlice(pool)))
	used := n.Slots.Used()
	left := len(pool)
	for _, slot := range pool {
		if left <= native.MinSlots {
			return
		}
		if used[slot] {
			continue
		}
		st, err := n.Keeper.State(ctx, slot)
		if err != nil || !st.Free() {
			continue // held (another account's agent on this Mac), dirty or busy
		}
		if err := n.Keeper.RemoveSlot(ctx, slot); err != nil {
			if errors.Is(err, native.ErrKeeperOpUnsupported) {
				return
			}
			n.logf("native: removing idle slot %d: %v", slot, err)
			continue
		}
		left--
		n.logf("native: removed idle slot %d; %d slot(s) left", slot, left)
	}
}

// ReleaseStale drops assignments whose slot root reports wiped and held by
// nobody (the workspace's files are gone, so nothing is lost: a later
// start of it assigns a slot again), then shrinks the pool. It needs no
// word from the backend; `clux host start` runs it at startup.
func (n *NativeRuntime) ReleaseStale(ctx context.Context) {
	if n.Keeper == nil {
		return
	}
	n.poolMu.Lock()
	for id, e := range n.Slots.Snapshot() {
		st, err := n.Keeper.State(ctx, e.Slot)
		if err != nil || !st.Free() {
			continue
		}
		if err := n.Slots.Release(id); err != nil {
			n.logf("native: dropping the stale assignment of workspace %s: %v", id, err)
			continue
		}
		n.logf("native: workspace %s held slot %d, which root has already wiped and nobody holds; dropped the stale assignment", id, e.Slot)
	}
	n.poolMu.Unlock()
	n.shrink(ctx)
}

// Reconcile compares the assignments of before (taken before registering)
// with existing, the backend's list of this host's native workspaces at
// registration: an assignment made for this host whose workspace is not on
// the list was deleted while this computer was away (and the delete never
// reached it), so its slot is wiped and handed back. Assignments of other
// hosts (another clux account on this Mac) are never touched; those from
// before hosts were recorded are adopted when on the list and otherwise
// left alone. Then ReleaseStale. existing == nil (an older backend sent no
// list) does nothing.
func (n *NativeRuntime) Reconcile(ctx context.Context, host int64, existing []string, before map[string]SlotEntry) {
	if existing == nil || host <= 0 {
		return
	}
	if !n.reconciling.CompareAndSwap(false, true) {
		return
	}
	defer n.reconciling.Store(false)
	on := make(map[string]bool, len(existing))
	for _, id := range existing {
		on[id] = true
	}
	ids := make([]string, 0, len(before))
	for id := range before {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		e := before[id]
		switch {
		case on[id]:
			if e.Host == 0 {
				_ = n.Slots.SetHost(id, host)
			}
			continue
		case e.Host == 0:
			n.logf("native: workspace %s (slot %d) is not on this host's list; it may belong to another clux account on this Mac, so it is left as is", id, e.Slot)
			continue
		case e.Host != host:
			continue
		}
		if cur, ok := n.Slots.Lookup(id); !ok || cur != e.Slot {
			continue // deleted (or reassigned) since the snapshot
		}
		n.logf("native: workspace %s was deleted while this computer was away; wiping its slot %d", id, e.Slot)
		if _, err := n.wipeAndRelease(ctx, id); err != nil {
			n.logf("native: wiping slot %d of deleted workspace %s failed: %v (retried at the next registration)", e.Slot, id, err)
			continue
		}
		n.Egress.Forget(id)
		n.logf("native: slot %d of deleted workspace %s wiped and released", e.Slot, id)
	}
	n.ReleaseStale(ctx)
}

// Status implements Runtime.
func (n *NativeRuntime) Status(ctx context.Context, frame map[string]any) (map[string]any, error) {
	id, err := n.id(frame)
	if err != nil {
		return nil, err
	}
	slot, ok := n.Slots.Lookup(id)
	if !ok {
		return map[string]any{"running": false}, nil
	}
	st, err := n.Supervisor(slot).Call(ctx, supervisor.Request{Op: supervisor.OpStatus})
	if err != nil {
		return nil, err
	}
	for _, w := range st.Workspaces {
		if w.ID == id {
			return map[string]any{"running": w.Running, "sidecar_port": w.Port}, nil
		}
	}
	return map[string]any{"running": false}, nil
}

func (n *NativeRuntime) id(frame map[string]any) (string, error) {
	id, err := workspaceIDField(frame)
	if err != nil {
		return "", err
	}
	if !egress.ValidWorkspaceID(id) {
		return "", fmt.Errorf("invalid workspace_id %q", id)
	}
	return id, nil
}
