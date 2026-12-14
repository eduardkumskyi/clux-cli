package hostsession

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"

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
	Pool(ctx context.Context) (native.PoolInfo, error)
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
	Logf      func(string, ...any)

	// poolMu serializes changes of who holds which slot with growing and
	// shrinking the pool: an assignment not yet claimed at root looks
	// exactly like a stale one.
	poolMu sync.Mutex
	// reconciling: a Reconcile is running (one at a time).
	reconciling atomic.Bool
	// ident is who this agent is registered as (Registered); assignments
	// record it and only its own are used.
	ident atomic.Pointer[Identity]
	// Now is the clock (tests); nil = time.Now.
	Now func() time.Time
	// elastic: root's daemon grows the pool (answers KeeperOpPool).
	elastic atomic.Bool
	// probedAt (unix nanos): the last ProbePool.
	probedAt atomic.Int64
}

func (n *NativeRuntime) logf(format string, args ...any) {
	if n.Logf != nil {
		n.Logf(format, args...)
	}
}

// PendingWipeDelay: a workspace missing from the backend's list is wiped
// only if a registration at least this long after the first one that
// missed it still misses it (a list that is briefly wrong -- a backend bug,
// a half-restored database -- must not wipe live workspaces).
const PendingWipeDelay = 10 * time.Minute

func (n *NativeRuntime) now() time.Time {
	if n.Now != nil {
		return n.Now()
	}
	return time.Now()
}

func (n *NativeRuntime) identity() Identity {
	if p := n.ident.Load(); p != nil {
		return *p
	}
	return Identity{}
}

// Registered records the registration: who this agent is now (backend,
// host id) and, when the backend sent its list of this host's native
// workspaces (existing != nil), adopts the listed assignments of this
// backend whose host id is not recorded or is an older one of this machine
// (a pre-registration snapshot, before). Call it before the session handles
// any command.
func (n *NativeRuntime) Registered(ident Identity, existing []string, before map[string]SlotEntry) {
	n.ident.Store(&ident)
	if existing == nil || !ident.Known() {
		return
	}
	on := make(map[string]bool, len(existing))
	for _, id := range existing {
		on[id] = true
	}
	for id, e := range before {
		if on[id] && e.Owner.Backend == ident.Backend && e.Owner != ident {
			if err := n.Slots.SetOwner(id, ident); err == nil {
				n.logf("native: workspace %s (slot %d) is on this host's list; recorded as %s host %d", id, e.Slot, ident.Backend, ident.Host)
			}
		}
	}
}

// mine reports whether an assignment may be used by this registration: it
// belongs to this backend and to this host (or to no recorded host yet).
// Before any registration (nothing can send commands then) every entry
// counts as ours.
func (n *NativeRuntime) mine(e SlotEntry) bool {
	p := n.ident.Load()
	if p == nil {
		return true
	}
	return e.Owner.Backend == p.Backend && (e.Owner.Host == p.Host || e.Owner.Host == 0)
}

// FreeCapacity is how many more native workspaces may exist: up to
// native.MaxSlots when root's daemon grows the pool, else the installed
// slots nobody holds.
//
// While the daemon is not known to grow the pool (the keeper may not have
// been up when the agent started), it is asked again, at most every
// probeEvery.
func (n *NativeRuntime) FreeCapacity() int {
	held := n.Slots.Used()
	if !n.elastic.Load() && n.now().UnixNano()-n.probedAt.Load() >= int64(probeEvery) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		n.ProbePool(ctx)
		cancel()
	}
	if n.elastic.Load() {
		return max(native.MaxSlots-len(held), 0)
	}
	pool, err := n.pool()
	if err != nil {
		return 0
	}
	free := 0
	for _, s := range pool {
		if !held[s] {
			free++
		}
	}
	return free
}

// probeEvery rate-limits FreeCapacity's re-probes.
const probeEvery = 30 * time.Second

// ProbePool asks root's daemon whether it grows the pool.
func (n *NativeRuntime) ProbePool(ctx context.Context) {
	if n.Keeper == nil {
		return
	}
	n.probedAt.Store(n.now().UnixNano())
	_, err := n.Keeper.Pool(ctx)
	n.elastic.Store(err == nil)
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
// slot is free. An assignment of another backend/host is refused; one whose
// slot root has removed (it was wiped first, so nothing is lost) is dropped
// and replaced.
func (n *NativeRuntime) assign(ctx context.Context, id string) (int, error) {
	n.poolMu.Lock()
	defer n.poolMu.Unlock()
	for attempt := 0; ; attempt++ {
		slot, err := n.assignOnce(ctx, id)
		if err != nil {
			return 0, err
		}
		err = n.Keeper.Claim(ctx, slot, id)
		if errors.Is(err, native.ErrNoSuchSlot) && attempt == 0 {
			n.logf("native: slot %d of workspace %s is no longer in the pool; assigning another", slot, id)
			if err := n.Slots.Release(id); err != nil {
				return 0, err
			}
			continue
		}
		if err != nil {
			return 0, fmt.Errorf("native slot %d: %w", slot, err)
		}
		return slot, nil
	}
}

// assignOnce returns id's slot (poolMu held), without claiming it.
func (n *NativeRuntime) assignOnce(ctx context.Context, id string) (int, error) {
	pool, err := n.pool()
	if err != nil {
		return 0, err
	}
	if e, ok := n.Slots.Entry(id); ok {
		if !n.mine(e) {
			return 0, fmt.Errorf("workspace id %s on this Mac belongs to another clux backend or host (%s host %d), whose files hold slot %d; it can't be started from here", id, e.Owner.Backend, e.Owner.Host, e.Slot)
		}
		if containsSlot(pool, e.Slot) {
			if e.Owner.Host == 0 {
				_ = n.Slots.SetOwner(id, n.identity())
			}
			return e.Slot, nil
		}
		n.logf("native: slot %d of workspace %s is no longer in the pool; assigning another", e.Slot, id)
		if err := n.Slots.Release(id); err != nil {
			return 0, err
		}
	}
	usable := func(slot int) bool { return n.usable(ctx, slot, id) }
	slot, ok, err := n.Slots.Assign(id, n.identity(), pool, usable)
	if err != nil || ok {
		return slot, err
	}
	added, err := n.Keeper.AddSlot(ctx)
	if errors.Is(err, native.ErrKeeperOpUnsupported) {
		n.elastic.Store(false)
		return 0, fmt.Errorf("all %d native slots in use and the native daemon can't add more: run `clux update` (or `sudo clux native install --slots %d`), or delete a native workspace", len(pool), len(pool)+1)
	}
	if err != nil {
		return 0, fmt.Errorf("no free native slot, and adding one failed: %w", err)
	}
	n.elastic.Store(true)
	n.logf("native: added slot %d (%s) for workspace %s", added.N, added.User, id)
	slot, ok, err = n.Slots.Assign(id, n.identity(), []int{added.N}, usable)
	if err != nil {
		return 0, err
	}
	if !ok {
		return 0, fmt.Errorf("the new native slot %d is not ready (its supervisor does not answer yet); try again", added.N)
	}
	return slot, nil
}

func containsSlot(pool []int, slot int) bool {
	for _, s := range pool {
		if s == slot {
			return true
		}
	}
	return false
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
	case err != nil || ks.Busy || ks.Removing:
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
// next start; a workspace that never got a slot (or whose id here belongs to
// another backend/host) has nothing to stop.
func (n *NativeRuntime) Stop(ctx context.Context, frame map[string]any) error {
	id, err := n.id(frame)
	if err != nil {
		return err
	}
	e, ok := n.Slots.Entry(id)
	if !ok || !n.mine(e) {
		return nil
	}
	_, err = n.Supervisor(e.Slot).Call(ctx, supervisor.Request{Op: supervisor.OpStop, WorkspaceID: id})
	return err
}

// Delete implements Runtime: root's slot keeper wipes the slot (the
// supervisor, which shares the agent's uid, is not asked), then the slot is
// freed and, if the pool has more than it needs, handed back to root. A
// failed wipe keeps the slot assigned -- unless root reports the slot wiped
// and held by nobody (or gone from the pool): a wipe outlives a caller that
// gave up (the host was stopped mid-delete), and then only the assignment
// is left to drop. Idempotent: a workspace without a slot here -- never
// started, already deleted, or an id of another backend/host, whose files
// are not touched -- is deleted with nothing to free.
func (n *NativeRuntime) Delete(ctx context.Context, frame map[string]any) (map[string]any, error) {
	id, err := n.id(frame)
	if err != nil {
		return nil, err
	}
	if e, ok := n.Slots.Entry(id); ok && !n.mine(e) {
		n.logf("native: delete of workspace %s: slot %d holds the workspace of that id of %s host %d; not touched", id, e.Slot, e.Owner.Backend, e.Owner.Host)
		return map[string]any{"freed_storage_gb": 0}, nil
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
		switch {
		case errors.Is(serr, native.ErrNoSuchSlot):
			n.logf("native: slot %d of workspace %s is no longer in the pool; releasing it", slot, id)
		case serr == nil && st.Free():
			n.logf("native: slot %d of workspace %s is already wiped and held by nobody (%v); releasing it", slot, id, err)
		default:
			return 0, fmt.Errorf("native slot %d: %w", slot, err)
		}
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
// keeping native.MinSlots; a slot whose removal failed half-way is retried.
// Best effort: failures are logged.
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
		if err != nil || !st.Removable() {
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
// nobody, or no longer has (the workspace's files are gone, so nothing is
// lost: a later start of it assigns a slot again), then shrinks the pool.
// It needs no word from the backend; `clux host start` runs it at startup.
func (n *NativeRuntime) ReleaseStale(ctx context.Context) {
	if n.Keeper == nil {
		return
	}
	n.ProbePool(ctx)
	n.poolMu.Lock()
	for id, e := range n.Slots.Snapshot() {
		st, err := n.Keeper.State(ctx, e.Slot)
		gone := errors.Is(err, native.ErrNoSuchSlot)
		if !gone && (err != nil || !st.Free()) {
			continue
		}
		if err := n.Slots.Release(id); err != nil {
			n.logf("native: dropping the stale assignment of workspace %s: %v", id, err)
			continue
		}
		if gone {
			n.logf("native: workspace %s held slot %d, which is no longer in the pool; dropped the stale assignment", id, e.Slot)
		} else {
			n.logf("native: workspace %s held slot %d, which root has already wiped and nobody holds; dropped the stale assignment", id, e.Slot)
		}
	}
	n.poolMu.Unlock()
	n.shrink(ctx)
}

// Reconcile compares the assignments of before (taken before registering)
// with existing, the backend's list of this host's native workspaces at
// registration. An assignment recorded for this very backend and host whose
// workspace is not on the list was probably deleted while this computer
// was away (and the delete never reached it). Its slot is released at once
// if root already wiped it (or no longer has it); otherwise the miss is
// recorded, and the slot is wiped and handed back only when a registration
// at least PendingWipeDelay later still misses it and the workspace is not
// running -- so one wrong list can't wipe live workspaces. A workspace
// back on the list clears its record. Assignments of another backend or
// host, and those not yet adopted by a host (Registered), are never
// touched. Then ReleaseStale. existing == nil (an older backend sent no
// list) does nothing. Call Registered first.
func (n *NativeRuntime) Reconcile(ctx context.Context, existing []string, before map[string]SlotEntry) {
	ident := n.identity()
	if existing == nil || !ident.Known() {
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
	now := n.now()
	for _, id := range ids {
		e := before[id]
		if on[id] {
			_ = n.Slots.SetMissing(id, time.Time{})
			continue
		}
		if e.Owner != ident {
			if e.Owner.Host == 0 {
				n.logf("native: workspace %s (slot %d) is not on this host's list and no host of this backend has claimed it; left as is", id, e.Slot)
			}
			continue
		}
		if cur, ok := n.Slots.Entry(id); !ok || cur.Slot != e.Slot || cur.Owner != ident {
			continue // deleted (or reassigned) since the snapshot
		}
		if st, err := n.Keeper.State(ctx, e.Slot); errors.Is(err, native.ErrNoSuchSlot) || err == nil && st.Free() {
			continue // nothing left to wipe: ReleaseStale below drops it
		}
		since, ok := n.Slots.MissingSince(id)
		if !ok {
			_ = n.Slots.SetMissing(id, now)
			n.logf("native: WARNING workspace %s (slot %d) is not on the backend's list of this host's workspaces; its slot will be wiped if a registration at least %s from now still misses it", id, e.Slot, PendingWipeDelay)
			continue
		}
		if waited := now.Sub(since); waited < PendingWipeDelay {
			n.logf("native: workspace %s (slot %d) still missing from the backend's list (for %s); wiping after %s", id, e.Slot, waited.Round(time.Second), PendingWipeDelay)
			continue
		}
		if n.running(ctx, id, e.Slot) {
			n.logf("native: WARNING workspace %s (slot %d) is missing from the backend's list but still running; not wiped", id, e.Slot)
			continue
		}
		n.logf("native: workspace %s was deleted while this computer was away (missing from the backend's list since %s); wiping its slot %d", id, since.Format(time.RFC3339), e.Slot)
		if _, err := n.wipeAndRelease(ctx, id); err != nil {
			n.logf("native: wiping slot %d of deleted workspace %s failed: %v (retried at the next registration)", e.Slot, id, err)
			continue
		}
		n.Egress.Forget(id)
		n.logf("native: slot %d of deleted workspace %s wiped and released", e.Slot, id)
	}
	n.ReleaseStale(ctx)
}

// running asks slot's supervisor whether workspace id runs (unknown: yes).
func (n *NativeRuntime) running(ctx context.Context, id string, slot int) bool {
	st, err := n.Supervisor(slot).Call(ctx, supervisor.Request{Op: supervisor.OpStatus})
	if err != nil {
		return true
	}
	for _, w := range st.Workspaces {
		if w.ID == id && w.Running {
			return true
		}
	}
	return false
}

// Status implements Runtime.
func (n *NativeRuntime) Status(ctx context.Context, frame map[string]any) (map[string]any, error) {
	id, err := n.id(frame)
	if err != nil {
		return nil, err
	}
	e, ok := n.Slots.Entry(id)
	if !ok || !n.mine(e) {
		return map[string]any{"running": false}, nil
	}
	st, err := n.Supervisor(e.Slot).Call(ctx, supervisor.Request{Op: supervisor.OpStatus})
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
