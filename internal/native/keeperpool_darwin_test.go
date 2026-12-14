//go:build darwin

package native

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakePoolOps records the pool changes root would make.
type fakePoolOps struct {
	mu         sync.Mutex
	log        []string
	createErr  error
	commitErr  error
	startErr   error
	destroyErr error
	retire     bool
	// commitFails: how many commits fail with commitErr next.
	commitFails int
	keepAccount bool // discardSlot can't delete the account
}

func (f *fakePoolOps) add(s string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log = append(f.log, s)
}

func (f *fakePoolOps) set(change func(f *fakePoolOps)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change(f)
}

func (f *fakePoolOps) calls() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.log, "; ")
}

func (f *fakePoolOps) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log = nil
}

func (f *fakePoolOps) createSlot(cfg *Config, n int) (Slot, error) {
	f.add(fmt.Sprintf("create %d", n))
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.createErr != nil {
		return Slot{}, f.createErr
	}
	return Slot{N: n, User: SlotUser(n), UID: 440 + n, GID: 440 + n}, nil
}

func (f *fakePoolOps) discardSlot(s Slot) bool {
	f.add(fmt.Sprintf("discard %d", s.N))
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.keepAccount
}

func (f *fakePoolOps) commit(prev, next *Config) error {
	// Like the real commit: a config root would refuse to write is a bug in
	// the change, not something the fake may paper over.
	if err := next.Validate(); err != nil {
		f.add("invalid commit: " + err.Error())
		return err
	}
	var ns, rs []string
	for _, s := range next.Slots {
		ns = append(ns, fmt.Sprint(s.N))
	}
	for _, s := range next.Retired {
		rs = append(rs, fmt.Sprint(s.N))
	}
	entry := "commit " + strings.Join(ns, ",")
	if len(rs) > 0 {
		entry += " retired " + strings.Join(rs, ",")
	}
	f.add(entry)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.commitFails > 0 {
		f.commitFails--
		return f.commitErr
	}
	return nil
}

func (f *fakePoolOps) startSlot(_ *Config, s Slot) error {
	f.add(fmt.Sprintf("start %d", s.N))
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.startErr
}

func (f *fakePoolOps) destroySlot(s Slot) (bool, error) {
	f.add(fmt.Sprintf("destroy %d", s.N))
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.retire, f.destroyErr
}

// newPoolKeeper serves a keeper with slots 1 and 2 and fake pool ops; the
// config is set up before it serves (the race detector watches).
func newPoolKeeper(t *testing.T, slots ...Slot) (*testKeeper, *fakePoolOps) {
	ops := &fakePoolOps{}
	tk := newTestKeeper(t, os.Getuid(), func(k *keeper) {
		if slots == nil {
			slots = k.cfg.Slots
		}
		cfg := poolConfig(slots, nil)
		cfg.OwnerUID = k.cfg.OwnerUID
		k.cfg = &cfg
		for _, s := range slots {
			if k.slots[s.N] == nil {
				k.slots[s.N], k.wiping[s.N] = &sync.Mutex{}, new(atomic.Bool)
			}
		}
		k.poolOps = ops
	})
	return tk, ops
}

// Growing: account, config + pf, then the supervisor; the new slot is
// recorded wiped (claimable) and served like any other.
func TestKeeperAddsSlots(t *testing.T) {
	tk, ops := newPoolKeeper(t)
	ctx := context.Background()
	if p, err := tk.client.Pool(ctx); err != nil || p.Slots != 2 || p.Max != MaxSlots {
		t.Fatalf("pool %+v %v", p, err)
	}
	s, err := tk.client.AddSlot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if s.N != 3 || s.User != "_clux3" {
		t.Fatalf("added %+v", s)
	}
	if got := ops.calls(); got != "create 3; commit 1,2,3; start 3" {
		t.Fatalf("order: %s", got)
	}
	st, err := tk.client.State(ctx, 3)
	if err != nil || !st.Free() {
		t.Fatalf("new slot state %+v %v", st, err)
	}
	if err := tk.client.Claim(ctx, 3, "50"); err != nil {
		t.Fatalf("claiming the new slot: %v", err)
	}

	// A start that fails leaves the slot in the pool but dirty: nobody may
	// claim it before a wipe (which starts the supervisor again).
	ops.set(func(f *fakePoolOps) { f.startErr = errors.New("the supervisor did not open its socket") })
	if _, err := tk.client.AddSlot(ctx); err == nil {
		t.Fatal("start failure swallowed")
	}
	if st, _ := tk.client.State(ctx, 4); !st.Known || st.Clean {
		t.Fatalf("slot 4 after a failed start: %+v", st)
	}
	if err := tk.client.Claim(ctx, 4, "51"); err == nil {
		t.Fatal("claimed a slot whose start failed")
	}
}

// Finding: an account (and a RunAtLoad LaunchDaemon) made before the config
// and pf took the slot in was left behind when that step failed. Now the
// daemon is only written after commit, and a failed commit rolls the
// account back.
func TestKeeperRollsBackAFailedAdd(t *testing.T) {
	tk, ops := newPoolKeeper(t)
	ctx := context.Background()
	ops.set(func(f *fakePoolOps) {
		f.commitErr, f.commitFails = errors.New("pf daemon did not take the new slot set"), 1
	})
	if _, err := tk.client.AddSlot(ctx); err == nil {
		t.Fatal("commit failure swallowed")
	}
	if got := ops.calls(); got != "create 3; commit 1,2,3; discard 3" {
		t.Fatalf("order: %s", got)
	}
	if _, err := tk.client.State(ctx, 3); err == nil {
		t.Fatal("slot 3 served although it was rolled back")
	}
	if n := len(tk.k.config().Slots); n != 2 {
		t.Fatalf("pool has %d slots", n)
	}

	// An account the rollback can't delete is recorded as retired (pf keeps
	// blocking it, the setuid sweep keeps covering it).
	ops.reset()
	ops.set(func(f *fakePoolOps) { f.commitFails, f.keepAccount = 1, true })
	if _, err := tk.client.AddSlot(ctx); err == nil {
		t.Fatal("commit failure swallowed")
	}
	if got := ops.calls(); got != "create 3; commit 1,2,3; discard 3; commit 1,2 retired 3" {
		t.Fatalf("order: %s", got)
	}
	if cfg := tk.k.config(); len(cfg.Retired) != 1 || cfg.Retired[0].N != 3 {
		t.Fatalf("not retired: %+v", cfg)
	}
}

// Finding: a slot removed and added again between the lookup and the lock
// let a claim or wipe act on the new slot with the old one's uid.
func TestKeeperRechecksTheSlotUnderItsLock(t *testing.T) {
	tk, _ := newPoolKeeper(t)
	s, mu, _, _ := tk.k.slot(2)
	if err := tk.k.sameSlot(s, mu); err != nil {
		t.Fatal(err)
	}
	tk.k.cfgMu.Lock()
	tk.k.slots[2] = &sync.Mutex{} // removed and added again
	tk.k.cfgMu.Unlock()
	if err := tk.k.sameSlot(s, mu); err == nil {
		t.Fatal("a replaced slot passed the check")
	}
}

// Finding: after a crash between commit and startSlot, a slot the config
// names has no LaunchDaemon and can never start nor (unknown to root) be
// removed. The daemon marks it for removal when it starts.
func TestKeeperHealsSlotsWithoutADaemon(t *testing.T) {
	tk, _ := newPoolKeeper(t)
	ctx := context.Background()
	tk.k.hasDaemon = func(n int) bool { return n != 2 }
	tk.k.healGhosts()
	st, err := tk.client.State(ctx, 2)
	if err != nil || !st.Removing || !st.Removable() || st.Free() {
		t.Fatalf("ghost slot state %+v %v", st, err)
	}
	if st, _ := tk.client.State(ctx, 1); st.Removing {
		t.Fatal("slot with a daemon marked")
	}
	if err := tk.client.RemoveSlot(ctx, 2); err != nil {
		t.Fatalf("removing the ghost: %v", err)
	}
}

func TestKeeperRefusesToGrowAFullPool(t *testing.T) {
	var full []Slot
	for n := 1; n <= MaxSlots; n++ {
		full = append(full, Slot{n, SlotUser(n), 400 + n, 400 + n})
	}
	tk, _ := newPoolKeeper(t, full...)
	if _, err := tk.client.AddSlot(context.Background()); err == nil || !strings.Contains(err.Error(), "pool is full") {
		t.Fatalf("full pool: %v", err)
	}
}

// Shrinking: only a slot root wiped and nobody holds, never the last one;
// a kept (undeletable) account is retired, still covered by pf.
func TestKeeperRemovesOnlyFreeSlots(t *testing.T) {
	tk, ops := newPoolKeeper(t)
	ctx := context.Background()
	if _, err := tk.client.Wipe(ctx, 1, ""); err != nil {
		t.Fatal(err)
	}
	if err := tk.client.Claim(ctx, 1, "10"); err != nil {
		t.Fatal(err)
	}
	if err := tk.client.RemoveSlot(ctx, 1); err == nil {
		t.Fatal("removed a held slot")
	}
	if err := tk.client.RemoveSlot(ctx, 2); err == nil {
		t.Fatal("removed a slot root never wiped")
	}
	if _, err := tk.client.Wipe(ctx, 2, ""); err != nil {
		t.Fatal(err)
	}
	ops.set(func(f *fakePoolOps) { f.retire = true })
	if err := tk.client.RemoveSlot(ctx, 2); err != nil {
		t.Fatalf("removing a wiped free slot: %v", err)
	}
	if _, err := tk.client.State(ctx, 2); !errors.Is(err, ErrNoSuchSlot) {
		t.Fatalf("slot 2 after removal: %v", err)
	}
	cfg := tk.k.config()
	if len(cfg.Slots) != 1 || len(cfg.Retired) != 1 || cfg.Retired[0].N != 2 {
		t.Fatalf("config after removal: %+v", cfg)
	}
	if got := ops.calls(); got != "destroy 2; commit 1 retired 2" {
		t.Fatalf("order: %s", got)
	}
	// The last slot stays, even wiped and free.
	if _, err := tk.client.Wipe(ctx, 1, "10"); err != nil {
		t.Fatal(err)
	}
	if err := tk.client.RemoveSlot(ctx, 1); err == nil || !strings.Contains(err.Error(), "last one") {
		t.Fatalf("removed the last slot: %v", err)
	}
	// Growing again reuses the retired account first.
	s, err := tk.client.AddSlot(ctx)
	if err != nil || s.N != 2 {
		t.Fatalf("regrow: %+v %v", s, err)
	}
	if cfg := tk.k.config(); len(cfg.Retired) != 0 || len(cfg.Slots) != 2 {
		t.Fatalf("config after regrow: %+v", cfg)
	}
}

// Finding: a removal that failed after the account was destroyed left the
// slot dirty in the config forever (never claimable, never removable, and
// counted against the cap). It is now marked Removing: nobody may claim or
// wipe it, and the next removal retries.
func TestKeeperRetriesAFailedRemoval(t *testing.T) {
	tk, ops := newPoolKeeper(t)
	ctx := context.Background()
	for _, n := range []int{1, 2} {
		if _, err := tk.client.Wipe(ctx, n, ""); err != nil {
			t.Fatal(err)
		}
	}
	ops.set(func(f *fakePoolOps) { f.commitErr, f.commitFails = errors.New("writing native.json: disk full"), 1 })
	if err := tk.client.RemoveSlot(ctx, 2); err == nil {
		t.Fatal("commit failure swallowed")
	}
	st, err := tk.client.State(ctx, 2)
	if err != nil || !st.Removing || st.Free() || !st.Removable() {
		t.Fatalf("state after a failed removal: %+v %v", st, err)
	}
	if err := tk.client.Claim(ctx, 2, "60"); err == nil {
		t.Fatal("claimed a half-removed slot")
	}
	if _, err := tk.client.Wipe(ctx, 2, ""); err == nil {
		t.Fatal("wiped a half-removed slot")
	}
	ops.reset()
	if err := tk.client.RemoveSlot(ctx, 2); err != nil {
		t.Fatalf("retried removal: %v", err)
	}
	if got := ops.calls(); got != "destroy 2; commit 1" {
		t.Fatalf("retry order: %s", got)
	}
}

// An older daemon answers the new ops with errors the client maps to
// ErrKeeperOpUnsupported (the host then explains `clux update`).
func TestKeeperClientMapsOldDaemonErrors(t *testing.T) {
	for _, msg := range []string{`unknown op "remove_slot"`, "no slot 0"} {
		if err := unsupported(errors.New(msg)); !errors.Is(err, ErrKeeperOpUnsupported) {
			t.Errorf("%q not mapped: %v", msg, err)
		}
	}
	if err := unsupported(errors.New("no slot 3")); errors.Is(err, ErrKeeperOpUnsupported) {
		t.Error("a real missing slot mapped to unsupported")
	}
	if err := noSuchSlot(errors.New("no slot 3"), 3); !errors.Is(err, ErrNoSuchSlot) {
		t.Errorf("no slot 3 not mapped: %v", err)
	}
}

// `clux native install` holds the native config lock while it reshapes the
// pool; the daemon's config writes wait for it.
func TestConfigWritesWaitForTheInstallLock(t *testing.T) {
	old := trustedUIDs
	trustedUIDs = []int{0, os.Getuid()}
	t.Cleanup(func() { trustedUIDs = old })
	d := shortTempDir(t)
	path := d + "/native.json"
	cfg := poolConfig([]Slot{{1, "_clux1", 431, 431}}, nil)
	cfg.Version = cfg.FormatVersion()
	b, _ := json.Marshal(cfg)
	os.WriteFile(path, b, 0o644)
	unlock, err := lockNativeConfig(d)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- updateConfigFile(path, os.Getuid(), os.Getgid(), func(c *Config) error {
			c.CLIVersion = "v9.9.9"
			return nil
		})
	}()
	select {
	case err := <-done:
		t.Fatalf("config written while install held the lock: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if c, err := loadConfig(path); err != nil || c.CLIVersion != "v9.9.9" {
		t.Fatalf("%+v %v", c, err)
	}
}

// Finding: a fresh install started the pf daemon before writing the slots'
// LaunchDaemons, and the daemon's start-up check marked those slots as
// interrupted adds (never claimable). The check now waits for the native
// config lock, which install holds until every plist is written.
func TestGhostHealWaitsForTheInstallLock(t *testing.T) {
	tk, _ := newPoolKeeper(t)
	d := shortTempDir(t)
	written := atomic.Bool{}
	tk.k.cfgMu.Lock()
	tk.k.hasDaemon = func(int) bool { return written.Load() }
	tk.k.cfgMu.Unlock()
	unlock, err := lockNativeConfig(d)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		tk.k.healGhostsWhenUnlocked(d)
		close(done)
	}()
	time.Sleep(200 * time.Millisecond)
	// Waiting for the install, it does not hold the pool lock.
	if !tk.k.pool.TryLock() {
		t.Fatal("the pool lock is held while waiting for the install")
	}
	tk.k.pool.Unlock()
	written.Store(true) // install writes the plists, then releases the lock
	unlock()
	<-done
	for _, n := range []int{1, 2} {
		if st, _ := tk.client.State(context.Background(), n); st.Removing {
			t.Fatalf("slot %d marked as an interrupted add during install", n)
		}
	}
}

// Finding: a hung pfctl kept the keeper waiting (holding the pool lock)
// forever. The wait is bounded; the commit then rolls back.
func TestReconfigureWaitIsBounded(t *testing.T) {
	reconf := make(chan pfReconfig, 1)
	f := pfReconfigurer(context.Background(), reconf, time.Second, 100*time.Millisecond)
	start := time.Now()
	if err := f(&Config{}); err == nil {
		t.Fatal("no answer from the pf loop reported as success")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("wait not bounded")
	}
	// The abandoned set is dropped by the loop, and a resync follows.
	r := <-reconf
	if r.gaveUp == nil || !r.gaveUp.Load() {
		t.Fatal("abandoned request not marked")
	}
	select {
	case rs := <-reconf:
		if rs.cfg != nil {
			t.Fatal("resync must reload native.json, not a fixed set")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no resync after giving up")
	}
	answered := make(chan pfReconfig, 1)
	g := pfReconfigurer(context.Background(), answered, time.Second, time.Second)
	go func() { r := <-answered; r.done <- nil }()
	if err := g(&Config{}); err != nil {
		t.Fatal(err)
	}
}

// Regression (v0.10.0 on a real Mac): an install made before the elastic pool
// has a dense version-2 config. Removing an idle slot from its middle leaves a
// gap, which needs version 3; the change was validated at version 2 and every
// removal failed ("config version 2 can't hold slot gaps ..."), leaving the
// wiped slots marked Removing for good.
func TestKeeperRemovesSlotsFromAVersion2Pool(t *testing.T) {
	var slots []Slot
	for n := 1; n <= 4; n++ {
		slots = append(slots, Slot{N: n, User: SlotUser(n), UID: 440 + n, GID: 440 + n})
	}
	tk, ops := newPoolKeeper(t, slots...)
	if v := tk.k.config().Version; v != minConfigVersion {
		t.Fatalf("a dense pool starts at version %d", v)
	}
	ctx := context.Background()
	for n := 1; n <= 4; n++ {
		if _, err := tk.client.Wipe(ctx, n, ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := tk.client.Claim(ctx, 3, "622"); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{4, 2, 1} {
		if err := tk.client.RemoveSlot(ctx, n); err != nil {
			t.Fatalf("removing slot %d: %v (calls: %s)", n, err, ops.calls())
		}
	}
	cfg := tk.k.config()
	if len(cfg.Slots) != 1 || cfg.Slots[0].N != 3 || cfg.Version != configVersion {
		t.Fatalf("pool after removals: version %d, slots %+v", cfg.Version, cfg.Slots)
	}
	// Growing fills the lowest gap first; {1,3} still has one (version 3),
	// {1,2,3} is dense again and is written as version 2.
	if _, err := tk.client.AddSlot(ctx); err != nil {
		t.Fatal(err)
	}
	if cfg := tk.k.config(); cfg.Version != configVersion || len(cfg.Slots) != 2 {
		t.Fatalf("pool after regrowing once: version %d, slots %+v", cfg.Version, cfg.Slots)
	}
	if _, err := tk.client.AddSlot(ctx); err != nil {
		t.Fatal(err)
	}
	if cfg := tk.k.config(); cfg.Version != minConfigVersion || len(cfg.Slots) != 3 {
		t.Fatalf("pool after regrowing twice: version %d, slots %+v", cfg.Version, cfg.Slots)
	}
}
