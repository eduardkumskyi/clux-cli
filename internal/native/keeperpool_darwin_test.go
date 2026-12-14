//go:build darwin

package native

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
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
	return false
}

func (f *fakePoolOps) commit(next *Config) error {
	var ns []string
	for _, s := range next.Slots {
		ns = append(ns, fmt.Sprint(s.N))
	}
	f.add("commit " + strings.Join(ns, ","))
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.commitErr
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
	ops.set(func(f *fakePoolOps) { f.commitErr = errors.New("pf daemon did not take the new slot set") })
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
	if got := ops.calls(); got != "destroy 2; commit 1" {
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
	ops.set(func(f *fakePoolOps) { f.commitErr = errors.New("writing native.json: disk full") })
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
	ops.set(func(f *fakePoolOps) { f.commitErr = nil })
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
