//go:build darwin

package native

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
)

// fakePoolOps records the pool changes root would make.
type fakePoolOps struct {
	mu        sync.Mutex
	log       []string
	createErr error
	startErr  error
	retire    bool
	committed []*Config
}

func (f *fakePoolOps) add(s string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log = append(f.log, s)
}

func (f *fakePoolOps) createSlot(cfg *Config, n int) (Slot, error) {
	f.add(fmt.Sprintf("create %d", n))
	if f.createErr != nil {
		return Slot{}, f.createErr
	}
	return Slot{N: n, User: SlotUser(n), UID: 440 + n, GID: 440 + n}, nil
}

func (f *fakePoolOps) commit(next *Config) error {
	var ns []string
	for _, s := range next.Slots {
		ns = append(ns, fmt.Sprint(s.N))
	}
	f.add("commit " + strings.Join(ns, ","))
	f.mu.Lock()
	f.committed = append(f.committed, next)
	f.mu.Unlock()
	return nil
}

func (f *fakePoolOps) startSlot(s Slot) error {
	f.add(fmt.Sprintf("start %d", s.N))
	return f.startErr
}

func (f *fakePoolOps) destroySlot(s Slot) (bool, error) {
	f.add(fmt.Sprintf("destroy %d", s.N))
	return f.retire, nil
}

func newPoolKeeper(t *testing.T) (*testKeeper, *fakePoolOps) {
	tk := newTestKeeper(t, os.Getuid())
	cfg := poolConfig(tk.k.cfg.Slots, nil)
	cfg.OwnerUID = tk.k.cfg.OwnerUID
	tk.k.cfg = &cfg
	ops := &fakePoolOps{}
	tk.k.poolOps = ops
	return tk, ops
}

// Growing: account, config + pf, then the supervisor; the new slot is
// recorded wiped (claimable) and served like any other.
func TestKeeperAddsSlots(t *testing.T) {
	tk, ops := newPoolKeeper(t)
	ctx := context.Background()
	s, err := tk.client.AddSlot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if s.N != 3 || s.User != "_clux3" {
		t.Fatalf("added %+v", s)
	}
	if got := strings.Join(ops.log, "; "); got != "create 3; commit 1,2,3; start 3" {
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
	ops.startErr = errors.New("the supervisor did not open its socket")
	if _, err := tk.client.AddSlot(ctx); err == nil {
		t.Fatal("start failure swallowed")
	}
	if st, _ := tk.client.State(ctx, 4); !st.Known || st.Clean {
		t.Fatalf("slot 4 after a failed start: %+v", st)
	}
	if err := tk.client.Claim(ctx, 4, "51"); err == nil {
		t.Fatal("claimed a slot whose start failed")
	}

	// The pool is capped.
	ops.startErr = nil
	full := poolConfig(nil, nil)
	full.OwnerUID = tk.k.cfg.OwnerUID
	for n := 1; n <= MaxSlots; n++ {
		full.Slots = append(full.Slots, Slot{n, SlotUser(n), 400 + n, 400 + n})
	}
	tk.k.cfg = &full
	if _, err := tk.client.AddSlot(ctx); err == nil || !strings.Contains(err.Error(), "pool is full") {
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
	ops.retire = true
	if err := tk.client.RemoveSlot(ctx, 2); err != nil {
		t.Fatalf("removing a wiped free slot: %v", err)
	}
	if _, err := tk.client.State(ctx, 2); err == nil {
		t.Fatal("slot 2 still served after removal")
	}
	cfg := tk.k.config()
	if len(cfg.Slots) != 1 || len(cfg.Retired) != 1 || cfg.Retired[0].N != 2 {
		t.Fatalf("config after removal: %+v", cfg)
	}
	if got := strings.Join(ops.log, "; "); got != "destroy 2; commit 1" {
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
}
