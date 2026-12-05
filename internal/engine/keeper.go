package engine

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Keeper re-checks the engine while the host runs: the managed VM can die,
// the user can quit Docker Desktop, a Linux daemon can come up after the
// host at boot. Call Ensure before work that needs Docker (every
// workspace.start). A working engine costs one `docker info`; a broken one
// is set up again (start only: New must return a non-interactive Setup with
// NoReexec), at most once per backoff period so a dead engine is not
// hammered.
//
// One repair runs at a time, in its own context with its own time limit:
// concurrent callers wait for the same repair, and a caller giving up
// (its workspace.start cancelled) does not interrupt a VM start that the
// others still need.
type Keeper struct {
	// New makes the Setup for one attempt (non-interactive, NoReexec).
	New func() *Setup
	// Logf receives the outcome of a repair attempt.
	Logf func(string, ...any)

	mu       sync.Mutex
	inflight *repair
	backoff  time.Duration
	next     time.Time
	base     context.Context // parent of every repair; Shutdown cancels it
	cancel   context.CancelFunc
	stopped  bool
}

// Shutdown is for host exit: it interrupts a repair in progress (colima
// gets SIGINT and up to cancelGrace to stop, see command) and waits for it
// up to limit, so the process does not exit with colima half-way through a
// VM start while the engine lock is released to the next clux. Later
// Ensure calls fail.
func (k *Keeper) Shutdown(limit time.Duration) {
	k.mu.Lock()
	k.stopped = true
	if k.cancel != nil {
		k.cancel()
	}
	r := k.inflight
	k.mu.Unlock()
	if r == nil {
		return
	}
	t := time.NewTimer(limit)
	defer t.Stop()
	select {
	case <-r.done:
	case <-t.C:
	}
}

type repair struct {
	done chan struct{}
	err  error // set before done is closed
}

const (
	keeperMinBackoff = 15 * time.Second
	keeperMaxBackoff = 5 * time.Minute
	// keeperRepairLimit only backstops one repair: its steps have their own
	// limits (lock wait up to colimaLimit, then colima start up to
	// colimaLimit counted from when it runs, then managedWait), so this
	// never cuts a VM start short after a long wait for the lock.
	keeperRepairLimit = 2*colimaLimit + managedWait + 5*time.Minute
)

// Ensure makes sure the current endpoint answers, repairing it if needed.
func (k *Keeper) Ensure(ctx context.Context) error {
	s := k.New()
	if _, st, _ := s.probe(ctx, Current()); st == stateOK {
		k.mu.Lock()
		k.backoff, k.next = 0, time.Time{}
		k.mu.Unlock()
		return nil
	}
	k.mu.Lock()
	if k.stopped {
		k.mu.Unlock()
		return errors.New("the host is shutting down")
	}
	if k.base == nil {
		k.base, k.cancel = context.WithCancel(context.Background())
	}
	r := k.inflight
	if r == nil {
		if now := s.now(); now.Before(k.next) {
			k.mu.Unlock()
			return fmt.Errorf("Docker engine not available (next setup attempt in %s)", k.next.Sub(now).Round(time.Second))
		}
		r = &repair{done: make(chan struct{})}
		k.inflight = r
		go k.repair(k.base, s, r)
	}
	k.mu.Unlock()
	select {
	case <-r.done:
		return r.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (k *Keeper) repair(base context.Context, s *Setup, r *repair) {
	ctx, cancel := context.WithTimeout(base, keeperRepairLimit)
	defer cancel()
	e, err := s.Ensure(ctx)
	Use(e)
	k.mu.Lock()
	if err != nil {
		k.backoff *= 2
		if k.backoff < keeperMinBackoff {
			k.backoff = keeperMinBackoff
		}
		if k.backoff > keeperMaxBackoff {
			k.backoff = keeperMaxBackoff
		}
		k.next = s.now().Add(k.backoff)
		r.err = fmt.Errorf("Docker engine not available: %w", err)
	} else {
		k.backoff, k.next = 0, time.Time{}
	}
	k.inflight = nil
	k.mu.Unlock()
	if k.Logf != nil {
		if err != nil {
			k.Logf("Docker engine still not available: %v", err)
		} else {
			k.Logf("Docker engine is back (%s)", e.Kind.Label())
		}
	}
	close(r.done)
}
