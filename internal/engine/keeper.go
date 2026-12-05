package engine

import (
	"context"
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
}

type repair struct {
	done chan struct{}
	err  error // set before done is closed
}

const (
	keeperMinBackoff = 15 * time.Second
	keeperMaxBackoff = 5 * time.Minute
	// keeperRepairLimit bounds one repair (a VM start, or a first start
	// after `clux engine reset`).
	keeperRepairLimit = colimaLimit + managedWait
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
	r := k.inflight
	if r == nil {
		if now := s.now(); now.Before(k.next) {
			k.mu.Unlock()
			return fmt.Errorf("Docker engine not available (next setup attempt in %s)", k.next.Sub(now).Round(time.Second))
		}
		r = &repair{done: make(chan struct{})}
		k.inflight = r
		go k.repair(s, r)
	}
	k.mu.Unlock()
	select {
	case <-r.done:
		return r.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (k *Keeper) repair(s *Setup, r *repair) {
	ctx, cancel := context.WithTimeout(context.Background(), keeperRepairLimit)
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
