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
// is set up again (without a terminal: start only, never install or sudo),
// at most once per backoff period so a dead engine is not hammered.
type Keeper struct {
	// New makes the Setup for one attempt (non-interactive).
	New func() *Setup
	// Logf receives the outcome of a repair attempt.
	Logf func(string, ...any)

	mu      sync.Mutex
	backoff time.Duration
	next    time.Time
}

const (
	keeperMinBackoff = 15 * time.Second
	keeperMaxBackoff = 5 * time.Minute
)

// Ensure makes sure the current endpoint answers, repairing it if needed.
func (k *Keeper) Ensure(ctx context.Context) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	s := k.New()
	if _, st, _ := s.probe(ctx, Current()); st == stateOK {
		k.backoff = 0
		return nil
	}
	if now := s.now(); now.Before(k.next) {
		return fmt.Errorf("Docker engine not available (next setup attempt in %s)", k.next.Sub(now).Round(time.Second))
	}
	e, err := s.Ensure(ctx)
	Use(e)
	if err != nil {
		k.backoff *= 2
		if k.backoff < keeperMinBackoff {
			k.backoff = keeperMinBackoff
		}
		if k.backoff > keeperMaxBackoff {
			k.backoff = keeperMaxBackoff
		}
		k.next = s.now().Add(k.backoff)
		if k.Logf != nil {
			k.Logf("Docker engine still not available: %v", err)
		}
		return fmt.Errorf("Docker engine not available: %w", err)
	}
	k.backoff, k.next = 0, time.Time{}
	if k.Logf != nil {
		k.Logf("Docker engine is back (%s)", e.Kind.Label())
	}
	return nil
}
