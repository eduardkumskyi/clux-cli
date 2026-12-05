package engine

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// Concurrent callers share one repair, and a caller giving up does not
// interrupt it.
func TestKeeperSharesOneDetachedRepair(t *testing.T) {
	s, f := newFake(t, "darwin")
	s.interactive = false
	installManagedFiles(t, s, installKey)
	existingVM(t, s)
	Use(s.managedEndpoint(installKey))
	t.Cleanup(func() { Use(Endpoint{}) })
	started, release := make(chan context.Context, 1), make(chan struct{})
	inner := s.stream
	s.stream = func(ctx context.Context, c cmdSpec) error {
		if strings.Contains(c.String(), "colima start") {
			started <- ctx
			<-release
			f.mu.Lock()
			f.up["managed"] = true
			f.mu.Unlock()
		}
		return inner(ctx, c)
	}
	k := &Keeper{New: func() *Setup { return s }}

	ctx1, cancel1 := context.WithCancel(context.Background())
	err1 := make(chan error, 1)
	go func() { err1 <- k.Ensure(ctx1) }()
	repairCtx := <-started
	err2 := make(chan error, 1)
	go func() { err2 <- k.Ensure(context.Background()) }()
	cancel1()
	if err := <-err1; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled caller: %v", err)
	}
	if repairCtx.Err() != nil {
		t.Fatal("a cancelled caller interrupted the shared repair")
	}
	close(release)
	if err := <-err2; err != nil {
		t.Fatalf("waiting caller: %v", err)
	}
	if n := f.count("colima start"); n != 1 {
		t.Fatalf("%d repairs", n)
	}
}

// A repair inside the running host never replaces the process.
func TestNoReexecReportsInstead(t *testing.T) {
	s, f := newFake(t, "linux")
	s.interactive, s.noReexec = false, true
	linuxDocker(f)
	f.onPath["sg"] = "/usr/bin/sg"
	f.up["system"], f.permDenied, f.group.inDB = true, true, true
	if _, err := s.Ensure(context.Background()); !isHint(err, "clux host stop") || f.reexecArgv != nil {
		t.Fatalf("err=%v argv=%q", err, f.reexecArgv)
	}
}
