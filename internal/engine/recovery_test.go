package engine

import (
	"bufio"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A question consumes its answer line only: the next reader of the same
// stdin (host start's background-service offer) gets the next line.
func TestConfirmLeavesTheNextLine(t *testing.T) {
	s, _ := newFake(t, "windows") // questions are OS-independent
	stdin := strings.NewReader("y\nn\n")
	s.in, s.pending = stdin, nil
	if !s.confirm(context.Background(), "Install Docker Engine now?", true) {
		t.Fatal("answer lost")
	}
	next, err := bufio.NewReader(stdin).ReadString('\n')
	if err != nil || next != "n\n" {
		t.Fatalf("next reader got %q, %v", next, err)
	}
}

// Real Lima 2.3.0 wording for an unknown instance (exit 1).
const limaNoInstance = `time="2026-12-05T10:20:10+01:00" level=warning msg="No instance matching colima-clux found."
time="2026-12-05T10:20:10+01:00" level=fatal msg="unmatched instances"`

func TestHalfBuiltWithRealLimaNoInstanceWording(t *testing.T) {
	s, f := newFake(t, "darwin")
	installManagedFiles(t, s, installKey)
	existingVM(t, s)
	_ = os.Remove(s.vmReady())
	f.failOnce["colima start"] = errors.New("exit status 1")
	f.upAfter["colima start"] = "managed"
	f.limaJSON, f.limaErr = limaNoInstance, errors.New("exit status 1")
	if _, err := s.Ensure(context.Background()); err != nil {
		t.Fatalf("err=%v calls=%q", err, f.calls)
	}
	if !f.has("colima delete --profile clux --force") {
		t.Fatalf("not recreated: %q", f.calls)
	}
}

// Broken and unmarked, but its disks hold data: never deleted.
func TestHalfBuiltRequiresSmallDisks(t *testing.T) {
	s, f := newFake(t, "darwin")
	installManagedFiles(t, s, installKey)
	existingVM(t, s)
	_ = os.Remove(s.vmReady())
	f.failCmd["colima start"] = errors.New("exit status 1")
	f.limaJSON = `{"name":"colima-clux","status":"Broken","config":{}}`
	var asked []string
	s.diskUsed = func(p string) int64 { asked = append(asked, p); return 2 << 30 }
	_, err := s.Ensure(context.Background())
	if err == nil || !strings.Contains(err.Error(), "clux engine reset") || f.has("delete") {
		t.Fatalf("err=%v calls=%q", err, f.calls)
	}
	lima := filepath.Join(s.root, "vm", "_lima")
	if strings.Join(asked, "|") != filepath.Join(lima, "colima-clux", "diffdisk")+"|"+filepath.Join(lima, "_disks") {
		t.Fatalf("measured %q", asked)
	}
}

// allocated counts written blocks, not the apparent size of a sparse disk.
func TestAllocatedCountsBlocks(t *testing.T) {
	s, _ := newFake(t, "darwin")
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "diffdisk"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(10 << 30); err != nil { // 10 GiB, nothing written
		t.Fatal(err)
	}
	if _, err := f.WriteAt(make([]byte, 1<<20), 0); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if got := s.allocated(dir); got < 1<<20 || got > 64<<20 {
		t.Fatalf("allocated = %d bytes", got)
	}
}

func TestVMLockReportsCancellation(t *testing.T) {
	s, _ := newFake(t, "darwin")
	other, err := os.OpenFile(filepath.Join(s.root, ".lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if busy, err := tryFlock(other); busy || err != nil {
		t.Fatalf("lock: %v %v", busy, err)
	}
	s.sleep = func(ctx context.Context, _ time.Duration) bool { return ctx.Err() == nil }
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.lockVM(ctx); !errors.Is(err, context.Canceled) || strings.Contains(err.Error(), "too long") {
		t.Fatalf("err = %v", err)
	}
}

// Host exit interrupts a repair in progress and waits for it, and no new
// repair starts afterwards.
func TestKeeperShutdownInterruptsAndWaits(t *testing.T) {
	s, f := newFake(t, "darwin")
	s.interactive = false
	installManagedFiles(t, s, installKey)
	existingVM(t, s)
	Use(s.managedEndpoint(installKey))
	t.Cleanup(func() { Use(Endpoint{}) })
	started := make(chan struct{})
	finished := false
	s.stream = func(ctx context.Context, c cmdSpec) error {
		if strings.Contains(c.String(), "colima start") {
			close(started)
			<-ctx.Done() // colima stops on SIGINT
			time.Sleep(50 * time.Millisecond)
			f.mu.Lock()
			finished = true
			f.mu.Unlock()
			return ctx.Err()
		}
		return nil
	}
	k := &Keeper{New: func() *Setup { return s }}
	go func() { _ = k.Ensure(context.Background()) }()
	<-started
	k.Shutdown(5 * time.Second)
	f.mu.Lock()
	done := finished
	f.mu.Unlock()
	if !done {
		t.Fatal("Shutdown returned before the interrupted colima start ended")
	}
	if err := k.Ensure(context.Background()); err == nil || !strings.Contains(err.Error(), "shutting down") {
		t.Fatalf("after shutdown: %v", err)
	}
}

// The repair backstop must outlast a full lock wait plus a full VM start.
func TestKeeperLimitOutlastsLockWaitAndStart(t *testing.T) {
	if keeperRepairLimit < colimaLimit+colimaLimit+managedWait {
		t.Fatalf("keeperRepairLimit %s would cut a VM start short after a long lock wait", keeperRepairLimit)
	}
}
