//go:build !windows

package engine

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Docker Desktop's docker starts the real one as a child, which survives the
// wrapper's end and keeps the output pipe open.
func TestCommandReturnsWhenAChildKeepsThePipe(t *testing.T) {
	fake := filepath.Join(t.TempDir(), "docker")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\nsleep 20 &\nwait\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	previous := Current()
	Use(Endpoint{Docker: fake})
	t.Cleanup(func() { Use(previous) })

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	started := time.Now()
	if _, err := Command(ctx, "info").Output(); err == nil {
		t.Fatal("a timed-out docker reported success")
	}
	if took := time.Since(started); took > 10*time.Second {
		t.Fatalf("returned after %s", took)
	}
}
