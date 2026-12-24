package sysinfo

import (
	"runtime"
	"testing"
)

func TestMemoryLevel(t *testing.T) {
	for _, c := range []struct {
		free, total int64
		want        string
	}{
		{8000, 16000, MemoryNormal},
		{1900, 16000, MemoryWarning},
		{700, 16000, MemoryCritical},
		{0, 0, MemoryNormal},
	} {
		if got := memoryLevel(c.free, c.total); got != c.want {
			t.Errorf("memoryLevel(%d, %d) = %s, want %s", c.free, c.total, got, c.want)
		}
	}
}

func TestReadLoadOnThisMachine(t *testing.T) {
	load, ok := ReadLoad()
	if !ok {
		t.Fatalf("no load on %s", runtime.GOOS)
	}
	total, err := TotalMemoryMB()
	if err != nil {
		t.Fatal(err)
	}
	if load.MemoryFreeMB <= 0 || load.MemoryFreeMB > total {
		t.Errorf("free %d MB of %d", load.MemoryFreeMB, total)
	}
	if load.Memory != MemoryNormal && load.Memory != MemoryWarning && load.Memory != MemoryCritical {
		t.Errorf("memory %q", load.Memory)
	}
}
