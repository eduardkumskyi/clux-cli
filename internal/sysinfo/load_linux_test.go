//go:build linux

package sysinfo

import "testing"

func TestParseMeminfo(t *testing.T) {
	load, ok := parseMeminfo("MemTotal: 4096000 kB\nMemFree: 1 kB\nMemAvailable: 204800 kB\n")
	if !ok || load.Memory != MemoryWarning && load.Memory != MemoryCritical || load.MemoryFreeMB != 200 {
		t.Errorf("got %+v, %v", load, ok)
	}
	if _, ok := parseMeminfo("MemTotal: 4096000 kB\n"); ok {
		t.Error("a kernel without MemAvailable has no reading")
	}
}
