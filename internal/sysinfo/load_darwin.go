//go:build darwin

package sysinfo

import "golang.org/x/sys/unix"

// readLoad asks macOS itself: how much memory looks free says little on a Mac,
// which compresses and swaps long before it is short of it.
func readLoad() (Load, bool) {
	level, err := unix.SysctlUint32("kern.memorystatus_vm_pressure_level")
	if err != nil {
		return Load{}, false
	}
	load := Load{Memory: MemoryNormal}
	switch {
	case level >= 4:
		load.Memory = MemoryCritical
	case level >= 2:
		load.Memory = MemoryWarning
	}
	percent, err := unix.SysctlUint32("kern.memorystatus_level")
	total, totalErr := unix.SysctlUint64("hw.memsize")
	if err == nil && totalErr == nil {
		load.MemoryFreeMB = int64(total/(1024*1024)) * int64(percent) / 100
	}
	return load, true
}
