//go:build windows

package sysinfo

import "unsafe"

func readLoad() (Load, bool) {
	var m memoryStatusEx
	m.Length = uint32(unsafe.Sizeof(m))
	if ok, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&m))); ok == 0 {
		return Load{}, false
	}
	free, total := int64(m.AvailPhys/(1024*1024)), int64(m.TotalPhys/(1024*1024))
	return Load{Memory: memoryLevel(free, total), MemoryFreeMB: free}, true
}
