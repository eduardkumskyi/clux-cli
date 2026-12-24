//go:build linux

package sysinfo

import (
	"os"
	"strconv"
	"strings"
)

func readLoad() (Load, bool) {
	raw, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return Load{}, false
	}
	return parseMeminfo(string(raw))
}

func parseMeminfo(text string) (Load, bool) {
	kb := map[string]int64{}
	for _, line := range strings.Split(text, "\n") {
		name, rest, found := strings.Cut(line, ":")
		fields := strings.Fields(rest)
		if !found || len(fields) == 0 {
			continue
		}
		if v, err := strconv.ParseInt(fields[0], 10, 64); err == nil {
			kb[name] = v
		}
	}
	total, free := kb["MemTotal"]/1024, kb["MemAvailable"]/1024
	if _, known := kb["MemAvailable"]; !known || total == 0 {
		return Load{}, false
	}
	return Load{Memory: memoryLevel(free, total), MemoryFreeMB: free}, true
}
