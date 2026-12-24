package sysinfo

// Memory pressure of the whole computer. The backend holds back new agent
// turns on it (one queue for every project of the computer).
const (
	MemoryNormal   = "normal"
	MemoryWarning  = "warning"
	MemoryCritical = "critical"
)

// Load is how busy the computer is now, its owner's own apps included.
type Load struct {
	Memory       string
	MemoryFreeMB int64
}

// ReadLoad reports ok=false when the platform's numbers can't be read; the
// backend then goes by the computer's size alone.
func ReadLoad() (load Load, ok bool) { return readLoad() }

// memoryLevel grades the share of memory that is still available, for the
// platforms that give no verdict of their own.
func memoryLevel(freeMB, totalMB int64) string {
	switch {
	case totalMB <= 0:
		return MemoryNormal
	case freeMB*100 < totalMB*5:
		return MemoryCritical
	case freeMB*100 < totalMB*12:
		return MemoryWarning
	}
	return MemoryNormal
}
