package engine

import (
	"runtime"

	"golang.org/x/sys/unix"
)

// hostArch is the Mac's own architecture: an amd64 clux under Rosetta on
// Apple silicon must still install arm64 binaries (vz runs only the host's
// architecture).
func hostArch() string {
	if runtime.GOARCH == "amd64" {
		if v, err := unix.SysctlUint32("sysctl.proc_translated"); err == nil && v == 1 {
			return "arm64"
		}
	}
	return runtime.GOARCH
}
