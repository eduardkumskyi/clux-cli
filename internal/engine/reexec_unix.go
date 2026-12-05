//go:build !windows

package engine

import "syscall"

// execSelf replaces this process (it returns only on failure).
func execSelf(argv0 string, argv, env []string) error {
	return syscall.Exec(argv0, argv, env)
}
