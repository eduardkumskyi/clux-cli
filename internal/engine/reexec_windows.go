package engine

import "errors"

// execSelf: Windows has no exec(2); the Linux group re-exec never runs there.
func execSelf(string, []string, []string) error {
	return errors.New("re-executing is not supported on Windows")
}
