package engine

import "os"

// tryFlock: the managed engine (the only user of the lock) is macOS-only.
func tryFlock(*os.File) (bool, error) { return false, nil }
