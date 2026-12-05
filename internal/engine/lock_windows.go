package engine

import "os"

// tryFlock: the managed engine (the only user of the lock) is macOS-only.
func tryFlock(*os.File) (bool, error) { return false, nil }

func allocatedBytes(fi os.FileInfo) int64 { return fi.Size() }
