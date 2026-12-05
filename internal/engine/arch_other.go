//go:build !darwin

package engine

import "runtime"

func hostArch() string { return runtime.GOARCH }
