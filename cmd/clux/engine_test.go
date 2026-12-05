package main

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/eduardkumskyi/clux-cli/internal/engine"
)

func TestLogEngineResult(t *testing.T) {
	var logs []string
	logf := func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) }

	logEngineResult(nil, logf)
	if len(logs) != 0 {
		t.Fatalf("success logged %q", logs)
	}

	logEngineResult(&engine.HintError{Msg: engine.NeedTerminal}, logf)
	if len(logs) != 1 || logs[0] != engine.NeedTerminal {
		t.Fatalf("hint: %q", logs)
	}

	logs = nil
	logEngineResult(errors.New("colima exited 1"), logf)
	if len(logs) != 1 || !strings.Contains(logs[0], "colima exited 1") || !strings.Contains(logs[0], "clux host start") || !strings.Contains(logs[0], "clux doctor") {
		t.Fatalf("failure: %q", logs)
	}
}
