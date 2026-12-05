package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/eduardkumskyi/clux-cli/internal/engine"
)

// setupEngine makes sure container workspaces have a Docker engine (see
// internal/engine) and points every docker call at it. Never fails host
// start: a problem is logged with a retry hint and the host carries on
// (the native macOS runtime may still serve workspaces).
func setupEngine(ctx context.Context, interactive, disabled bool, logf func(string, ...any), beforeReexec func()) {
	var out io.Writer = os.Stdout
	if !interactive {
		out = engine.LineWriter(logf)
	}
	s := engine.New(engine.Options{
		Interactive:  interactive,
		Disabled:     disabled,
		Out:          out,
		Logf:         logf,
		BeforeReexec: beforeReexec,
	})
	e, err := s.Ensure(ctx)
	engine.Use(e)
	logEngineResult(err, logf)
}

func logEngineResult(err error, logf func(string, ...any)) {
	if err == nil {
		return
	}
	var h *engine.HintError
	if errors.As(err, &h) {
		logf("%s", h.Msg)
		return
	}
	logf("WARNING: Docker engine setup failed: %v. Container workspaces need it; retry with `clux host start` (or `clux engine start`), and see `clux doctor`", err)
}

// runEngine is `clux engine status|start|stop`.
func runEngine(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: clux engine <status|start|stop>")
	}
	ctx, stop := interruptContext()
	defer stop()
	interactive := isTerminal(os.Stdin) && isTerminal(os.Stdout)
	logf := func(f string, a ...any) { fmt.Printf(f+"\n", a...) }
	switch args[0] {
	case "status":
		st := engine.New(engine.Options{}).Detect(ctx)
		fmt.Println(st.Line())
		if !st.Running {
			return errors.New("Docker engine not running; `clux engine start` starts (or sets up) one")
		}
		return nil
	case "start":
		s := engine.New(engine.Options{Interactive: interactive, Out: os.Stdout, Logf: logf})
		e, err := s.Ensure(ctx)
		if err != nil {
			return err
		}
		engine.Use(e)
		fmt.Println(s.Detect(ctx).Line())
		return nil
	case "stop":
		return engine.New(engine.Options{Interactive: interactive, Out: os.Stdout, Logf: logf}).Stop(ctx)
	}
	return fmt.Errorf("unknown engine subcommand %q (status, start, stop)", args[0])
}
