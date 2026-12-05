package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/eduardkumskyi/clux-cli/internal/dockerhost"
	"github.com/eduardkumskyi/clux-cli/internal/engine"
)

// setupEngine makes sure container workspaces have a Docker engine (see
// internal/engine), points every docker call at it, and has each
// workspace.start re-check it (engine.Keeper). Never fails host start: a
// problem is logged with a retry hint and the host carries on (the native
// macOS runtime may still serve workspaces).
//
// The returned Keeper must be shut down at host exit (Shutdown), so a VM
// start it is running is interrupted cleanly before the process ends.
func setupEngine(ctx context.Context, interactive, disabled bool, logf func(string, ...any), beforeReexec func()) *engine.Keeper {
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

	// Later repairs run without a terminal (the host may be unattended by
	// then): start what is installed, never install or ask for a password.
	keeper := &engine.Keeper{
		New: func() *engine.Setup {
			return engine.New(engine.Options{Disabled: disabled, Out: engine.LineWriter(logf), Logf: logf, NoReexec: true})
		},
		Logf: logf,
	}
	dockerhost.EnsureEngine = keeper.Ensure
	return keeper
}

// keeperShutdownLimit: colima's grace after SIGINT, plus a little.
const keeperShutdownLimit = 45 * time.Second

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

// runEngine is `clux engine status|start|stop|reset`.
func runEngine(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: clux engine <status|start|stop|reset>")
	}
	ctx, stop := interruptContext()
	defer stop()
	interactive := isTerminal(os.Stdin) && isTerminal(os.Stdout)
	logf := func(f string, a ...any) { fmt.Printf(f+"\n", a...) }
	newSetup := func() *engine.Setup {
		return engine.New(engine.Options{Interactive: interactive, Out: os.Stdout, Logf: logf})
	}
	switch args[0] {
	case "status":
		st := engine.New(engine.Options{}).Detect(ctx)
		fmt.Println(st.Line())
		if !st.Running {
			return errors.New("Docker engine not running; `clux engine start` starts (or sets up) one")
		}
		return nil
	case "start":
		s := newSetup()
		e, err := s.Ensure(ctx)
		if err != nil {
			return err
		}
		engine.Use(e)
		fmt.Println(s.Detect(ctx).Line())
		return nil
	case "stop":
		return newSetup().Stop(ctx)
	case "reset":
		return newSetup().Reset(ctx)
	}
	return fmt.Errorf("unknown engine subcommand %q (status, start, stop, reset)", args[0])
}
