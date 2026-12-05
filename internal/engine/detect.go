package engine

import (
	"context"
	"fmt"
)

// Status is what `clux doctor` and `clux engine status` show.
type Status struct {
	Kind      Kind
	Installed bool
	Running   bool
	Detail    string // engine facts when running; why not, otherwise
	Endpoint  Endpoint
}

// Line is the one-line summary, e.g. "Docker Desktop: running (Docker
// Desktop, engine 29.1.0, 8 CPUs, 7.7 GiB)".
func (st Status) Line() string {
	switch {
	case st.Running:
		return fmt.Sprintf("%s: running (%s)", st.Kind.Label(), st.Detail)
	case st.Installed:
		return fmt.Sprintf("%s: installed, not running (%s)", st.Kind.Label(), st.Detail)
	}
	return "no Docker engine found"
}

// Detect finds the engine Ensure would use, without starting or installing
// anything, by the same rules (a chosen managed engine stays the engine
// even when stopped and another one answers).
func (s *Setup) Detect(ctx context.Context) Status {
	if s.goos == "darwin" && s.managedChosen() {
		e := s.managedEndpointOrNone()
		i, st, err := s.probe(ctx, e)
		if st == stateOK {
			return Status{Kind: KindManaged, Installed: true, Running: true, Detail: i.String(), Endpoint: e}
		}
		why := "VM stopped"
		if _, ok := s.installedKey(); !ok {
			why = "binaries missing; `clux engine start` reinstalls them"
		} else if err != nil && s.exists(s.socket()) {
			why = err.Error()
		}
		return Status{Kind: KindManaged, Installed: true, Detail: why, Endpoint: e}
	}
	sys := s.systemEndpoint()
	i, st, err := s.probe(ctx, sys)
	if st == stateOK {
		sys.Kind = kindFromOS(i.OS)
		return Status{Kind: sys.Kind, Installed: true, Running: true, Detail: i.String(), Endpoint: sys}
	}
	why := "Docker does not answer"
	if err != nil {
		why = err.Error()
	}
	switch s.goos {
	case "darwin":
		if a := s.desktopApp(sys); a != nil {
			return Status{Kind: a.kind, Installed: true, Detail: why, Endpoint: Endpoint{Kind: a.kind, Docker: a.docker}}
		}
	case "linux":
		if s.dockerdInstalled() || s.desktopLinuxInstalled() || s.snapDocker(ctx) {
			if st == statePermission {
				why = "this user may not use the Docker socket (not in the docker group yet): " + why
			}
			return Status{Kind: KindDocker, Installed: true, Detail: why, Endpoint: sys}
		}
	}
	return Status{Kind: KindNone, Detail: why, Endpoint: sys}
}
