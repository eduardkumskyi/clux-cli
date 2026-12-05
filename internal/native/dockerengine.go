package native

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/eduardkumskyi/clux-cli/internal/engine"
)

// dockerTTL: the Docker engine's size changes only when the user resizes
// Docker Desktop's VM (or restarts it), so heartbeats reuse a probe.
const dockerTTL = time.Minute

// DockerEngine is what the Docker engine itself can give containers. On
// macOS and Windows that is the engine's Linux VM (Docker Desktop's,
// OrbStack's or the clux-managed one, internal/engine), not the whole machine: a 16 GB Mac with a 4 GB VM can only run 4 GB of
// workspaces. The backend uses it for capacity, admission and the default
// workspace size (older backends ignore the field).
type DockerEngine struct {
	CPUs     int
	MemoryMB int64
}

// ParseDockerInfo parses `docker info --format '{{.NCPU}} {{.MemTotal}}'`.
func ParseDockerInfo(out string) (DockerEngine, bool) {
	fields := strings.Fields(out)
	if len(fields) != 2 {
		return DockerEngine{}, false
	}
	cpus, err1 := strconv.Atoi(fields[0])
	mem, err2 := strconv.ParseInt(fields[1], 10, 64)
	if err1 != nil || err2 != nil || cpus <= 0 || mem <= 0 {
		return DockerEngine{}, false
	}
	return DockerEngine{CPUs: cpus, MemoryMB: mem / (1024 * 1024)}, true
}

func probeDocker(ctx context.Context) (DockerEngine, bool) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := engine.Command(ctx, "info", "--format", "{{.NCPU}} {{.MemTotal}}").Output()
	if err != nil {
		return DockerEngine{}, false
	}
	return ParseDockerInfo(string(out))
}

// dockerInfo is the cached probe; a failed probe (Docker not running) is
// retried on the next heartbeat rather than cached.
func (c *Capabilities) dockerInfo(ctx context.Context, now time.Time) (DockerEngine, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.dkOK && now.Sub(c.dkAt) < dockerTTL {
		return c.docker, true
	}
	probe := c.dockerProbe
	if probe == nil {
		probe = probeDocker
	}
	engine, ok := probe(ctx)
	c.docker, c.dkOK, c.dkAt = engine, ok, now
	return engine, ok
}
