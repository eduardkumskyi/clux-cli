package dockerhost

import (
	"context"
	"log"
	"strings"
)

// A sleeping workspace has no container (Stop removes it), so to Docker its
// data volume looks unused, and a cleanup of unused volumes takes the
// project's files with it. The disk keeper is a second container that is
// created but never started: it uses no CPU, memory or disk of its own, and
// while it exists Docker counts the volume as in use.
//
// It is made fresh instead of keeping the stopped workspace container, whose
// configuration holds the sidecar secret and maybe a clone token, and whose
// writable layer can be large. It does not survive a cleanup that removes
// stopped containers first; the next start makes it again.
const (
	diskKeeperSuffix = "-disk"
	// diskKeeperMount is a path the image does not have, so Docker never
	// copies image content into the volume.
	diskKeeperMount = "/clux-disk"
	diskKeeperLabel = "clux.purpose=keeps the files of a sleeping CLUX project from Docker cleanups"
)

func diskKeeperName(containerName string) string { return containerName + diskKeeperSuffix }

// keepDisk makes sure the keeper exists and is on image, so that it never
// holds on to an older image than the workspace itself. Best-effort: a
// workspace must start and stop without it too. The caller holds the
// container's lock.
func keepDisk(ctx context.Context, containerName, volumeName, image string) {
	if containerName == "" || volumeName == "" || image == "" {
		return
	}
	keeper := diskKeeperName(containerName)
	if out, err := runDocker(ctx, "inspect", "-f", "{{.Config.Image}}", keeper); err == nil {
		if strings.TrimSpace(out) == image {
			return
		}
		if err := dropDiskKeeper(ctx, containerName); err != nil {
			log.Printf("could not replace %s: %v", keeper, err)
			return
		}
	}
	if _, err := runDocker(ctx, "create",
		"--name", keeper,
		"--label", diskKeeperLabel,
		"--network", "none",
		"--entrypoint", "true",
		"-v", volumeName+":"+diskKeeperMount,
		image,
	); err != nil {
		log.Printf("could not create %s, a Docker cleanup may delete this workspace's files while it sleeps: %s",
			keeper, dockerMessage(err))
	}
}

// keepDiskOf is keepDisk for a workspace container about to be removed: it
// covers containers started by a CLI from before the keeper.
func keepDiskOf(ctx context.Context, containerName string) {
	if containerName == "" {
		return
	}
	out, err := runDocker(ctx, "inspect", "-f",
		`{{.Config.Image}}{{range .Mounts}}{{if eq .Destination "/workspace"}} {{.Name}}{{end}}{{end}}`,
		containerName)
	if err != nil {
		return // already gone
	}
	if fields := strings.Fields(out); len(fields) == 2 {
		keepDisk(ctx, containerName, fields[1], fields[0])
	}
}

// dropDiskKeeper removes the keeper; fine if there is none.
func dropDiskKeeper(ctx context.Context, containerName string) error {
	if containerName == "" {
		return nil
	}
	if _, err := runDocker(ctx, "rm", "-f", diskKeeperName(containerName)); err != nil && !isMissingContainer(err) {
		return err
	}
	return nil
}
