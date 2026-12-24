package dockerhost

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// keeperDocker records calls and answers inspects from a map of
// container name -> output; a name not in it does not exist.
func keeperDocker(t *testing.T, inspect map[string]string, fail string) *[]string {
	t.Helper()
	var calls []string
	orig := runDocker
	t.Cleanup(func() { runDocker = orig })
	runDocker = func(ctx context.Context, args ...string) (string, error) {
		calls = append(calls, strings.Join(args, " "))
		if args[0] == fail {
			return "", errors.New("no space left on device")
		}
		switch args[0] {
		case "run":
			return "0123456789abcdef0123\n", nil
		case "port":
			return "127.0.0.1:34567\n", nil
		case "inspect":
			if out, ok := inspect[args[len(args)-1]]; ok {
				return out + "\n", nil
			}
			return "", errors.New("Error: No such object: " + args[len(args)-1])
		}
		return "", nil
	}
	return &calls
}

func index(calls []string, prefix, contains string) int {
	for i, c := range calls {
		if strings.HasPrefix(c, prefix) && strings.Contains(c, contains) {
			return i
		}
	}
	return -1
}

func TestStartMakesTheDiskKeeper(t *testing.T) {
	calls := keeperDocker(t, map[string]string{"clux-ws-1": "true"}, "")
	startOne(t)
	i := index(*calls, "create", "--name clux-ws-1-disk")
	if i < 0 || !strings.Contains((*calls)[i], "-v clux-ws-1-data:/clux-disk") {
		t.Fatalf("no keeper: %q", *calls)
	}
}

func TestStartKeepsACurrentKeeperAndReplacesAnOldOne(t *testing.T) {
	calls := keeperDocker(t, map[string]string{"clux-ws-1": "true", "clux-ws-1-disk": "img"}, "")
	startOne(t)
	if index(*calls, "create", "") >= 0 || index(*calls, "rm", "clux-ws-1-disk") >= 0 {
		t.Fatalf("keeper on the same image must stay: %q", *calls)
	}
	calls = keeperDocker(t, map[string]string{"clux-ws-1": "true", "clux-ws-1-disk": "old"}, "")
	startOne(t)
	rm, create := index(*calls, "rm", "clux-ws-1-disk"), index(*calls, "create", "")
	if rm < 0 || create < rm {
		t.Fatalf("keeper on an old image must be replaced: %q", *calls)
	}
}

func TestStartWorksWithoutAKeeper(t *testing.T) {
	keeperDocker(t, map[string]string{"clux-ws-1": "true"}, "create")
	startOne(t)
}

// A container started by an older CLI gets its keeper before it is removed,
// so the volume is never unused in between.
func TestStopMakesTheKeeperBeforeRemoving(t *testing.T) {
	calls := keeperDocker(t, map[string]string{"clux-ws-1": "img clux-ws-1-data"}, "")
	if err := Stop(context.Background(), "clux-ws-1"); err != nil {
		t.Fatal(err)
	}
	create, rm := index(*calls, "create", "-v clux-ws-1-data:/clux-disk"), index(*calls, "rm -f clux-ws-1", "")
	if create < 0 || rm < create {
		t.Fatalf("calls: %q", *calls)
	}
}

func TestDeleteDropsTheKeeperBeforeTheVolume(t *testing.T) {
	calls := keeperDocker(t, nil, "")
	if _, err := Delete(context.Background(), "clux-ws-1", "clux-ws-1-data"); err != nil {
		t.Fatal(err)
	}
	keeper, volume := index(*calls, "rm -f", "clux-ws-1-disk"), index(*calls, "volume", "clux-ws-1-data")
	if keeper < 0 || volume < keeper || index(*calls, "create", "") >= 0 {
		t.Fatalf("calls: %q", *calls)
	}
}
