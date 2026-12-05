package engine

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// If the inner `sg <primary>` fails, clux still runs (with docker as its
// primary group, level 2), exactly once; clux's own exit code passes
// through (it is not mistaken for an sg failure).
func TestSgArgvFallsBackWhenInnerSgFails(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no /bin/sh")
	}
	dir := t.TempDir()
	sg := filepath.Join(dir, "sg")
	// Stand-in sg: group "broken" fails like a missing group would.
	script := "#!/bin/sh\nif [ \"$1\" = broken ]; then echo 'sg: group broken does not exist' >&2; exit 1; fi\nexec /bin/sh -c \"$3\"\n"
	if err := os.WriteFile(sg, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	self := filepath.Join(dir, "clux")
	runs := filepath.Join(dir, "runs")
	if err := os.WriteFile(self, []byte("#!/bin/sh\necho \"level=$"+reexecEnv+" args=$*\" >> '"+runs+"'\nexit 3\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ primary, level string }{{"broken", "2"}, {"staff", "1"}} {
		_ = os.Remove(runs)
		argv := sgArgv(sg, c.primary, self, []string{"host", "start"})
		cmd := exec.Command(argv[0], argv[1:]...)
		cmd.Env = append(os.Environ(), reexecEnv+"=1")
		err := cmd.Run()
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 3 {
			t.Fatalf("%s: exit = %v, want clux's 3", c.primary, err)
		}
		b, _ := os.ReadFile(runs)
		if got := strings.TrimSpace(string(b)); got != "level="+c.level+" args=host start" {
			t.Fatalf("%s: runs = %q", c.primary, got)
		}
	}
}
