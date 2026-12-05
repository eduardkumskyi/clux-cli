package engine

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func tarGz(t *testing.T, entries []tar.Header, bodies map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, h := range entries {
		h := h
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(bodies[h.Name]))
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			if _, err := tw.Write([]byte(bodies[h.Name])); err != nil {
				t.Fatal(err)
			}
		}
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// fakeAssets serves a colima binary, a lima tarball (bin, share/lima, a
// relative symlink like the real one) and a docker tgz.
func fakeAssets(t *testing.T, s *Setup, f *fakeSys) {
	t.Helper()
	colima := []byte("#!colima")
	lima := tarGz(t, []tar.Header{
		{Name: "./", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "./bin/", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "./bin/limactl", Typeflag: tar.TypeReg, Mode: 0o755},
		{Name: "./share/lima/lima-guestagent.Linux-aarch64.gz", Typeflag: tar.TypeReg, Mode: 0o644},
		{Name: "./share/lima/templates/", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "./share/doc/lima/templates", Typeflag: tar.TypeSymlink, Linkname: "../../lima/templates"},
		{Name: "./share/lima/templates/docker.yaml", Typeflag: tar.TypeReg, Mode: 0o644},
	}, map[string]string{"./bin/limactl": "limactl", "./share/lima/lima-guestagent.Linux-aarch64.gz": "agent", "./share/lima/templates/docker.yaml": "x"})
	docker := tarGz(t, []tar.Header{
		{Name: "docker/", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "docker/docker", Typeflag: tar.TypeReg, Mode: 0o755},
	}, map[string]string{"docker/docker": "docker"})
	s.assets = map[string][]asset{"arm64": {
		{name: "Colima", url: "https://x/colima", sha256: sum(colima), kind: assetBinary, dest: "colima"},
		{name: "Lima", url: "https://x/lima.tgz", sha256: sum(lima), kind: assetLimaTar},
		{name: "Docker CLI", url: "https://x/docker.tgz", sha256: sum(docker), kind: assetDockerTgz},
	}}
	f.downloads["https://x/colima"] = colima
	f.downloads["https://x/lima.tgz"] = lima
	f.downloads["https://x/docker.tgz"] = docker
}

func TestMacFreshInstall(t *testing.T) {
	s, f := newFake(t, "darwin")
	fakeAssets(t, s, f)
	f.upAfter["colima start"] = "managed"
	e, err := s.Ensure(context.Background())
	if err != nil || e.Kind != KindManaged || !f.up["managed"] || f.up["system"] {
		t.Fatalf("e=%+v err=%v calls=%q", e, err, f.calls)
	}
	dir := filepath.Join(s.root, installKey)
	for _, p := range []string{"bin/colima", "bin/docker", "lima/bin/limactl", "lima/share/lima/lima-guestagent.Linux-aarch64.gz", readyFile} {
		if _, err := os.Stat(filepath.Join(dir, p)); err != nil {
			t.Errorf("missing %s: %v", p, err)
		}
	}
	if st, err := os.Stat(filepath.Join(dir, "bin", "colima")); err != nil || st.Mode()&0o100 == 0 {
		t.Errorf("colima not executable: %v", err)
	}
	if target, err := os.Readlink(filepath.Join(dir, "lima", "share", "doc", "lima", "templates")); err != nil || target != "../../lima/templates" {
		t.Errorf("symlink: %q %v", target, err)
	}
	entries, _ := os.ReadDir(s.root)
	for _, en := range entries {
		if strings.HasPrefix(en.Name(), ".install-") {
			t.Errorf("temp dir left behind: %s", en.Name())
		}
	}
	if !f.logged("no admin password") || !f.logged("Docker engine ready") {
		t.Errorf("progress lines missing: %q", f.logs)
	}
	if f.has("sudo") {
		t.Error("the macOS engine must not need sudo")
	}
}

func TestChecksumMismatchFailsClosed(t *testing.T) {
	s, f := newFake(t, "darwin")
	fakeAssets(t, s, f)
	f.downloads["https://x/lima.tgz"] = append([]byte{}, f.downloads["https://x/lima.tgz"]...)
	f.downloads["https://x/lima.tgz"][20] ^= 0xff
	_, err := s.Ensure(context.Background())
	if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("err = %v", err)
	}
	if _, ok := s.installedKey(); ok {
		t.Fatal("a failed install must not look installed")
	}
	entries, _ := os.ReadDir(s.root)
	if len(entries) != 0 {
		t.Fatalf("left behind: %v", entries)
	}
	if f.has("colima start") {
		t.Fatal("started colima after a failed install")
	}
}

func TestExtractRefusesEscapes(t *testing.T) {
	cases := map[string][]tar.Header{
		"dotdot":      {{Name: "../evil", Typeflag: tar.TypeReg, Mode: 0o644}},
		"absolute":    {{Name: "/tmp/evil", Typeflag: tar.TypeReg, Mode: 0o644}},
		"symlink out": {{Name: "a", Typeflag: tar.TypeSymlink, Linkname: "../../etc"}},
		"symlink abs": {{Name: "a", Typeflag: tar.TypeSymlink, Linkname: "/etc"}},
		// Lexically local, really outside: "x" -> "." then "x/y" -> "..".
		"link under a link": {{Name: "x", Typeflag: tar.TypeSymlink, Linkname: "."}, {Name: "x/y", Typeflag: tar.TypeSymlink, Linkname: ".."}},
		// "y" -> "x/.." is dest itself while x is a dir, but "x" -> "d/e"
		// created afterwards would move it: refused at x.
		"redirect a target": {{Name: "y", Typeflag: tar.TypeSymlink, Linkname: "x/.."}, {Name: "x", Typeflag: tar.TypeSymlink, Linkname: "d/e"}},
		// A target that walks through an existing link.
		"target through a link": {{Name: "l", Typeflag: tar.TypeSymlink, Linkname: "."}, {Name: "m", Typeflag: tar.TypeSymlink, Linkname: "l/.."}},
		"file under a link":     {{Name: "l", Typeflag: tar.TypeSymlink, Linkname: "sub"}, {Name: "l/f", Typeflag: tar.TypeReg, Mode: 0o644}},
	}
	for name, hs := range cases {
		dir := t.TempDir()
		err := extractTarGz(bytes.NewReader(tarGz(t, hs, nil)), filepath.Join(dir, "dest"), func(n string) (string, bool) { return n, true })
		if err == nil {
			t.Errorf("%s: extracted", name)
		}
	}
}

// Archive paths are slash paths whatever the host: absolute, drive,
// backslash and climbing names and link targets are refused by the path
// check itself on every OS (before anything touches the disk), not left to
// how the host's filepath parses them.
func TestExtractRefusesHostSpecificPaths(t *testing.T) {
	cases := map[string]tar.Header{
		"slash root":          {Name: "/evil", Typeflag: tar.TypeReg, Mode: 0o644},
		"backslash root":      {Name: `\evil`, Typeflag: tar.TypeReg, Mode: 0o644},
		"backslash dotdot":    {Name: `..\evil`, Typeflag: tar.TypeReg, Mode: 0o644},
		"inner backslash":     {Name: `a\..\..\evil`, Typeflag: tar.TypeReg, Mode: 0o644},
		"drive":               {Name: "C:/evil", Typeflag: tar.TypeReg, Mode: 0o644},
		"clean to dotdot":     {Name: "a/../../evil", Typeflag: tar.TypeReg, Mode: 0o644},
		"link slash root":     {Name: "l", Typeflag: tar.TypeSymlink, Linkname: "/etc"},
		"link backslash root": {Name: "l", Typeflag: tar.TypeSymlink, Linkname: `\etc`},
		"link backslash up":   {Name: "l", Typeflag: tar.TypeSymlink, Linkname: `..\..\etc`},
		"link drive":          {Name: "l", Typeflag: tar.TypeSymlink, Linkname: `C:\Windows`},
		"link unc":            {Name: "l", Typeflag: tar.TypeSymlink, Linkname: `\\server\share`},
		"link climbs":         {Name: "a/l", Typeflag: tar.TypeSymlink, Linkname: "../../etc"},
	}
	for name, h := range cases {
		dir := t.TempDir()
		dest := filepath.Join(dir, "dest")
		err := extractTarGz(bytes.NewReader(tarGz(t, []tar.Header{h}, nil)), dest, func(n string) (string, bool) { return n, true })
		if err == nil || !(strings.Contains(err.Error(), "escapes") || strings.Contains(err.Error(), "absolute")) {
			t.Errorf("%s: err = %v", name, err)
		}
		if entries, _ := os.ReadDir(dir); len(entries) > 1 {
			t.Errorf("%s: wrote %v", name, entries)
		}
	}
	for in, want := range map[string]string{"a/./b/": "a/b", "./x": "x", "a/../b": "b", "": ".", "./": "."} {
		if got, err := archivePath(in); err != nil || got != want {
			t.Errorf("archivePath(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

// A regular file at a path where a symlink was replaces the link; it never
// writes through it.
func TestExtractFileReplacesLink(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "dest")
	outside := filepath.Join(dir, "victim")
	if err := os.WriteFile(outside, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dest, "f")); err != nil { // e.g. left by a crashed run
		t.Skipf("cannot create symlinks here: %v", err) // Windows without the privilege
	}
	arc := tarGz(t, []tar.Header{{Name: "f", Typeflag: tar.TypeReg, Mode: 0o644}}, map[string]string{"f": "new"})
	if err := extractTarGz(bytes.NewReader(arc), dest, func(n string) (string, bool) { return n, true }); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(outside); string(b) != "keep" {
		t.Fatalf("wrote through the link: %q", b)
	}
	if fi, err := os.Lstat(filepath.Join(dest, "f")); err != nil || fi.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("f is still a link: %v", err)
	}
}

func TestCompareKeys(t *testing.T) {
	older := "colima-0.9.0_lima-1.0.0_docker-28.0.0"
	if compareKeys(installKey, older) <= 0 || compareKeys(older, installKey) >= 0 {
		t.Fatal("0.10.3 must sort after 0.9.0")
	}
	if compareKeys("colima-0.10.3_lima-2.3.0_docker-29.10.0", "colima-0.10.3_lima-2.10.0_docker-29.10.0") >= 0 {
		t.Fatal("lima 2.10.0 is newer than 2.3.0")
	}
	if compareKeys(installKey, installKey) != 0 {
		t.Fatal("equal keys")
	}
}

func TestInstalledKeyPicksNewestBySemver(t *testing.T) {
	s, _ := newFake(t, "darwin")
	s.key = "colima-0.11.0_lima-2.4.0_docker-30.0.0" // pinned set not installed
	installManagedFiles(t, s, "colima-0.9.0_lima-1.0.0_docker-28.0.0")
	installManagedFiles(t, s, installKey)
	if k, ok := s.installedKey(); !ok || k != installKey {
		t.Fatalf("installedKey = %q", k)
	}
}

func TestUpgradeInstallsNewKeyAndPrunesOlderOnly(t *testing.T) {
	s, f := newFake(t, "darwin")
	fakeAssets(t, s, f)
	older := "colima-0.9.0_lima-1.0.0_docker-28.0.0"
	newer := "colima-0.11.0_lima-2.4.0_docker-30.0.0" // a newer CLI's, before a downgrade
	installManagedFiles(t, s, older)
	installManagedFiles(t, s, newer)
	existingVM(t, s)
	f.upAfter["colima start"] = "managed"
	// The pinned set is missing: a terminal run installs it and starts the
	// VM with it, then prunes only what is older than the pinned set.
	e, err := s.Ensure(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if e.Docker != managedDocker(s, installKey) {
		t.Fatalf("docker = %s, want the pinned install", e.Docker)
	}
	if _, err := os.Stat(filepath.Join(s.root, older)); !os.IsNotExist(err) {
		t.Fatalf("older install kept: %v", err)
	}
	if _, err := os.Stat(filepath.Join(s.root, newer)); err != nil {
		t.Fatalf("newer install pruned: %v", err)
	}
}

func TestNonInteractiveUsesOlderInstallWithoutDownload(t *testing.T) {
	s, f := newFake(t, "darwin")
	s.interactive = false
	old := "colima-0.9.0_lima-1.0.0_docker-28.0.0"
	installManagedFiles(t, s, old)
	existingVM(t, s)
	f.upAfter["colima start"] = "managed"
	e, err := s.Ensure(context.Background())
	if err != nil || e.Docker != managedDocker(s, old) || f.has("GET ") {
		t.Fatalf("e=%+v err=%v calls=%q", e, err, f.calls)
	}
}

func TestInstallCleansLeftovers(t *testing.T) {
	s, f := newFake(t, "darwin")
	fakeAssets(t, s, f)
	stale := filepath.Join(s.root, ".install-123")
	fresh := filepath.Join(s.root, ".install-456")
	half := filepath.Join(s.root, installKey) // no .ready: a crashed rename
	for _, d := range []string{stale, fresh, filepath.Join(half, "bin")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	old := f.clock.Add(-2 * time.Hour)
	if err := os.Chtimes(stale, old, old); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(fresh, f.clock, f.clock)
	if _, err := s.installManaged(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatal("stale temp dir kept")
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Fatal("a temp dir of a possibly running install was removed")
	}
	if !s.ready(installKey) {
		t.Fatal("not installed over the half dir")
	}
}
