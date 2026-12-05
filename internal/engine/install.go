package engine

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// ready reports whether dir is a finished install (installManaged writes
// .ready last and only then renames the dir into place).
func (s *Setup) ready(key string) bool {
	return s.exists(filepath.Join(s.root, key, readyFile))
}

// installedKey is the pinned install if it is there, else the newest other
// finished one (an older CLI's; still usable without a download).
func (s *Setup) installedKey() (string, bool) {
	if s.ready(s.key) {
		return s.key, true
	}
	entries, err := os.ReadDir(s.root)
	if err != nil {
		return "", false
	}
	best := ""
	for _, e := range entries {
		if e.IsDir() && strings.HasPrefix(e.Name(), "colima-") && s.ready(e.Name()) &&
			(best == "" || compareKeys(e.Name(), best) > 0) {
			best = e.Name()
		}
	}
	return best, best != ""
}

// compareKeys orders install keys ("colima-0.10.3_lima-2.3.0_docker-29.10.0")
// by their versions numerically, colima first (0.10.3 is newer than 0.9.0).
func compareKeys(a, b string) int {
	va, vb := keyVersions(a), keyVersions(b)
	for i := 0; i < len(va) && i < len(vb); i++ {
		if c := compareVersions(va[i], vb[i]); c != 0 {
			return c
		}
	}
	return strings.Compare(a, b)
}

func keyVersions(key string) []string {
	var vs []string
	for _, part := range strings.Split(key, "_") {
		if i := strings.LastIndexByte(part, '-'); i >= 0 {
			vs = append(vs, part[i+1:])
		}
	}
	return vs
}

func compareVersions(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

// staleInstall: a .install-* temp dir older than this is a crashed run's
// leftover (a live install finishes in minutes).
const staleInstall = time.Hour

func (s *Setup) cleanStaleInstalls() {
	entries, err := os.ReadDir(s.root)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), ".install-") {
			continue
		}
		if fi, err := e.Info(); err == nil && s.now().Sub(fi.ModTime()) > staleInstall {
			_ = os.RemoveAll(filepath.Join(s.root, e.Name()))
		}
	}
}

// installManaged downloads and verifies the pinned assets for this Mac
// into a temp dir under root and renames it into place: a failure or an
// interrupted run never leaves a half install behind under the final name.
func (s *Setup) installManaged(ctx context.Context) (string, error) {
	if s.ready(s.key) {
		return s.key, nil
	}
	assets, ok := s.assets[s.arch]
	if !ok {
		return "", fmt.Errorf("no clux-managed Docker engine for %s", s.arch)
	}
	if err := os.MkdirAll(s.root, 0o755); err != nil {
		return "", err
	}
	s.cleanStaleInstalls()
	tmp, err := os.MkdirTemp(s.root, ".install-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)

	total := 0
	var names []string
	for _, a := range assets {
		total += a.mb
		names = append(names, a.name)
	}
	s.say("Setting up Docker for clux (one time, no admin password needed): downloading %s (about %d MB, usually under a minute)...", strings.Join(names, ", "), total)
	for _, a := range assets {
		if err := s.fetchAsset(ctx, a, tmp); err != nil {
			return "", err
		}
	}
	if err := os.WriteFile(filepath.Join(tmp, readyFile), []byte(s.key+"\n"), 0o644); err != nil {
		return "", err
	}
	final := filepath.Join(s.root, s.key)
	if _, err := os.Lstat(final); err == nil && !s.ready(s.key) {
		// Not a finished install (no .ready): nothing uses it.
		if err := os.RemoveAll(final); err != nil {
			return "", err
		}
	}
	if err := os.Rename(tmp, final); err != nil {
		if s.ready(s.key) { // another clux finished first
			return s.key, nil
		}
		return "", fmt.Errorf("installing the Docker engine into %s: %w", final, err)
	}
	return s.key, nil
}

// fetchAsset downloads a into dir, checks its SHA-256 before anything is
// extracted or made executable (fail closed), and unpacks it.
func (s *Setup) fetchAsset(ctx context.Context, a asset, dir string) error {
	f, err := os.CreateTemp(dir, ".download-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	h := sha256.New()
	lw := &limitWriter{w: io.MultiWriter(f, h), left: maxAssetBytes}
	if err := s.download(ctx, a.url, lw); err != nil {
		return fmt.Errorf("downloading %s: %w", a.name, err)
	}
	if got := hex.EncodeToString(h.Sum(nil)); !strings.EqualFold(got, a.sha256) {
		return fmt.Errorf("downloading %s: checksum mismatch (got %s, want %s); refusing to install it", a.name, got, a.sha256)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	switch a.kind {
	case assetBinary:
		if err := os.MkdirAll(filepath.Join(dir, "bin"), 0o755); err != nil {
			return err
		}
		dst, err := os.OpenFile(filepath.Join(dir, "bin", a.dest), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
		if err != nil {
			return err
		}
		_, err = io.Copy(dst, f)
		if cerr := dst.Close(); err == nil {
			err = cerr
		}
		return err
	case assetLimaTar:
		return extractTarGz(f, filepath.Join(dir, "lima"), func(name string) (string, bool) {
			name = strings.TrimPrefix(name, "./")
			return name, name != "" && name != "."
		})
	case assetDockerTgz:
		err := extractTarGz(f, filepath.Join(dir, "bin"), func(name string) (string, bool) {
			return "docker", strings.TrimPrefix(name, "./") == "docker/docker"
		})
		if err != nil {
			return err
		}
		if !s.exists(filepath.Join(dir, "bin", "docker")) {
			return fmt.Errorf("%s: archive has no docker/docker", a.name)
		}
		return nil
	}
	return fmt.Errorf("unknown asset kind for %s", a.name)
}

type limitWriter struct {
	w    io.Writer
	left int64
}

func (l *limitWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > l.left {
		return 0, fmt.Errorf("larger than %d bytes", maxAssetBytes)
	}
	l.left -= int64(len(p))
	return l.w.Write(p)
}

// extractTarGz unpacks the entries mapName accepts (it returns the path
// relative to dest). Directories, regular files and symlinks that stay
// inside dest are written; anything else (absolute or escaping paths,
// hard links, devices) is refused or skipped.
//
// Symlinks are checked against what is really on disk, not only
// lexically: nothing is written under an existing symlink, a regular file
// replaces (never writes through) a symlink at its path, a link's target
// path may not pass through an earlier link, and no later link may be
// created on the path of an earlier link's target (which would change
// where that link really points, e.g. "y" -> "x/.." then "x" -> ".").
func extractTarGz(r io.Reader, dest string, mapName func(string) (string, bool)) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	var written int64
	claimed := map[string]bool{} // paths earlier link targets resolve through
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		rel, ok := mapName(hdr.Name)
		if !ok {
			continue
		}
		rel = filepath.Clean(strings.TrimSuffix(rel, "/"))
		if !filepath.IsLocal(rel) {
			return fmt.Errorf("archive entry %q escapes the install dir", hdr.Name)
		}
		target := filepath.Join(dest, rel)
		if err := noSymlinkParents(dest, rel); err != nil {
			return err
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if isSymlink(target) {
				return fmt.Errorf("archive directory %q is a symlink already", rel)
			}
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			if isSymlink(target) {
				if err := os.Remove(target); err != nil {
					return err
				}
			}
			mode := os.FileMode(hdr.Mode&0o755) | 0o600
			f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
			if err != nil {
				return err
			}
			n, err := io.Copy(f, io.LimitReader(tr, maxExtractBytes-written+1))
			if cerr := f.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return err
			}
			written += n
			if written > maxExtractBytes {
				return fmt.Errorf("archive unpacks to more than %d bytes", maxExtractBytes)
			}
		case tar.TypeSymlink:
			if claimed[rel] {
				return fmt.Errorf("archive symlink %q would redirect an earlier link's target", rel)
			}
			if filepath.IsAbs(hdr.Linkname) {
				return fmt.Errorf("archive symlink %q -> %q escapes the install dir", hdr.Name, hdr.Linkname)
			}
			resolved := filepath.Join(filepath.Dir(rel), hdr.Linkname)
			if !filepath.IsLocal(resolved) {
				return fmt.Errorf("archive symlink %q -> %q escapes the install dir", hdr.Name, hdr.Linkname)
			}
			// Walk the target step by step, as the kernel will (not the
			// cleaned path: "x/.." goes through x): every path it passes
			// must be real (or not exist yet), and stays claimed for the
			// rest of the archive.
			var stack []string
			walk := strings.Split(filepath.Dir(rel), string(filepath.Separator))
			walk = append(walk, strings.Split(filepath.FromSlash(hdr.Linkname), string(filepath.Separator))...)
			for _, part := range walk {
				switch part {
				case "", ".":
					continue
				case "..":
					if len(stack) == 0 {
						return fmt.Errorf("archive symlink %q -> %q escapes the install dir", hdr.Name, hdr.Linkname)
					}
					stack = stack[:len(stack)-1]
					continue
				}
				stack = append(stack, part)
				p := filepath.Join(stack...)
				if p != rel && isSymlink(filepath.Join(dest, p)) {
					return fmt.Errorf("archive symlink %q -> %q points through another symlink", hdr.Name, hdr.Linkname)
				}
				claimed[p] = true
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			if fi, err := os.Lstat(target); err == nil {
				if fi.IsDir() {
					return fmt.Errorf("archive symlink %q replaces a directory", rel)
				}
				if err := os.Remove(target); err != nil {
					return err
				}
			}
			if err := os.Symlink(hdr.Linkname, target); err != nil {
				return err
			}
		default:
			// Hard links, devices, fifos: nothing the engine needs.
		}
	}
}

func isSymlink(p string) bool {
	fi, err := os.Lstat(p)
	return err == nil && fi.Mode()&os.ModeSymlink != 0
}

// noSymlinkParents refuses an entry under a symlink an earlier entry made.
func noSymlinkParents(dest, rel string) error {
	dir := dest
	for _, p := range strings.Split(filepath.Dir(rel), string(filepath.Separator)) {
		if p == "." || p == "" {
			continue
		}
		dir = filepath.Join(dir, p)
		if isSymlink(dir) {
			return fmt.Errorf("archive entry %q is under a symlink", rel)
		}
	}
	return nil
}

// pruneOld removes finished installs of OLDER pinned sets (binaries only;
// the VM in vm/ is shared by all of them). Called after the pinned set
// started the VM, so nothing runs from them any more. A newer install (a
// newer CLI's, before a downgrade) is kept.
func (s *Setup) pruneOld() {
	entries, err := os.ReadDir(s.root)
	if err != nil {
		return
	}
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() && n != s.key && strings.HasPrefix(n, "colima-") && s.ready(n) && compareKeys(n, s.key) < 0 {
			if os.RemoveAll(filepath.Join(s.root, n)) == nil {
				s.say("Removed the previous clux Docker engine binaries (%s)", n)
			}
		}
	}
}
