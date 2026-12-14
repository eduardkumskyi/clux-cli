package hostsession

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// SlotMap is the owner side's workspace -> native slot assignment
// (~/.clux/native-slots.json). A workspace keeps its slot from its first
// start until it is deleted, because its files live in that slot user's
// home and nothing else may read them; a slot therefore holds at most one
// workspace. The pool itself grows and shrinks (root's slot keeper), so the
// map only records who holds what; the candidates come from the caller.
//
// Each assignment also records who it was made for -- the backend (its
// normalized URL) and the host id there -- because workspace ids are only
// unique within one backend: after a login to another backend (or as
// another host), commands and reconciles must never reach the files of a
// workspace of the same id from before. Entries from before that record
// ("legacy") are adopted when their backend lists them at registration.
type SlotMap struct {
	path string

	mu     sync.Mutex
	m      map[string]int
	owners map[string]Identity
	// missing: when a registration's list first lacked the workspace (a
	// wipe is due only if a later one still lacks it; see Reconcile).
	missing map[string]time.Time
}

// Identity names who a workspace id belongs to. Host 0 with a backend: an
// assignment from before host ids were recorded, stamped with the only
// backend it can belong to (StampLegacy); it is that backend's, any host.
type Identity struct {
	Backend string `json:"backend"`
	Host    int64  `json:"host"`
}

// Known reports whether the identity is recorded (false: legacy entry).
func (i Identity) Known() bool { return i.Backend != "" && i.Host > 0 }

// SlotEntry is one assignment.
type SlotEntry struct {
	Slot  int
	Owner Identity
}

type slotMapFile struct {
	Workspaces map[string]int       `json:"workspaces"`
	Owners     map[string]Identity  `json:"owners,omitempty"`
	Missing    map[string]time.Time `json:"missing_since,omitempty"`
}

// LoadSlotMap reads the assignments (a missing file is an empty map).
func LoadSlotMap(path string) (*SlotMap, error) {
	s := &SlotMap{path: path, m: map[string]int{}, owners: map[string]Identity{}, missing: map[string]time.Time{}}
	b, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if len(b) > 0 {
		var f slotMapFile
		if err := json.Unmarshal(b, &f); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		for id, n := range f.Workspaces {
			if n >= 1 {
				s.m[id] = n
				if o := f.Owners[id]; o.Backend != "" {
					s.owners[id] = o
				}
				if t, ok := f.Missing[id]; ok {
					s.missing[id] = t
				}
			}
		}
	}
	return s, nil
}

// Held counts the workspaces holding a slot.
func (s *SlotMap) Held() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.m)
}

// Used reports which slot numbers are held.
func (s *SlotMap) Used() map[int]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.usedLocked()
}

// Lookup returns the slot workspace id holds.
func (s *SlotMap) Lookup(id string) (int, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.m[id]
	return n, ok
}

// Entry returns id's assignment with its owner.
func (s *SlotMap) Entry(id string) (SlotEntry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.m[id]
	return SlotEntry{Slot: n, Owner: s.owners[id]}, ok
}

// Snapshot copies every assignment.
func (s *SlotMap) Snapshot() map[string]SlotEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]SlotEntry, len(s.m))
	for id, n := range s.m {
		out[id] = SlotEntry{Slot: n, Owner: s.owners[id]}
	}
	return out
}

// Assign gives id (owned by owner) the lowest of candidates that nobody
// holds and that usable accepts (the slot's supervisor answers, holds no
// other workspace's files, root reports it wiped). ok is false when no
// candidate is free: the caller grows the pool. An id that already has a
// slot is the caller's to check (Entry); Assign refuses it.
func (s *SlotMap) Assign(id string, owner Identity, candidates []int, usable func(slot int) bool) (slot int, ok bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n, ok := s.m[id]; ok {
		return 0, false, fmt.Errorf("workspace %s already holds slot %d", id, n)
	}
	sorted := append([]int(nil), candidates...)
	sort.Ints(sorted)
	used := s.usedLocked()
	for _, n := range sorted {
		if n < 1 || used[n] || (usable != nil && !usable(n)) {
			continue
		}
		s.m[id] = n
		if owner.Backend != "" {
			s.owners[id] = owner
		}
		if err := s.saveLocked(); err != nil {
			delete(s.m, id)
			delete(s.owners, id)
			return 0, false, err
		}
		return n, true, nil
	}
	return 0, false, nil
}

// StampLegacy records backend (normalized) as the owner of every
// assignment that names none: before owners were recorded, the agent only
// ever talked to the backend it is logged in to. From then on such an
// entry is that backend's only (any host id of it, until one adopts it).
func (s *SlotMap) StampLegacy(backend string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if backend == "" {
		return 0, nil
	}
	n := 0
	for id := range s.m {
		if s.owners[id].Backend == "" {
			s.owners[id] = Identity{Backend: backend}
			n++
		}
	}
	if n == 0 {
		return 0, nil
	}
	return n, s.saveLocked()
}

// MissingSince is when a registration's list first lacked id.
func (s *SlotMap) MissingSince(id string) (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.missing[id]
	return t, ok
}

// SetMissing records (t non-zero) or clears (zero t) when a registration's
// list first lacked id.
func (s *SlotMap) SetMissing(id string, t time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.m[id]; !ok {
		return nil
	}
	if t.IsZero() {
		if _, ok := s.missing[id]; !ok {
			return nil
		}
		delete(s.missing, id)
	} else {
		s.missing[id] = t.UTC()
	}
	return s.saveLocked()
}

// SetOwner records who an assignment belongs to.
func (s *SlotMap) SetOwner(id string, owner Identity) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.m[id]; !ok || !owner.Known() || s.owners[id] == owner {
		return nil
	}
	s.owners[id] = owner
	return s.saveLocked()
}

// Release frees id's slot (after the slot was wiped).
func (s *SlotMap) Release(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.m[id]; !ok {
		return nil
	}
	delete(s.m, id)
	delete(s.owners, id)
	delete(s.missing, id)
	return s.saveLocked()
}

func (s *SlotMap) usedLocked() map[int]bool {
	used := map[int]bool{}
	for _, n := range s.m {
		used[n] = true
	}
	return used
}

func (s *SlotMap) saveLocked() error {
	if s.path == "" {
		return nil
	}
	f := slotMapFile{Workspaces: s.m}
	if len(s.owners) > 0 {
		f.Owners = s.owners
	}
	if len(s.missing) > 0 {
		f.Missing = s.missing
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	rnd := make([]byte, 6)
	_, _ = rand.Read(rnd)
	tmp := filepath.Join(filepath.Dir(s.path), "."+filepath.Base(s.path)+"."+hex.EncodeToString(rnd)+".tmp")
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// NormalizeBackend is the form a backend URL is recorded in: scheme and
// host lowercased, default ports and trailing slashes dropped, so the same
// backend always compares equal.
func NormalizeBackend(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return strings.TrimRight(strings.ToLower(strings.TrimSpace(raw)), "/")
	}
	scheme, host := strings.ToLower(u.Scheme), strings.ToLower(u.Host)
	switch {
	case scheme == "https" && strings.HasSuffix(host, ":443"):
		host = strings.TrimSuffix(host, ":443")
	case scheme == "http" && strings.HasSuffix(host, ":80"):
		host = strings.TrimSuffix(host, ":80")
	}
	return scheme + "://" + host + strings.TrimRight(u.EscapedPath(), "/")
}
