package hostsession

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
)

// SlotMap is the owner side's workspace -> native slot assignment
// (~/.clux/native-slots.json). A workspace keeps its slot from its first
// start until it is deleted, because its files live in that slot user's
// home and nothing else may read them; a slot therefore holds at most one
// workspace. The pool itself grows and shrinks (root's slot keeper), so the
// map only records who holds what; the candidates come from the caller.
//
// Each assignment also records the backend host it was made for, so a
// reconcile against one host's workspace list (NativeRuntime.Reconcile)
// never touches another account's workspaces on the same Mac. Entries from
// before that field have host 0 ("unknown") until a reconcile finds them on
// its host's list.
type SlotMap struct {
	path string

	mu    sync.Mutex
	m     map[string]int
	hosts map[string]int64
}

// SlotEntry is one assignment.
type SlotEntry struct {
	Slot int
	// Host is the backend host id it was made for (0: unknown, older map).
	Host int64
}

type slotMapFile struct {
	Workspaces map[string]int   `json:"workspaces"`
	Hosts      map[string]int64 `json:"hosts,omitempty"`
}

// LoadSlotMap reads the assignments (a missing file is an empty map).
func LoadSlotMap(path string) (*SlotMap, error) {
	s := &SlotMap{path: path, m: map[string]int{}, hosts: map[string]int64{}}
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
				if h := f.Hosts[id]; h > 0 {
					s.hosts[id] = h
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

// Snapshot copies every assignment.
func (s *SlotMap) Snapshot() map[string]SlotEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]SlotEntry, len(s.m))
	for id, n := range s.m {
		out[id] = SlotEntry{Slot: n, Host: s.hosts[id]}
	}
	return out
}

// Assign returns id's slot. On first use it takes the lowest of
// candidates that nobody holds and that usable accepts (the slot's
// supervisor answers, holds no other workspace's files, root reports it
// wiped). ok is false when no candidate is free: the caller grows the pool.
// host is the backend host the workspace belongs to (0 if unknown).
func (s *SlotMap) Assign(id string, host int64, candidates []int, usable func(slot int) bool) (slot int, ok bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n, ok := s.m[id]; ok {
		return n, true, nil
	}
	sorted := append([]int(nil), candidates...)
	sort.Ints(sorted)
	used := s.usedLocked()
	for _, n := range sorted {
		if n < 1 || used[n] || (usable != nil && !usable(n)) {
			continue
		}
		s.m[id] = n
		if host > 0 {
			s.hosts[id] = host
		}
		if err := s.saveLocked(); err != nil {
			delete(s.m, id)
			delete(s.hosts, id)
			return 0, false, err
		}
		return n, true, nil
	}
	return 0, false, nil
}

// SetHost records the backend host an assignment belongs to.
func (s *SlotMap) SetHost(id string, host int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.m[id]; !ok || host <= 0 || s.hosts[id] == host {
		return nil
	}
	s.hosts[id] = host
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
	delete(s.hosts, id)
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
	if len(s.hosts) > 0 {
		f.Hosts = s.hosts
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
