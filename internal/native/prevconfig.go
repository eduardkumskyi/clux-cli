package native

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

// prevConfig is the part of an installed config (any version) install
// reuses: the proxy port (kept across the single-user -> slots migration,
// so running `clux host start`s keep their proxy URL) and the slots.
type prevConfig struct {
	Version   int    `json:"version"`
	ProxyPort int    `json:"proxy_port"`
	Slots     []Slot `json:"slots"`
	Retired   []Slot `json:"retired_slots"`
}

func readPrevConfig(path string) prevConfig {
	var p prevConfig
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &p)
	}
	p.Slots, p.Retired = nil, nil
	if p.Version >= minConfigVersion {
		if c, err := loadConfig(path); err == nil {
			p.Slots, p.Retired = c.Slots, c.Retired
		}
	}
	return p
}

// planSlots decides which slot numbers an install keeps and which it
// removes. An installed pool is kept as it is (its numbers may have gaps:
// the pool grows and shrinks at run time); --slots N grows it with the
// lowest free numbers, or shrinks it by removing the highest-numbered slots
// that hold no workspace. A first install creates DefaultSlots.
func planSlots(prev prevConfig, want int, workspaces func(Slot) []string) (keep []int, removed []Slot, err error) {
	if prev.Version < minConfigVersion || len(prev.Slots) == 0 {
		if want == 0 {
			want = DefaultSlots
		}
		for n := 1; n <= want; n++ {
			keep = append(keep, n)
		}
		return keep, nil, nil
	}
	have := append([]Slot(nil), prev.Slots...)
	if want == 0 || want == len(have) {
		for _, s := range have {
			keep = append(keep, s.N)
		}
		return keep, nil, nil
	}
	if want > len(have) {
		used := map[int]bool{}
		for _, s := range have {
			used[s.N] = true
			keep = append(keep, s.N)
		}
		for n := 1; n <= MaxSlots && len(keep) < want; n++ {
			if !used[n] {
				keep = append(keep, n)
			}
		}
		sort.Ints(keep)
		return keep, nil, nil
	}
	// Shrinking: never take a slot away from a workspace.
	drop := map[int]bool{}
	for i := len(have) - 1; i >= 0 && len(have)-len(drop) > want; i-- {
		if len(workspaces(have[i])) == 0 {
			drop[have[i].N] = true
			removed = append(removed, have[i])
		}
	}
	if len(have)-len(drop) > want {
		var busy []string
		for _, s := range have {
			if ids := workspaces(s); len(ids) > 0 {
				busy = append(busy, fmt.Sprintf("slot %d (%s): %s", s.N, s.User, strings.Join(ids, ", ")))
			}
		}
		return nil, nil, fmt.Errorf("can't shrink to %d slot(s): %d hold workspaces (%s); delete them first", want, len(busy), strings.Join(busy, "; "))
	}
	for _, s := range have {
		if !drop[s.N] {
			keep = append(keep, s.N)
		}
	}
	return keep, removed, nil
}

// checkShrinkable refuses removing a slot root records as held.
func checkShrinkable(removed []Slot, state func(n int) (SlotState, error)) error {
	for _, s := range removed {
		st, err := state(s.N)
		if err != nil {
			return fmt.Errorf("slot %d: reading root's record: %w", s.N, err)
		}
		if st.ClaimedBy != "" {
			return fmt.Errorf("slot %d (%s) is held by workspace %s: delete it first, or keep more slots", s.N, s.User, st.ClaimedBy)
		}
	}
	return nil
}

// shrinkDeps is the system side of shrinkSlots.
type shrinkDeps struct {
	state   func(n int) (SlotState, error)
	wipe    func(s Slot) error
	destroy func(s Slot) (retired bool, err error)
}

// shrinkSlots takes removed slots off the machine: a slot root has not
// wiped since its last workspace (or ever) is wiped first -- the wipe
// strips setuid/setgid files and shared temp files of its uid, which must
// not outlive the account -- then destroyed. Returns the slots whose
// account macOS kept (they must stay covered by pf, as Retired).
func shrinkSlots(removed []Slot, d shrinkDeps) (retired []Slot, err error) {
	if err := checkShrinkable(removed, d.state); err != nil {
		return nil, err
	}
	for _, s := range removed {
		st, err := d.state(s.N)
		if err != nil {
			return retired, fmt.Errorf("slot %d: reading root's record: %w", s.N, err)
		}
		if !st.Removable() {
			if err := d.wipe(s); err != nil {
				return retired, fmt.Errorf("wiping slot %d before removing it: %w", s.N, err)
			}
		}
		kept, err := d.destroy(s)
		if err != nil {
			return retired, fmt.Errorf("removing slot %d: %w (re-run to retry)", s.N, err)
		}
		if kept {
			retired = append(retired, s)
		}
	}
	return retired, nil
}

// orphanSlots lists the slot numbers that have a supervisor LaunchDaemon
// (plists) or an account (accounts: number -> uid) but are neither in slots
// nor in retired, sorted.
func orphanSlots(slots, retired []Slot, plists []int, accounts map[int]int) []int {
	named := map[int]bool{}
	for _, s := range append(append([]Slot(nil), slots...), retired...) {
		named[s.N] = true
	}
	seen := map[int]bool{}
	var out []int
	add := func(n int) {
		if n >= 1 && n <= MaxSlots && !named[n] && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	for _, n := range plists {
		add(n)
	}
	for n := range accounts {
		add(n)
	}
	sort.Ints(out)
	return out
}

// supervisorPlistNumber reads n from "space.clux.native.supervisor.<n>.plist".
func supervisorPlistNumber(name string) (int, bool) {
	rest, ok := strings.CutPrefix(name, SupervisorLabelPrefix+".")
	if !ok {
		return 0, false
	}
	rest, ok = strings.CutSuffix(rest, ".plist")
	if !ok {
		return 0, false
	}
	n, err := strconv.Atoi(rest)
	return n, err == nil && n >= 1 && strconv.Itoa(n) == rest
}

// launchdOverride reads `launchctl print-disabled` output for label:
// "enabled", "disabled" or "" (no override).
func launchdOverride(out, label string) string {
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=>")
		if !ok || strings.Trim(strings.TrimSpace(k), `"`) != label {
			continue
		}
		switch strings.TrimSpace(v) {
		case "disabled", "true":
			return "disabled"
		case "enabled", "false":
			return "enabled"
		}
	}
	return ""
}
