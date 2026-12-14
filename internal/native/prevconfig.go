package native

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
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
	if p.Version == configVersion {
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
	if prev.Version != configVersion || len(prev.Slots) == 0 {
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
