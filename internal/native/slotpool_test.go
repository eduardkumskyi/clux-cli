package native

import (
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func skipOnWindows(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("native macOS runtime: POSIX paths, never runs on Windows")
	}
}

func poolConfig(slots, retired []Slot) Config {
	return Config{Version: configVersion, OwnerUID: 501, Slots: slots, Retired: retired, SlotsGID: 470, CtlGID: 471,
		ProxyPort: DefaultProxyPort, BinaryPath: "/usr/local/libexec/clux-native/clux"}
}

// The pool grows and shrinks at run time, so slot numbers may have gaps;
// what stays enforced is the fixed shape of every account.
func TestConfigSparseSlotsAndRetired(t *testing.T) {
	skipOnWindows(t)
	c := poolConfig([]Slot{{1, "_clux1", 431, 431}, {3, "_clux3", 433, 433}}, []Slot{{2, "_clux2", 432, 432}})
	if err := c.Validate(); err != nil {
		t.Fatalf("sparse pool rejected: %v", err)
	}
	if s, ok := c.Slot(3); !ok || s.UID != 433 {
		t.Fatalf("Slot(3) = %+v %v", s, ok)
	}
	if _, ok := c.Slot(2); ok {
		t.Fatal("a retired slot is not in the pool")
	}
	if got := c.AgentUIDs(); !reflect.DeepEqual(got, []int{431, 433, 432}) {
		t.Fatalf("pf must keep covering retired accounts: %v", got)
	}
	for name, mut := range map[string]func(*Config){
		"number above max":       func(c *Config) { c.Slots[1] = Slot{MaxSlots + 1, SlotUser(MaxSlots + 1), 433, 433} },
		"name not of its number": func(c *Config) { c.Slots[1].User = "_clux4" },
		"retired number in pool": func(c *Config) { c.Retired[0] = Slot{3, "_clux3", 432, 432} },
		"retired uid reused":     func(c *Config) { c.Retired[0].UID = 431 },
		"retired uid out of range": func(c *Config) {
			c.Retired[0].UID = 501
		},
	} {
		cc := poolConfig([]Slot{{1, "_clux1", 431, 431}, {3, "_clux3", 433, 433}}, []Slot{{2, "_clux2", 432, 432}})
		mut(&cc)
		if cc.Validate() == nil {
			t.Errorf("%s: accepted %+v", name, cc)
		}
	}
}

func TestNextSlotNumberAndCopies(t *testing.T) {
	skipOnWindows(t)
	c := poolConfig([]Slot{{1, "_clux1", 431, 431}, {3, "_clux3", 433, 433}}, nil)
	if n := c.NextSlotNumber(); n != 2 {
		t.Fatalf("next = %d, want the gap 2", n)
	}
	r := poolConfig([]Slot{{1, "_clux1", 431, 431}}, []Slot{{5, "_clux5", 435, 435}, {4, "_clux4", 434, 434}})
	if n := r.NextSlotNumber(); n != 4 {
		t.Fatalf("next = %d, want retired 4 reused first", n)
	}
	grown := r.WithSlot(Slot{4, "_clux4", 434, 434})
	if len(grown.Slots) != 2 || grown.Slots[1].N != 4 || len(grown.Retired) != 1 || grown.Retired[0].N != 5 {
		t.Fatalf("WithSlot: %+v", grown)
	}
	if len(r.Slots) != 1 || len(r.Retired) != 2 {
		t.Fatal("WithSlot changed its receiver")
	}
	mid := c.WithSlot(Slot{2, "_clux2", 432, 432})
	if got := []int{mid.Slots[0].N, mid.Slots[1].N, mid.Slots[2].N}; !reflect.DeepEqual(got, []int{1, 2, 3}) {
		t.Fatalf("WithSlot keeps the order: %v", got)
	}
	if err := mid.Validate(); err != nil {
		t.Fatal(err)
	}
	gone := mid.WithoutSlot(2, false)
	if len(gone.Slots) != 2 || len(gone.Retired) != 0 {
		t.Fatalf("WithoutSlot: %+v", gone)
	}
	kept := mid.WithoutSlot(2, true)
	if len(kept.Slots) != 2 || len(kept.Retired) != 1 || kept.Retired[0].UID != 432 {
		t.Fatalf("WithoutSlot(retire): %+v", kept)
	}
	full := poolConfig(nil, nil)
	for n := 1; n <= MaxSlots; n++ {
		full.Slots = append(full.Slots, Slot{n, SlotUser(n), 400 + n, 400 + n})
	}
	if n := full.NextSlotNumber(); n != 0 {
		t.Fatalf("full pool: next = %d", n)
	}
}

func TestPlanSlots(t *testing.T) {
	have := []Slot{{1, "_clux1", 431, 431}, {3, "_clux3", 433, 433}, {4, "_clux4", 434, 434}}
	prev := prevConfig{Version: configVersion, Slots: have}
	held := map[int][]string{3: {"622"}}
	ws := func(s Slot) []string { return held[s.N] }

	keep, removed, err := planSlots(prevConfig{}, 0, ws)
	if err != nil || !reflect.DeepEqual(keep, []int{1}) || removed != nil {
		t.Fatalf("first install: %v %v %v", keep, removed, err)
	}
	keep, removed, err = planSlots(prev, 0, ws)
	if err != nil || !reflect.DeepEqual(keep, []int{1, 3, 4}) || removed != nil {
		t.Fatalf("re-install keeps the pool as is: %v %v %v", keep, removed, err)
	}
	keep, _, err = planSlots(prev, 5, ws)
	if err != nil || !reflect.DeepEqual(keep, []int{1, 2, 3, 4, 5}) {
		t.Fatalf("grow fills gaps first: %v %v", keep, err)
	}
	keep, removed, err = planSlots(prev, 1, ws)
	if err != nil || !reflect.DeepEqual(keep, []int{3}) || len(removed) != 2 {
		t.Fatalf("shrink keeps the slot holding a workspace: %v %v %v", keep, removed, err)
	}
	held[1] = []string{"700"}
	if _, _, err := planSlots(prev, 1, ws); err == nil || !strings.Contains(err.Error(), "622") {
		t.Fatalf("shrink below the held slots: %v", err)
	}
}
