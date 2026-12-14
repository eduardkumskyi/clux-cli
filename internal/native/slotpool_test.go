package native

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func skipOnWindows(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("native macOS runtime: POSIX paths, never runs on Windows")
	}
}

// poolConfig is a config at the version an install writes for it: a dense
// pool is version 2, like every install made before the elastic pool.
func poolConfig(slots, retired []Slot) Config {
	c := Config{OwnerUID: 501, Slots: slots, Retired: retired, SlotsGID: 470, CtlGID: 471,
		ProxyPort: DefaultProxyPort, BinaryPath: "/usr/local/libexec/clux-native/clux"}
	c.Version = c.FormatVersion()
	return c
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
	prev := prevConfig{Version: minConfigVersion, Slots: have}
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

// Finding: `clux native install --slots <fewer>` dropped a slot whose
// account macOS would not delete from the config (and so from pf and the
// setuid sweep), and removed slots without root wiping them first. Now a
// held slot stops the install before anything is touched, an unwiped slot
// is wiped first, and an account macOS keeps comes back as retired.
func TestShrinkSlots(t *testing.T) {
	removed := []Slot{{3, "_clux3", 433, 433}, {4, "_clux4", 434, 434}}
	states := map[int]SlotState{
		3: {Slot: 3, Known: true, Clean: true}, // wiped, free
		4: {Slot: 4, Known: true},              // dirty: wipe first
	}
	var calls []string
	d := shrinkDeps{
		state: func(n int) (SlotState, error) { return states[n], nil },
		wipe: func(s Slot) error {
			calls = append(calls, fmt.Sprintf("wipe %d", s.N))
			return nil
		},
		destroy: func(s Slot) (bool, error) {
			calls = append(calls, fmt.Sprintf("destroy %d", s.N))
			return s.N == 4, nil // macOS keeps _clux4
		},
	}
	retired, err := shrinkSlots(removed, d)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(calls, ","); got != "destroy 3,wipe 4,destroy 4" {
		t.Fatalf("calls %s", got)
	}
	if len(retired) != 1 || retired[0].N != 4 {
		t.Fatalf("retired %+v", retired)
	}

	calls = nil
	states[4] = SlotState{Slot: 4, Known: true, ClaimedBy: "622"}
	if _, err := shrinkSlots(removed, d); err == nil || !strings.Contains(err.Error(), "622") {
		t.Fatalf("held slot: %v", err)
	}
	if len(calls) != 0 {
		t.Fatalf("touched slots although one is held: %v", calls)
	}

	states[4] = SlotState{Slot: 4}
	d.wipe = func(Slot) error { return errors.New("processes keep coming back") }
	if _, err := shrinkSlots(removed[1:], d); err == nil {
		t.Fatal("removed a slot root could not wipe")
	}
}

// Format versions: a dense pool stays version 2 (older daemons keep working),
// gaps or retired accounts need 3 (older daemons refuse it: fail closed).
func TestConfigFormatVersion(t *testing.T) {
	skipOnWindows(t)
	dense := poolConfig([]Slot{{1, "_clux1", 431, 431}, {2, "_clux2", 432, 432}}, nil)
	dense.Version = 2
	if dense.FormatVersion() != 2 || dense.Validate() != nil {
		t.Fatalf("dense pool: v%d %v", dense.FormatVersion(), dense.Validate())
	}
	gap := poolConfig([]Slot{{1, "_clux1", 431, 431}, {3, "_clux3", 433, 433}}, nil)
	gap.Version = 2
	if gap.FormatVersion() != 3 || gap.Validate() == nil {
		t.Fatal("a pool with gaps written as version 2")
	}
	gap.Version = 3
	if err := gap.Validate(); err != nil {
		t.Fatal(err)
	}
	ret := poolConfig([]Slot{{1, "_clux1", 431, 431}}, []Slot{{2, "_clux2", 432, 432}})
	if ret.FormatVersion() != 3 {
		t.Fatal("retired accounts need version 3")
	}
	ret.Version = 4
	if ret.Validate() == nil {
		t.Fatal("unknown version accepted")
	}
}

func TestOrphanSlots(t *testing.T) {
	slots := []Slot{{1, "_clux1", 431, 431}, {3, "_clux3", 433, 433}}
	retired := []Slot{{2, "_clux2", 432, 432}}
	got := orphanSlots(slots, retired, []int{1, 3, 4}, map[int]int{1: 431, 2: 432, 3: 433, 5: 435})
	if !reflect.DeepEqual(got, []int{4, 5}) {
		t.Fatalf("orphans %v", got)
	}
	for name, want := range map[string]int{
		"space.clux.native.supervisor.4.plist":  4,
		"space.clux.native.supervisor.12.plist": 12,
	} {
		if n, ok := supervisorPlistNumber(name); !ok || n != want {
			t.Errorf("%s -> %d %v", name, n, ok)
		}
	}
	for _, bad := range []string{"space.clux.native.supervisor.plist", "space.clux.native.supervisor.04.plist", "space.clux.native.pf.plist", "space.clux.native.supervisor.x.plist"} {
		if _, ok := supervisorPlistNumber(bad); ok {
			t.Errorf("%s accepted", bad)
		}
	}
}

// Finding: a native.json that failed to load (corrupt, newer format) read
// as "no slots", and install then destroyed every slot account -- live
// workspaces included. Install now stops unless the file is missing.
func TestReadPrevConfigRefusesWhatItCantRead(t *testing.T) {
	skipOnWindows(t)
	dir := t.TempDir()
	write := func(name, body string) string {
		p := dir + "/" + name
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if p, err := readPrevConfig(dir + "/missing.json"); err != nil || p.Version != 0 {
		t.Fatalf("missing file is a fresh install: %+v %v", p, err)
	}
	for name, body := range map[string]string{
		"corrupt.json":   `{"version": 3, "slots": [`,
		"newer.json":     `{"version": 4, "owner_uid": 501}`,
		"invalid.json":   `{"version": 3, "owner_uid": 501, "slots": [{"n": 1, "user": "root", "uid": 0, "gid": 0}]}`,
		"noversion.json": `{"owner_uid": 501}`,
	} {
		if _, err := readPrevConfig(write(name, body)); err == nil {
			t.Errorf("%s read as installable", name)
		}
	}
	good := poolConfig([]Slot{{1, "_clux1", 431, 431}, {3, "_clux3", 433, 433}}, nil)
	good.Version = good.FormatVersion()
	b, _ := json.Marshal(good)
	if p, err := readPrevConfig(write("good.json", string(b))); err != nil || len(p.Slots) != 2 {
		t.Fatalf("good config: %+v %v", p, err)
	}
}

// Slot accounts no config names are kept in the pool when root records a
// holder or their home holds workspaces (or either can't be told); only
// empty, unheld ones may be wiped and removed.
func TestClassifyOrphans(t *testing.T) {
	states := map[int]SlotState{
		4: {Slot: 4, Known: true, ClaimedBy: "622"},
		5: {Slot: 5},
		6: {Slot: 6, Known: true, Clean: true},
		7: {Slot: 7},
		9: {Slot: 9},
	}
	data := map[int]bool{5: true}
	adopt, drop := classifyOrphans([]int{4, 5, 6, 7, 8, 9},
		func(n int) (SlotState, error) {
			if n == 8 {
				return SlotState{}, errors.New("unreadable record")
			}
			return states[n], nil
		},
		func(n int) (bool, error) {
			if n == 9 {
				return false, errors.New("permission denied")
			}
			return data[n], nil
		})
	if !reflect.DeepEqual(adopt, []int{4, 5, 8, 9}) || !reflect.DeepEqual(drop, []int{6, 7}) {
		t.Fatalf("adopt %v drop %v", adopt, drop)
	}
}

// The supervisors' watchdog stops workspaces only on a fresh status that
// shows pf not confining their uid; a stale one (the pf daemon restarting,
// e.g. during an install) never counts.
func TestPFStatusUncovers(t *testing.T) {
	now := time.Now()
	fresh := now.UTC().Format(time.RFC3339)
	ok := PFStatus{Enabled: true, RulesLoaded: true, MainAnchor: true, UIDs: []int{431}, Updated: fresh}
	if ok.Uncovers(431, now) {
		t.Fatal("covered uid reported uncovered")
	}
	for name, mut := range map[string]func(*PFStatus){
		"uid missing":      func(s *PFStatus) { s.UIDs = []int{432} },
		"pf disabled":      func(s *PFStatus) { s.Enabled = false },
		"no main anchor":   func(s *PFStatus) { s.MainAnchor = false },
		"rules not loaded": func(s *PFStatus) { s.RulesLoaded = false },
	} {
		st := ok
		mut(&st)
		if !st.Uncovers(431, now) {
			t.Errorf("%s: not reported", name)
		}
		st.Updated = now.Add(-time.Hour).UTC().Format(time.RFC3339)
		if st.Uncovers(431, now) {
			t.Errorf("%s on a stale status counted", name)
		}
		st.Updated = ""
		if st.Uncovers(431, now) {
			t.Errorf("%s on an unreadable time counted", name)
		}
	}
}

// WithSlot/WithoutSlot carry the format version their result needs, so a
// change made to a version-2 config validates.
func TestConfigChangesCarryTheirFormatVersion(t *testing.T) {
	skipOnWindows(t)
	c := poolConfig([]Slot{{1, "_clux1", 431, 431}, {2, "_clux2", 432, 432}, {3, "_clux3", 433, 433}}, nil)
	if c.Version != minConfigVersion {
		t.Fatalf("dense pool at version %d", c.Version)
	}
	gap := c.WithoutSlot(2, false)
	if gap.Version != configVersion || gap.Validate() != nil {
		t.Fatalf("gap: version %d, %v", gap.Version, gap.Validate())
	}
	retired := c.WithoutSlot(3, true)
	if retired.Version != configVersion || retired.Validate() != nil {
		t.Fatalf("retired: version %d, %v", retired.Version, retired.Validate())
	}
	tail := c.WithoutSlot(3, false)
	if tail.Version != minConfigVersion || tail.Validate() != nil {
		t.Fatalf("dense tail removal: version %d, %v", tail.Version, tail.Validate())
	}
	back := gap.WithSlot(Slot{2, "_clux2", 432, 432})
	if back.Version != minConfigVersion || back.Validate() != nil {
		t.Fatalf("refilled: version %d, %v", back.Version, back.Validate())
	}
}
