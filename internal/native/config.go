// Package native implements the "native_macos" runtime's machine setup:
// `clux native install|uninstall|status`, the root pf daemon (`clux native
// pfd`), and the pure generators both use (pf anchor rules, Seatbelt
// profiles, launchd plists).
//
// Isolation model, in order of strength:
//
//  1. A pool of hidden dedicated users ("slots": _clux1.._cluxN, each with
//     its own primary group, not in staff). A workspace is assigned one
//     slot for its whole life, so every workspace runs as a uid of its own:
//     the sidecar, the claude CLI and everything they start (builds,
//     simulators, apps) run as that slot user, from a LaunchDaemon (not the
//     owner's GUI session). Owner homes are 750 staff and slot homes 700, so
//     the owner's files, Keychain, clipboard, Apple Events, the owner's iOS
//     Simulator device set, and every other workspace's files and process
//     environments are out of reach -- enforced by macOS itself.
//  2. pf, in anchor com.apple/clux, refuses every packet a slot user sends
//     except TCP to the owner's egress proxy (127.0.0.1:P, see
//     internal/egress) and to that slot's own loopback listeners. pf can't
//     tell who sent a loopback packet once it comes back in on lo0 (tags
//     don't survive the hop; verified), so "own listeners" is a list the
//     root pf daemon keeps current from the kernel's socket table.
//  3. Seatbelt (sandbox-exec), per workspace: a secondary layer, because the
//     iOS Simulator runs outside it and Apple has deprecated it.
//
// The supervisor runs as the slot user, i.e. the same uid as the (hostile)
// agent, so nothing the supervisor does can be relied on to remove the
// agent: a slot is handed to the next workspace only after root (the slot
// keeper in the pf daemon, keeper_darwin.go) has removed everything the uid
// left behind -- launchd user/gui domains, crontab and at jobs, every
// process, simulators, the home and the uid's temp dirs -- and recorded the
// slot clean in a root-owned state file. Each supervisor's socket is created
// by root (the supervisor starts as root, binds it in a root-owned directory
// the slot can't enter, then drops to the slot uid), so the owner's client
// authenticates it by its listen-time credentials (uid 0), which the agent
// can't fake.
//
// Root never acts on paths a slot user can write while that user can still
// act: it creates each slot's home as an entry of a root-owned directory
// (checked with lstat + O_NOFOLLOW, see safefs_darwin.go), and it wipes a
// home only after every process of the uid is gone, by renaming it inside
// the root-owned parent first.
package native

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Names and paths. They are fixed (not configurable) because the pf
// rules, plists and the sandbox profile all embed them, and a mistake in
// any of them is a hole.
const (
	// SlotUserPrefix + n is slot n's user and its primary group.
	SlotUserPrefix = "_clux"
	// SlotsGroup has every slot user as a member: the group of RuntimeRoot,
	// which the slots may read but not write.
	SlotsGroup = "_cluxslots"
	CtlGroup   = "_cluxctl"
	// LegacyAgentUser is the single shared agent account of the first
	// native layout (config version 1); install migrates away from it.
	LegacyAgentUser = "_clux"

	// AgentRoot (root:wheel 0755) holds the slot homes and the files root
	// shares read-only with every slot.
	AgentRoot = "/private/var/clux"
	// SlotsDir (root:wheel 0755) holds one home per slot (<n>, 0700, owned
	// by the slot user): its workspace, Xcode/Simulator state, logs.
	SlotsDir = AgentRoot + "/slots"
	// SharedDir (root:wheel 0755): read-only inputs for every slot.
	SharedDir = AgentRoot + "/shared"
	// SimMappingPath is the owner's SDKToSimulatorIndexMapping.plist, which
	// each slot's supervisor copies into its own Library.
	SimMappingPath = SharedDir + "/SDKToSimulatorIndexMapping.plist"

	// RuntimeRoot holds sidecar bundles, the Python venvs and uv. It is
	// written by the owner (`clux host start` installs runtimes there) and
	// only readable by the slots (owner:_cluxslots 0750), so a compromised
	// agent can't plant code into the runtime later workspaces start from.
	RuntimeRoot = "/private/var/clux-runtime"

	ConfigDir   = "/etc/clux"
	ConfigPath  = ConfigDir + "/native.json"
	PFRulesPath = ConfigDir + "/pf.rules"

	// RunDir is recreated at every boot by the pf daemon: root:wheel 0755.
	// Only root writes the pf state in it, so a status or token read from
	// here can be trusted.
	RunDir          = "/private/var/run/clux-native"
	PFStatusPath    = RunDir + "/pf.json"
	PFTokenPath     = RunDir + "/pf.token"
	PFEffectivePath = RunDir + "/pf.effective.rules"
	// SlotRunDir (root:wheel 0755) holds one socket directory per slot
	// (<n>, root:_cluxctl 0750, the socket in it root:_cluxctl 0660).
	SlotRunDir = RunDir + "/slots"
	// KeeperSocket is the root slot keeper's socket (root:_cluxctl 0660):
	// claim, state and wipe of slots, for the owner only.
	KeeperSocket = RunDir + "/keeper.sock"
	// StateDir (root:wheel 0755) holds the keeper's per-slot state
	// (<n>.json, root:wheel 0644): which workspace holds the slot, and
	// whether root has wiped it since. It survives reboots.
	StateDir = AgentRoot + "/state"

	LogDir = "/private/var/log/clux-native"

	PFLabel = "space.clux.native.pf"
	// SupervisorLabelPrefix + "." + n is slot n's supervisor; the bare
	// prefix is the legacy single supervisor.
	SupervisorLabelPrefix = "space.clux.native.supervisor"
	PFAnchor              = "com.apple/clux"

	LaunchDaemonsDir = "/Library/LaunchDaemons"

	// Candidate homes for the root-owned copy of this binary the daemons
	// run; the first whose whole parent chain is root-owned and not
	// group/world-writable wins (on Intel Macs /usr/local is Homebrew's,
	// i.e. owner-writable, which would let any owner process become root).
	primaryLibexec  = "/usr/local/libexec/clux-native"
	fallbackLibexec = "/Library/Application Support/clux-native"

	// uid/gid range for the slot users and groups (system-style accounts).
	idRangeLo = 400
	idRangeHi = 499

	// DefaultSlots is the pool a first install creates. The pool grows on
	// demand (the slot keeper adds a slot when a new workspace finds none
	// free) and shrinks back when workspaces are deleted, down to MinSlots.
	DefaultSlots = 1
	// MinSlots slots are always kept, even with no workspace: the
	// capability probe and the sandbox self-check talk to a supervisor, and
	// the first workspace then starts without waiting for a new account.
	MinSlots = 1
	// MaxSlots caps the pool (the uid range holds 100 ids, the groups need
	// two): a hard limit on how many accounts the owner can make root create.
	MaxSlots = 32

	DefaultProxyPort = 47821
)

// SlotUser is slot n's user (and primary group) name.
func SlotUser(n int) string { return SlotUserPrefix + strconv.Itoa(n) }

// SlotHome is slot n's home directory.
func SlotHome(n int) string { return SlotsDir + "/" + strconv.Itoa(n) }

// SlotSocketDir is the directory of slot n's supervisor socket.
func SlotSocketDir(n int) string { return SlotRunDir + "/" + strconv.Itoa(n) }

// SlotSocket is slot n's supervisor socket.
func SlotSocket(n int) string { return SlotSocketDir(n) + "/supervisor.sock" }

// SupervisorLabel is slot n's LaunchDaemon label.
func SupervisorLabel(n int) string { return SupervisorLabelPrefix + "." + strconv.Itoa(n) }

// SupervisorLog is slot n's supervisor log.
func SupervisorLog(n int) string { return LogDir + "/supervisor-" + strconv.Itoa(n) + ".log" }

// Slot is one agent user of the pool.
type Slot struct {
	N    int    `json:"n"`
	User string `json:"user"`
	UID  int    `json:"uid"`
	GID  int    `json:"gid"`
}

// Config is /etc/clux/native.json (root:wheel 0644), written by install and
// read by the daemons and `clux host start`.
type Config struct {
	Version   int    `json:"version"`
	OwnerUID  int    `json:"owner_uid"`
	OwnerUser string `json:"owner_user"`
	OwnerHome string `json:"owner_home"`
	// Slots are the agent users, sorted by N. Numbers may have gaps: a slot
	// keeps its number for its whole life (its workspace's files live in
	// SlotHome(N)), and a removed slot leaves its number free for the next
	// one the pool adds.
	Slots []Slot `json:"slots"`
	// Retired are accounts of removed slots that macOS would not let root
	// delete (deleting account records needs Full Disk Access). Nothing
	// runs as them and they have no home, but pf keeps blocking their
	// traffic and the setuid sweep keeps covering them; growing the pool
	// reuses them first (same number, same uid).
	Retired    []Slot `json:"retired_slots,omitempty"`
	SlotsGID   int    `json:"slots_gid"`
	CtlGID     int    `json:"ctl_gid"`
	ProxyPort  int    `json:"proxy_port"`
	BinaryPath string `json:"binary_path"`
	// CLIVersion is the clux version whose binary the daemons run
	// (= supervisor_version).
	CLIVersion  string `json:"cli_version"`
	InstalledAt string `json:"installed_at"`
}

// Config versions: 1 was the single shared _clux user; 2 is the slot pool
// numbered 1..N; 3 is a pool with gaps or retired accounts (elastic pool).
// A config is written with the lowest version that can describe it
// (FormatVersion), so a daemon that predates the elastic pool keeps
// reading a dense pool and refuses (fails closed on) one it can't.
const (
	minConfigVersion = 2
	configVersion    = 3
)

// FormatVersion is the version c must be written as.
func (c *Config) FormatVersion() int {
	if len(c.Retired) > 0 {
		return configVersion
	}
	for i, s := range c.Slots {
		if s.N != i+1 {
			return configVersion
		}
	}
	return minConfigVersion
}

// LoadConfig reads native.json. os.IsNotExist(err) means "not installed".
func LoadConfig() (*Config, error) { return loadConfig(ConfigPath) }

func loadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	if c.Version < minConfigVersion {
		return nil, fmt.Errorf("%s is from an older clux (single agent user); re-run `sudo clux native install`", path)
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

// Validate rejects a config the daemons must not act on.
func (c *Config) Validate() error {
	switch {
	case c.Version < minConfigVersion || c.Version > configVersion:
		return fmt.Errorf("unsupported config version %d", c.Version)
	case c.Version < c.FormatVersion():
		return fmt.Errorf("config version %d can't hold slot gaps or retired accounts (needs %d)", c.Version, c.FormatVersion())
	case c.OwnerUID <= 0:
		return fmt.Errorf("invalid owner_uid %d", c.OwnerUID)
	case len(c.Slots) < 1 || len(c.Slots) > MaxSlots:
		return fmt.Errorf("%d slots (want 1-%d)", len(c.Slots), MaxSlots)
	case !inIDRange(c.SlotsGID) || !inIDRange(c.CtlGID) || c.SlotsGID == c.CtlGID:
		return fmt.Errorf("invalid slots_gid %d / ctl_gid %d", c.SlotsGID, c.CtlGID)
	case c.ProxyPort < 1024 || c.ProxyPort > 65535:
		return fmt.Errorf("invalid proxy_port %d", c.ProxyPort)
	case c.BinaryPath == "" || !filepath.IsAbs(c.BinaryPath):
		return fmt.Errorf("invalid binary_path %q", c.BinaryPath)
	}
	uids, gids := map[int]bool{}, map[int]bool{c.SlotsGID: true, c.CtlGID: true}
	unique := func(what string, s Slot) error {
		switch {
		case s.N < 1 || s.N > MaxSlots || s.User != SlotUser(s.N):
			return fmt.Errorf("%s %d: want n in 1-%d and user %s, got user %q", what, s.N, MaxSlots, SlotUser(s.N), s.User)
		case !inIDRange(s.UID) || !inIDRange(s.GID):
			return fmt.Errorf("%s %d: uid %d / gid %d outside %d-%d", what, s.N, s.UID, s.GID, idRangeLo, idRangeHi)
		case s.UID == c.OwnerUID || uids[s.UID] || gids[s.GID]:
			return fmt.Errorf("%s %d: uid %d / gid %d is not unique", what, s.N, s.UID, s.GID)
		}
		uids[s.UID], gids[s.GID] = true, true
		return nil
	}
	for i, s := range c.Slots {
		if i > 0 && s.N <= c.Slots[i-1].N {
			return fmt.Errorf("slots out of order: %d after %d", s.N, c.Slots[i-1].N)
		}
		if err := unique("slot", s); err != nil {
			return err
		}
	}
	numbers := map[int]bool{}
	for _, s := range c.Slots {
		numbers[s.N] = true
	}
	for _, s := range c.Retired {
		if numbers[s.N] {
			return fmt.Errorf("retired slot %d is also an active slot", s.N)
		}
		numbers[s.N] = true
		if err := unique("retired slot", s); err != nil {
			return err
		}
	}
	return nil
}

// Slot returns slot n.
func (c *Config) Slot(n int) (Slot, bool) {
	for _, s := range c.Slots {
		if s.N == n {
			return s, true
		}
	}
	return Slot{}, false
}

// AgentUIDs lists every uid pf must confine: the slots' and the retired
// accounts' (an account that still exists is blocked even with nothing
// running as it).
func (c *Config) AgentUIDs() []int {
	out := make([]int, 0, len(c.Slots)+len(c.Retired))
	for _, s := range c.Slots {
		out = append(out, s.UID)
	}
	for _, s := range c.Retired {
		out = append(out, s.UID)
	}
	return out
}

// NextSlotNumber is the number a new slot gets: a retired account's first
// (it is reused as is), else the lowest number no slot has. 0: the pool is
// full.
func (c *Config) NextSlotNumber() int {
	if len(c.Slots) >= MaxSlots {
		return 0
	}
	if len(c.Retired) > 0 {
		lowest := c.Retired[0].N
		for _, s := range c.Retired[1:] {
			if s.N < lowest {
				lowest = s.N
			}
		}
		return lowest
	}
	used := map[int]bool{}
	for _, s := range c.Slots {
		used[s.N] = true
	}
	for n := 1; n <= MaxSlots; n++ {
		if !used[n] {
			return n
		}
	}
	return 0
}

// WithSlot returns a copy of c with s added to the pool (and no longer
// retired), at the format version that can hold it.
func (c *Config) WithSlot(s Slot) *Config {
	next := *c
	next.Slots = make([]Slot, 0, len(c.Slots)+1)
	added := false
	for _, have := range c.Slots {
		if !added && s.N < have.N {
			next.Slots = append(next.Slots, s)
			added = true
		}
		next.Slots = append(next.Slots, have)
	}
	if !added {
		next.Slots = append(next.Slots, s)
	}
	next.Retired = nil
	for _, r := range c.Retired {
		if r.N != s.N {
			next.Retired = append(next.Retired, r)
		}
	}
	next.Version = next.FormatVersion()
	return &next
}

// WithoutSlot returns a copy of c without slot n; retire keeps its account
// in Retired (it could not be deleted). The copy carries the format version
// that can hold it: removing a slot from a dense version-2 pool leaves a gap,
// which needs version 3.
func (c *Config) WithoutSlot(n int, retire bool) *Config {
	next := *c
	next.Slots = nil
	for _, s := range c.Slots {
		if s.N != n {
			next.Slots = append(next.Slots, s)
			continue
		}
		if retire {
			next.Retired = append(append([]Slot(nil), c.Retired...), s)
		}
	}
	next.Version = next.FormatVersion()
	return &next
}

func inIDRange(id int) bool { return id >= idRangeLo && id <= idRangeHi }

// sbString quotes s as an SBPL / plist-safe string literal body. Paths here
// come from constants and validated ids, but a stray quote would silently
// change a profile's meaning, so refuse rather than escape.
func sbString(s string) string {
	if strings.ContainsAny(s, "\"\\\n\x00") {
		panic(fmt.Sprintf("native: refusing unsafe path %q", s))
	}
	return `"` + s + `"`
}
