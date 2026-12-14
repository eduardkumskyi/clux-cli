//go:build darwin

package native

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

// The slot pool is elastic: the owner's host agent asks root for a new slot
// when a new workspace finds none free (KeeperOpAddSlot), and hands back a
// slot once its workspace is deleted and root has wiped it
// (KeeperOpRemoveSlot). Only the configured owner may ask (keeper.handle),
// the accounts have a fixed shape (_clux<n>, n in 1-MaxSlots, uids in the
// slot range, hidden, no password, not in staff/admin), and the pool never
// exceeds MaxSlots nor drops below MinSlots.
//
// Order matters for isolation:
//   - growing: the account, a fresh home and the daemon's plist are made
//     first, then the config and pf take the new uid in, and only then does
//     anything run as it (its supervisor);
//   - shrinking: everything of the uid is stopped and its files removed
//     first; pf stops covering the uid only if its account is really gone
//     (an account macOS won't let root delete stays blocked, as Retired).

// poolOps does the system work of growing and shrinking (a test seam).
type poolOps interface {
	// createSlot makes slot n's account (reusing a retired one), an empty
	// home, its log, socket directory and LaunchDaemon plist. Nothing runs
	// as the account yet.
	createSlot(cfg *Config, n int) (Slot, error)
	// commit records next as the configuration (native.json, pf.rules, the
	// _cluxslots members) and returns once pf covers exactly next's uids.
	commit(next *Config) error
	// startSlot makes sure nothing of the uid is left from an earlier life
	// (a reused retired account) and starts its supervisor.
	startSlot(s Slot) error
	// destroySlot stops everything of s and removes its daemon, home, log,
	// socket directory and account. retired: the account records could not
	// be deleted (Full Disk Access), so pf must keep covering the uid.
	destroySlot(s Slot) (retired bool, err error)
}

// addSlot serves KeeperOpAddSlot.
func (k *keeper) addSlot(ctx context.Context) KeeperResponse {
	k.pool.Lock()
	defer k.pool.Unlock()
	cfg := k.config()
	n := cfg.NextSlotNumber()
	if n == 0 {
		return KeeperResponse{Error: fmt.Sprintf("the native slot pool is full (%d slots): delete a native workspace first", MaxSlots)}
	}
	s, err := k.poolOps.createSlot(cfg, n)
	if err != nil {
		k.logf("slot keeper: creating slot %d failed: %v", n, err)
		return KeeperResponse{Error: fmt.Sprintf("creating slot %d: %v", n, err)}
	}
	next := cfg.WithSlot(s)
	if err := next.Validate(); err != nil {
		k.logf("slot keeper: slot %d (%s, uid %d) does not fit the configuration: %v", n, s.User, s.UID, err)
		return KeeperResponse{Error: fmt.Sprintf("adding slot %d: %v", n, err)}
	}
	if err := k.poolOps.commit(next); err != nil {
		k.logf("slot keeper: recording slot %d failed: %v", n, err)
		return KeeperResponse{Error: fmt.Sprintf("adding slot %d: %v", n, err)}
	}
	mu, wiping := &sync.Mutex{}, &atomic.Bool{}
	k.cfgMu.Lock()
	k.cfg = next
	k.slots[n], k.wiping[n] = mu, wiping
	k.cfgMu.Unlock()

	mu.Lock()
	defer mu.Unlock()
	// Dirty until the supervisor runs: a slot whose start failed is wiped
	// (which starts it again) before anyone may claim it.
	if err := k.save(SlotState{Slot: n, Known: true}); err != nil {
		return KeeperResponse{Error: err.Error()}
	}
	if err := k.poolOps.startSlot(s); err != nil {
		st := SlotState{Slot: n, Known: true, LastError: err.Error()}
		_ = k.save(st)
		k.logf("slot keeper: starting slot %d failed: %v", n, err)
		return KeeperResponse{Error: fmt.Sprintf("starting slot %d: %v", n, err), State: &st}
	}
	st := SlotState{Slot: n, Known: true, Clean: true}
	if err := k.save(st); err != nil {
		return KeeperResponse{Error: err.Error()}
	}
	k.logf("slot keeper: added slot %d (%s, uid %d); the pool has %d slot(s)", n, s.User, s.UID, len(next.Slots))
	return KeeperResponse{OK: true, State: &st, NewSlot: &s}
}

// removeSlot serves KeeperOpRemoveSlot.
func (k *keeper) removeSlot(ctx context.Context, n int) KeeperResponse {
	k.pool.Lock()
	defer k.pool.Unlock()
	cfg := k.config()
	s, mu, wiping, ok := k.slot(n)
	if !ok {
		return KeeperResponse{Error: fmt.Sprintf("no slot %d", n)}
	}
	if len(cfg.Slots) <= MinSlots {
		return KeeperResponse{Error: fmt.Sprintf("slot %d is the last one; the pool keeps %d", n, MinSlots)}
	}
	if !mu.TryLock() {
		return KeeperResponse{Error: fmt.Sprintf("slot %d is busy (being wiped)", n)}
	}
	defer mu.Unlock()
	st, err := k.load(n)
	if err != nil {
		return KeeperResponse{Error: err.Error()}
	}
	st.Busy = wiping.Load()
	if !st.Free() {
		return KeeperResponse{Error: fmt.Sprintf("slot %d can't be removed: only a slot root has wiped and nobody holds may go (held by %q, wiped %v)", n, st.ClaimedBy, st.Known && st.Clean), State: &st}
	}
	// From here on the slot is dirty: a removal that fails half-way leaves
	// a slot nobody may claim before a wipe.
	st.Clean = false
	if err := k.save(st); err != nil {
		return KeeperResponse{Error: err.Error()}
	}
	k.logf("slot keeper: removing slot %d (%s, uid %d)", n, s.User, s.UID)
	retired, err := k.poolOps.destroySlot(s)
	if err != nil {
		st.LastError = err.Error()
		_ = k.save(st)
		k.logf("slot keeper: removing slot %d failed: %v", n, err)
		return KeeperResponse{Error: fmt.Sprintf("removing slot %d: %v", n, err), State: &st}
	}
	next := cfg.WithoutSlot(n, retired)
	if err := k.poolOps.commit(next); err != nil {
		st.LastError = err.Error()
		_ = k.save(st)
		k.logf("slot keeper: recording the removal of slot %d failed: %v", n, err)
		return KeeperResponse{Error: fmt.Sprintf("removing slot %d: %v", n, err), State: &st}
	}
	k.cfgMu.Lock()
	k.cfg = next
	delete(k.slots, n)
	delete(k.wiping, n)
	k.cfgMu.Unlock()
	if err := os.Remove(k.statePath(n)); err != nil && !os.IsNotExist(err) {
		k.logf("slot keeper: removing the record of slot %d: %v", n, err)
	}
	how := "account deleted"
	if retired {
		how = "account kept, blocked by pf (deleting it needs Full Disk Access)"
	}
	k.logf("slot keeper: removed slot %d (%s, %s); the pool has %d slot(s)", n, s.User, how, len(next.Slots))
	return KeeperResponse{OK: true, Retired: retired}
}

// systemPoolOps is poolOps on the real system (root).
type systemPoolOps struct {
	k *keeper
}

func (o *systemPoolOps) createSlot(cfg *Config, n int) (Slot, error) {
	uids, gids, err := usedIDs()
	if err != nil {
		return Slot{}, err
	}
	s, err := ensureSlotUser(n, uids, gids)
	if err != nil {
		return Slot{}, err
	}
	_, _ = run("/usr/bin/dscacheutil", "-flushcache")
	// A home left by an earlier slot of this number (a removal that failed
	// half-way) is not this account's to keep.
	if _, err := os.Lstat(SlotHome(n)); err == nil {
		if err := removeQuarantined(SlotHome(n)); err != nil {
			return Slot{}, fmt.Errorf("clearing the old home: %w", err)
		}
	}
	if err := ensureDirIn(SlotHome(n), 0o700, s.UID, s.GID); err != nil {
		return Slot{}, fmt.Errorf("home: %w", err)
	}
	if err := ensureFileIn(SupervisorLog(n), 0o640, 0, cfg.CtlGID); err != nil {
		return Slot{}, err
	}
	if err := ensureDirReplacing(SlotSocketDir(n), 0o750, 0, cfg.CtlGID, o.k.logf); err != nil {
		return Slot{}, err
	}
	plist := filepath.Join(LaunchDaemonsDir, SupervisorLabel(n)+".plist")
	if err := writeFileSafe(plist, []byte(SupervisorPlist(cfg.BinaryPath, n)), 0o644, 0, 0); err != nil {
		return Slot{}, err
	}
	return s, nil
}

func (o *systemPoolOps) commit(next *Config) error {
	if err := next.Validate(); err != nil {
		return err
	}
	if err := ensureMembers(SlotsGroup, slotUserNames(next.Slots)); err != nil {
		return err
	}
	var saved *Config
	err := updateConfigFile(ConfigPath, 0, 0, func(c *Config) error {
		c.Slots, c.Retired = next.Slots, next.Retired
		saved = c
		return nil
	})
	if err != nil {
		return err
	}
	if err := writeFileSafe(PFRulesPath, []byte(PFRules(saved.AgentUIDs(), saved.OwnerUID, saved.ProxyPort, nil)), 0o644, 0, 0); err != nil {
		return err
	}
	if o.k.reconfigure == nil {
		return errors.New("no pf daemon to apply the new slot set")
	}
	return o.k.reconfigure(saved)
}

func (o *systemPoolOps) startSlot(s Slot) error {
	purgeScheduled(s, o.k.logf)
	if err := killUIDCompletely(s.UID, s.GID); err != nil {
		return err
	}
	removeSharedFiles(s.UID, o.k.logf)
	_, _ = run("/bin/launchctl", "bootout", "system/"+SupervisorLabel(s.N))
	return startSupervisor(s)
}

func (o *systemPoolOps) destroySlot(s Slot) (bool, error) {
	if !inIDRange(s.UID) {
		return false, fmt.Errorf("uid %d outside the slot range", s.UID)
	}
	_, _ = run("/bin/launchctl", "bootout", "system/"+SupervisorLabel(s.N))
	purgeScheduled(s, o.k.logf)
	if err := killUIDCompletely(s.UID, s.GID); err != nil {
		return false, err
	}
	if p, err := inTrustedDir(filepath.Join(LaunchDaemonsDir, SupervisorLabel(s.N)+".plist")); err == nil {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return false, err
		}
	}
	for _, p := range []string{SlotHome(s.N), SlotSocketDir(s.N)} {
		if err := removeQuarantined(p); err != nil && !os.IsNotExist(err) {
			return false, fmt.Errorf("removing %s: %w", p, err)
		}
	}
	if p, err := inTrustedDir(SupervisorLog(s.N)); err == nil {
		_ = os.Remove(p)
	}
	removeSharedFiles(s.UID, o.k.logf)
	// Out of _cluxslots while the account still exists (dseditgroup can't
	// name a deleted user); commit then finds nothing to remove.
	if _, err := run("/usr/sbin/dseditgroup", "-o", "checkmember", "-m", s.User, SlotsGroup); err == nil {
		if _, err := run("/usr/sbin/dseditgroup", "-o", "edit", "-d", s.User, "-t", "user", SlotsGroup); err != nil {
			return false, fmt.Errorf("removing %s from %s: %w", s.User, SlotsGroup, err)
		}
	}
	retired := false
	for _, rec := range []string{"/Users/" + s.User, "/Groups/" + s.User} {
		if err := dsDelete(rec); err != nil {
			o.k.logf("slot keeper: could not delete %s (%v); it stays hidden, passwordless and blocked by pf", rec, err)
			retired = true
		}
	}
	_, _ = run("/usr/bin/dscacheutil", "-flushcache")
	return retired, nil
}

// reconfigureTimeout bounds how long a pool change waits for the pf daemon
// to load the new uid set.
const reconfigureTimeout = 30 * time.Second

// configFileMu serializes read-modify-write of native.json inside the pf
// daemon (pool changes and self-updates both rewrite it).
var configFileMu sync.Mutex

// updateConfigFile re-reads the config at path, applies change and writes
// it back (validated) as uid:gid 0644, all under configFileMu.
func updateConfigFile(path string, uid, gid int, change func(*Config) error) error {
	configFileMu.Lock()
	defer configFileMu.Unlock()
	c, err := loadConfig(path)
	if err != nil {
		return err
	}
	if err := change(c); err != nil {
		return err
	}
	if err := c.Validate(); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	return writeFileSafe(path, append(b, '\n'), 0o644, uid, gid)
}
