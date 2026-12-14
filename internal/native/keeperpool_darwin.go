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
	"syscall"
	"time"

	"golang.org/x/sys/unix"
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
//   - growing: the account and an empty home are made first, then the
//     config and pf take the new uid in, and only then is the supervisor's
//     LaunchDaemon written and started (nothing runs as the uid before pf
//     covers it; a failure before that point rolls the account back);
//   - shrinking: everything of the uid is stopped and its files removed
//     first; pf stops covering the uid only if its account is really gone
//     (an account macOS won't let root delete stays blocked, as Retired). A
//     removal that fails half-way leaves the slot marked Removing: nobody
//     may claim or wipe it, and the owner retries the removal.

// poolOps does the system work of growing and shrinking (a test seam).
type poolOps interface {
	// createSlot makes slot n's account (reusing a retired one) and an
	// empty home. Nothing runs as the account, and no LaunchDaemon exists.
	createSlot(cfg *Config, n int) (Slot, error)
	// discardSlot undoes createSlot (the slot never got into the config).
	// retired: the account could not be deleted.
	discardSlot(s Slot) (retired bool)
	// commit records next as the configuration (native.json, pf.rules, the
	// _cluxslots members) and returns once pf covers exactly next's uids.
	// On failure everything is back at prev (one unit: no config naming a
	// slot pf does not cover, no ghost slot after a restart).
	commit(prev, next *Config) error
	// startSlot writes the slot's log, socket directory and LaunchDaemon,
	// makes sure nothing of the uid is left from an earlier life (a reused
	// retired account) and starts its supervisor. Only after commit.
	startSlot(cfg *Config, s Slot) error
	// destroySlot stops everything of s and removes its daemon, home, log,
	// socket directory and account. retired: the account records could not
	// be deleted (Full Disk Access), so pf must keep covering the uid.
	// Idempotent: a failed removal is retried.
	destroySlot(s Slot) (retired bool, err error)
}

// healGhosts runs when the daemon starts: a slot the config names but
// whose LaunchDaemon was never written (a crash between commit and
// startSlot) and that nobody holds can never start; it is marked Removing,
// so the owner's next shrink takes it out of the pool and its uid stops
// counting against the cap.
//
// The caller holds the pool lock (and, in the daemon, the native config
// lock: an install writes every plist before it releases it).
func (k *keeper) healGhosts() {
	for _, s := range k.config().Slots {
		if k.hasDaemon(s.N) {
			continue
		}
		_, mu, _, ok := k.slot(s.N)
		if !ok || !mu.TryLock() {
			continue
		}
		st, err := k.load(s.N)
		if err != nil || st.ClaimedBy != "" || st.Removing {
			mu.Unlock()
			continue
		}
		st.Known, st.Clean, st.Removing = true, false, true
		st.LastError = "no LaunchDaemon: an interrupted add; marked for removal"
		if err := k.save(st); err == nil {
			k.logf("slot keeper: slot %d (%s) has no LaunchDaemon (interrupted add); marked for removal", s.N, s.User)
		}
		mu.Unlock()
	}
}

// healGhostsWhenUnlocked is healGhosts with the pool lock and then the
// native config lock in dir held (pool changes take them in that order).
// While another process (an install) holds the config lock, it does not
// sit on the pool lock: it tries again shortly.
func (k *keeper) healGhostsWhenUnlocked(dir string) {
	for {
		k.pool.Lock()
		unlock, ok, err := tryLockNativeConfig(dir)
		if err != nil {
			k.pool.Unlock()
			k.logf("slot keeper: %v; not checking for interrupted adds", err)
			return
		}
		if ok {
			k.healGhosts()
			unlock()
			k.pool.Unlock()
			return
		}
		k.pool.Unlock()
		time.Sleep(250 * time.Millisecond)
	}
}

func supervisorPlistExists(n int) bool {
	_, err := os.Lstat(filepath.Join(LaunchDaemonsDir, SupervisorLabel(n)+".plist"))
	return err == nil
}

// pool serves KeeperOpPool.
func (k *keeper) poolInfo() KeeperResponse {
	return KeeperResponse{OK: true, Pool: &PoolInfo{Slots: len(k.config().Slots), Max: MaxSlots}}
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
	err = next.Validate()
	if err == nil {
		err = k.poolOps.commit(cfg, next)
	}
	if err != nil {
		k.logf("slot keeper: adding slot %d (%s, uid %d) failed: %v; rolling back", n, s.User, s.UID, err)
		if k.poolOps.discardSlot(s) {
			k.retire(cfg, s)
		}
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
	if err := k.poolOps.startSlot(next, s); err != nil {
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
	if !st.Removable() {
		return KeeperResponse{Error: fmt.Sprintf("slot %d can't be removed: only a slot root has wiped and nobody holds may go (held by %q, wiped %v)", n, st.ClaimedBy, st.Known && st.Clean), State: &st}
	}
	// From here on the slot is dirty and marked: a removal that fails
	// half-way leaves a slot nobody may claim or wipe, only remove again.
	st.Known, st.Clean, st.Removing = true, false, true
	if err := k.save(st); err != nil {
		return KeeperResponse{Error: err.Error()}
	}
	k.logf("slot keeper: removing slot %d (%s, uid %d)", n, s.User, s.UID)
	retired, err := k.poolOps.destroySlot(s)
	if err != nil {
		st.LastError = err.Error()
		_ = k.save(st)
		k.logf("slot keeper: removing slot %d failed: %v (retried with the next removal)", n, err)
		return KeeperResponse{Error: fmt.Sprintf("removing slot %d: %v", n, err), State: &st}
	}
	next := cfg.WithoutSlot(n, retired)
	if err := k.poolOps.commit(cfg, next); err != nil {
		// The slot stays in the config, marked Removing (never claimed, and
		// its uid stays covered by pf); the next removal retries.
		st.LastError = err.Error()
		_ = k.save(st)
		k.logf("slot keeper: recording the removal of slot %d failed: %v (retried with the next removal)", n, err)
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

// retire records an account a rolled-back add could not delete as retired,
// so pf keeps blocking it and the setuid sweep keeps covering it (pool lock
// held). A retired account that is already recorded stays as it is.
func (k *keeper) retire(cfg *Config, s Slot) {
	for _, r := range cfg.Retired {
		if r.N == s.N {
			return
		}
	}
	next := cfg.WithoutSlot(0, false)
	next.Retired = append(append([]Slot(nil), cfg.Retired...), s)
	next.Version = next.FormatVersion()
	if err := k.poolOps.commit(cfg, next); err != nil {
		k.logf("slot keeper: the account %s (uid %d) could not be deleted nor recorded as retired: %v; it has no home, no daemon and no password", s.User, s.UID, err)
		return
	}
	k.cfgMu.Lock()
	k.cfg = next
	k.cfgMu.Unlock()
	k.logf("slot keeper: the account %s (uid %d) could not be deleted; recorded as retired (blocked by pf)", s.User, s.UID)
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
	// Ids the config still names count as taken even if their directory
	// records are gone (a removal that failed half-way): reusing one would
	// make two slots share a uid, which Validate rejects.
	markConfigIDs(cfg, uids, gids)
	s, err := ensureSlotUser(n, uids, gids)
	if err != nil {
		return Slot{}, err
	}
	_, _ = run("/usr/bin/dscacheutil", "-flushcache")
	// A home left by an earlier slot of this number (a removal that failed
	// half-way) is not this account's to keep.
	if _, err := os.Lstat(SlotHome(n)); err == nil {
		if err := removeQuarantined(SlotHome(n)); err != nil {
			o.discardSlot(s)
			return Slot{}, fmt.Errorf("clearing the old home: %w", err)
		}
	}
	if err := ensureDirIn(SlotHome(n), 0o700, s.UID, s.GID); err != nil {
		o.discardSlot(s)
		return Slot{}, fmt.Errorf("home: %w", err)
	}
	return s, nil
}

// markConfigIDs adds every uid/gid cfg names to the used sets.
func markConfigIDs(cfg *Config, uids, gids map[int]bool) {
	for _, s := range append(append([]Slot(nil), cfg.Slots...), cfg.Retired...) {
		uids[s.UID], gids[s.GID] = true, true
	}
	gids[cfg.SlotsGID], gids[cfg.CtlGID] = true, true
}

func (o *systemPoolOps) discardSlot(s Slot) bool {
	if err := removeQuarantined(SlotHome(s.N)); err != nil && !os.IsNotExist(err) {
		o.k.logf("slot keeper: removing %s: %v", SlotHome(s.N), err)
	}
	retired := false
	for _, rec := range []string{"/Users/" + s.User, "/Groups/" + s.User} {
		if err := dsDelete(rec); err != nil {
			retired = true
		}
	}
	_, _ = run("/usr/bin/dscacheutil", "-flushcache")
	return retired
}

func (o *systemPoolOps) commit(prev, next *Config) error {
	// Written at the lowest version that can describe it (gaps or retired
	// accounts need 3), whatever version prev was loaded at.
	next.Version = next.FormatVersion()
	if err := next.Validate(); err != nil {
		return err
	}
	if err := ensureMembers(SlotsGroup, slotUserNames(next.Slots)); err != nil {
		return err
	}
	saved, err := o.write(next)
	if err == nil {
		if o.k.reconfigure == nil {
			err = errors.New("no pf daemon to apply the new slot set")
		} else {
			// On failure the pf daemon keeps the previous rules loaded.
			err = o.k.reconfigure(saved)
		}
		if err == nil {
			return nil
		}
	}
	// Back to prev as a unit: native.json and pf.rules name the same slots
	// pf covers, so a restarted daemon finds no ghost slot.
	if _, rerr := o.write(prev); rerr != nil {
		o.k.logf("slot keeper: restoring the previous slot set after %v: %v", err, rerr)
	}
	if merr := ensureMembers(SlotsGroup, slotUserNames(prev.Slots)); merr != nil {
		o.k.logf("slot keeper: restoring %s members: %v", SlotsGroup, merr)
	}
	return err
}

// write records cfg's slots in native.json (under the config lock, keeping
// what else the file holds) and pf.rules; it returns the file's new content.
func (o *systemPoolOps) write(cfg *Config) (*Config, error) {
	var saved *Config
	err := updateConfigFile(ConfigPath, 0, 0, func(c *Config) error {
		c.Slots, c.Retired = cfg.Slots, cfg.Retired
		saved = c
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := writeFileSafe(PFRulesPath, []byte(PFRules(saved.AgentUIDs(), saved.OwnerUID, saved.ProxyPort, nil)), 0o644, 0, 0); err != nil {
		return saved, err
	}
	return saved, nil
}

func (o *systemPoolOps) startSlot(cfg *Config, s Slot) error {
	if err := ensureFileIn(SupervisorLog(s.N), 0o640, 0, cfg.CtlGID); err != nil {
		return err
	}
	if err := ensureDirReplacing(SlotSocketDir(s.N), 0o750, 0, cfg.CtlGID, o.k.logf); err != nil {
		return err
	}
	plist := filepath.Join(LaunchDaemonsDir, SupervisorLabel(s.N)+".plist")
	if err := writeFileSafe(plist, []byte(SupervisorPlist(cfg.BinaryPath, s.N)), 0o644, 0, 0); err != nil {
		return err
	}
	purgeScheduled(s, o.k.logf)
	if err := killUIDCompletely(s.UID, s.GID); err != nil {
		return err
	}
	removeSharedFiles(s.UID, o.k.logf)
	_, _ = run("/bin/launchctl", "bootout", "system/"+SupervisorLabel(s.N))
	return startSupervisor(s)
}

func (o *systemPoolOps) destroySlot(s Slot) (bool, error) {
	return destroySlotSystem(s, o.k.logf)
}

// destroySlotSystem takes slot s off the machine (keeper removals and
// `clux native install --slots` shrinking): its supervisor, scheduled jobs
// and processes, LaunchDaemon, home, socket directory, log, files in the
// shared temp dirs, _cluxslots membership and account. The slot must have
// been wiped by root (no workspace files, no setuid/setgid file of its uid
// left). retired: macOS kept the account records (Full Disk Access), so the
// caller must keep the uid covered by pf. Idempotent.
func destroySlotSystem(s Slot, logf func(string, ...any)) (bool, error) {
	if !inIDRange(s.UID) {
		return false, fmt.Errorf("uid %d outside the slot range", s.UID)
	}
	_, _ = run("/bin/launchctl", "bootout", "system/"+SupervisorLabel(s.N))
	purgeScheduled(s, logf)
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
	removeSharedFiles(s.UID, logf)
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
			logf("could not delete %s (%v); it stays hidden, passwordless and blocked by pf", rec, err)
			retired = true
		}
	}
	_, _ = run("/usr/bin/dscacheutil", "-flushcache")
	return retired, nil
}

// nativeLockFile is the advisory lock (flock) that serializes writers of
// native.json across processes: the pf daemon's pool changes and
// self-updates, and `clux native install`.
const nativeLockFile = ".native.lock"

// lockNativeConfig takes the exclusive native config lock in dir (a
// root-owned directory), waiting for it; the returned func releases it.
func lockNativeConfig(dir string) (func(), error) {
	f, err := os.OpenFile(filepath.Join(dir, nativeLockFile), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("native config lock: %w", err)
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX); err != nil {
		f.Close()
		return nil, fmt.Errorf("native config lock: %w", err)
	}
	return func() {
		_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
		f.Close()
	}, nil
}

// tryLockNativeConfig is lockNativeConfig without waiting: ok is false
// while another process holds the lock.
func tryLockNativeConfig(dir string) (unlock func(), ok bool, err error) {
	f, err := os.OpenFile(filepath.Join(dir, nativeLockFile), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, false, fmt.Errorf("native config lock: %w", err)
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("native config lock: %w", err)
	}
	return func() {
		_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
		f.Close()
	}, true, nil
}

// reconfigureTimeout bounds how long a pool change waits for the pf daemon
// to load the new uid set.
const reconfigureTimeout = 30 * time.Second

// reconfigureWait bounds how long a pool change waits for the pf daemon to
// finish loading the new uid set.
const reconfigureWait = 60 * time.Second

// configFileMu serializes read-modify-write of native.json inside the pf
// daemon (pool changes and self-updates both rewrite it).
var configFileMu sync.Mutex

// updateConfigFile re-reads the config at path, applies change and writes
// it back (validated) as uid:gid 0644, all under configFileMu.
func updateConfigFile(path string, uid, gid int, change func(*Config) error) error {
	configFileMu.Lock()
	defer configFileMu.Unlock()
	// Across processes too: `clux native install` holds it while it
	// reshapes the pool.
	unlock, err := lockNativeConfig(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer unlock()
	c, err := loadConfig(path)
	if err != nil {
		return err
	}
	if err := change(c); err != nil {
		return err
	}
	c.Version = c.FormatVersion()
	if err := c.Validate(); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	return writeFileSafe(path, append(b, '\n'), 0o644, uid, gid)
}
