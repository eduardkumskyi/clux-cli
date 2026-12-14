//go:build darwin

package native

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// verifyEvery: how often (in daemon ticks of 1 s) the daemon checks that pf
// still holds what it loaded and that the main ruleset still evaluates
// com.apple/*, and republishes its status.
const verifyEvery = 3

// RunPFD is `clux native pfd`, the root LaunchDaemon. At start it recreates
// RunDir (gone after every reboot) and the slots' socket directories, loads
// the anchor and takes a pf enable reference (pf is reference-counted and
// off by default; the token is kept so uninstall can release exactly ours).
// Then, every second, it re-renders the anchor from the socket table and
// reloads it when a slot's listeners changed; every few seconds it checks
// that pf really holds those rules (something may have flushed the anchor
// or reloaded the main ruleset without the com.apple anchor point) and
// repairs it, publishing what it found. On SIGTERM it reloads the base
// rules (no listener passes): with the daemon gone nothing would remove a
// stale pass, so it fails closed.
//
// The daemon also applies self-updates (daemonupdate_darwin.go): after one,
// it restarts idle supervisors onto the new binary and, once none runs a
// workspace, exits the same way so launchd starts it from the new binary.
func RunPFD(ctx context.Context, opts PFDOptions) error {
	logf := opts.Logf
	if os.Geteuid() != 0 {
		return fmt.Errorf("pfd must run as root")
	}
	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	if err := ensureRunDirs(cfg, false, logf); err != nil {
		return err
	}
	d := &pfd{cfg: cfg, uids: cfg.AgentUIDs(), logf: logf, pf: execPfctl}
	d.verifyMain()
	base := PFRules(d.uids, cfg.OwnerUID, cfg.ProxyPort, nil)
	d.load(base, true)
	d.enable()
	logf("pf daemon running (agent uids %v, proxy port %d)", d.uids, cfg.ProxyPort)

	k, err := newKeeper(cfg, logf)
	if err != nil {
		return fmt.Errorf("slot keeper: %w", err)
	}
	// Under the native config lock: a running `clux native install` (which
	// started this daemon) holds it until every slot's LaunchDaemon exists.
	go k.healGhostsWhenUnlocked(ConfigDir)
	// Pool changes (keeperpool_darwin.go) reach the loop below, which owns
	// the pf state; the keeper waits until pf covers the new uid set.
	reconf := make(chan pfReconfig)
	k.reconfigure = pfReconfigurer(ctx, reconf, reconfigureTimeout, reconfigureWait)
	var restart <-chan struct{} // closed when an update wants this process replaced
	if opts.SlotStatus != nil {
		k.updater = newDaemonUpdater(opts.Version, opts.SlotStatus, logf)
		restart = k.updater.run(ctx)
	}
	kl, err := listenKeeper(cfg)
	if err != nil {
		return fmt.Errorf("slot keeper socket: %w", err)
	}
	go k.serve(ctx, kl)

	var ls []Listener
	stop := func(why string) error {
		d.load(PFRules(d.uids, cfg.OwnerUID, cfg.ProxyPort, nil), true)
		d.ports = 0
		d.writeStatus()
		logf("pf daemon stopping (%s); listener rules removed", why)
		return nil
	}
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for tick := 0; ; tick++ {
		select {
		case <-ctx.Done():
			return stop("signal")
		case <-restart:
			return stop("restarting onto the updated binary")
		case r := <-reconf:
			if r.gaveUp != nil && r.gaveUp.Load() {
				r.done <- errors.New("dropped: the caller gave up")
				continue
			}
			uids := []int(nil)
			if r.cfg == nil {
				// Resync: whatever native.json says now (a timed-out
				// change was rolled back there).
				cur, lerr := LoadConfig()
				if lerr != nil {
					logf("pf: resync: %v", lerr)
					r.done <- lerr
					continue
				}
				uids = cur.AgentUIDs()
			} else {
				uids = r.cfg.AgentUIDs()
			}
			err := d.reconfigure(uids, ls)
			d.writeStatus()
			if err != nil {
				logf("pf: %v", err)
			} else {
				logf("pf: agent uids now %v", d.uids)
			}
			r.done <- err
			continue
		case <-t.C:
		}
		ls, err = TCPListeners()
		if err != nil {
			d.lastErr = err.Error()
			ls = nil
		}
		d.ports = 0
		for _, u := range d.uids {
			v4, v6 := agentLoopbackPorts(u, cfg.ProxyPort, ls)
			d.ports += len(v4) + len(v6)
		}
		d.proxyUp = ownerOnlyListens(cfg.OwnerUID, cfg.ProxyPort, ls)
		d.load(PFRules(d.uids, cfg.OwnerUID, cfg.ProxyPort, ls), false)
		if tick%10 == 9 && !d.isEnabled() {
			logf("pf was disabled by something else; enabling it again")
			d.enable()
		}
		if tick%verifyEvery == 0 {
			d.verify()
			d.writeStatus()
		}
	}
}

// pfReconfigurer is the keeper's reconfigure: it hands next to the pf loop
// (giving up after send) and waits for its answer (giving up after wait,
// so a hung pfctl can't hold the pool lock forever; the commit then rolls
// back).
func pfReconfigurer(ctx context.Context, reconf chan<- pfReconfig, send, wait time.Duration) func(*Config) error {
	return func(next *Config) error {
		done := make(chan error, 1)
		gaveUp := &atomic.Bool{}
		select {
		case reconf <- pfReconfig{cfg: next, done: done, gaveUp: gaveUp}:
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(send):
			return errors.New("the pf daemon did not take the new slot set")
		}
		select {
		case err := <-done:
			return err
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
			// The caller rolls native.json back. If the loop has not taken
			// the set up yet it drops it; if it is applying it (a hung
			// pfctl), a resync queued behind loads native.json as it is
			// then, so pf never stays on the abandoned set.
			gaveUp.Store(true)
			go func() {
				select {
				case reconf <- pfReconfig{done: make(chan error, 1)}:
				case <-ctx.Done():
				}
			}()
			return errors.New("the pf daemon did not finish loading the new slot set in time")
		}
	}
}

// pfReconfig is a new slot set for the pf loop; done gets nil once pf
// holds rules for it (and the status says so), else why not.
type pfReconfig struct {
	cfg  *Config // nil: resync with native.json
	done chan error
	// gaveUp: the caller stopped waiting (and rolled back); drop it.
	gaveUp *atomic.Bool
}

// reconfigure loads the rules for a new agent uid set. Only when pf really
// holds them do d.uids (what the loop renders) and the published uids
// change; otherwise the previous set is loaded again and an error returned,
// so a pool change never proceeds on a uid pf does not cover.
func (d *pfd) reconfigure(uids []int, ls []Listener) error {
	old := d.uids
	rules := PFRules(uids, d.cfg.OwnerUID, d.cfg.ProxyPort, ls)
	d.uids = uids
	d.load(rules, true)
	if d.loaded && d.current == rules {
		return nil
	}
	why := d.lastErr
	d.uids = old
	d.load(PFRules(old, d.cfg.OwnerUID, d.cfg.ProxyPort, ls), true)
	return fmt.Errorf("pf did not load the rules for agent uids %v (%s); keeping %v", uids, why, old)
}

// pfctlFunc runs pfctl with args (and stdin, if any), returning stdout and,
// on failure, an error carrying stderr.
type pfctlFunc func(stdin string, args ...string) (string, error)

func execPfctl(stdin string, args ...string) (string, error) {
	cmd := exec.Command("/sbin/pfctl", args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("pfctl %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(errb.String()))
	}
	return out.String(), nil
}

type pfd struct {
	cfg  *Config
	uids []int
	logf func(string, ...any)
	pf   pfctlFunc
	// writeStatusFile publishes the status (tests capture it).
	writeStatusFile func(PFStatus)

	current    string // rules text last loaded
	loadedUIDs []int  // the agent uids current covers (published)
	shown      string // `pfctl -a anchor -s rules` right after that load
	loaded     bool   // current is what pf holds (as of the last check)
	mainAnchor bool   // main ruleset evaluates com.apple/*
	enabled    bool
	ports      int
	proxyUp    bool // the proxy pass rules are in (owner listens on the port)
	lastErr    string
}

func (d *pfd) load(rules string, force bool) {
	if !force && rules == d.current && d.loaded {
		return
	}
	if _, err := d.pf(rules, "-a", PFAnchor, "-f", "-"); err != nil {
		d.loaded, d.lastErr = false, err.Error()
		d.logf("loading anchor: %v", err)
		return
	}
	shown, err := d.pf("", "-a", PFAnchor, "-s", "rules")
	if err != nil || strings.TrimSpace(shown) == "" {
		d.loaded, d.lastErr = false, fmt.Sprintf("anchor %s empty after loading (%v)", PFAnchor, err)
		d.logf("%s", d.lastErr)
		return
	}
	d.current, d.shown, d.loaded, d.lastErr = rules, shown, true, ""
	d.loadedUIDs = append([]int(nil), d.uids...)
	if err := writeFileSafe(PFEffectivePath, []byte(rules), 0o644, 0, 0); err != nil {
		d.logf("writing %s: %v", PFEffectivePath, err)
	}
}

// verify checks that pf still evaluates and holds our rules, repairing
// what it can. Until a repair succeeds the status says not loaded, which
// stops the supervisors from starting workspaces.
func (d *pfd) verify() {
	d.verifyMain()
	shown, err := d.pf("", "-a", PFAnchor, "-s", "rules")
	if err == nil && d.loaded && shown == d.shown {
		return
	}
	d.logf("anchor %s does not hold the rules clux loaded (flushed or replaced); reloading", PFAnchor)
	d.load(d.current, true)
}

// verifyMain checks that the main ruleset has the com.apple/* anchor point
// (normally loaded at boot from /etc/pf.conf) and restores it if not.
func (d *pfd) verifyMain() {
	if d.hasMainAnchor() {
		d.mainAnchor = true
		return
	}
	d.logf("main pf ruleset lacks anchor \"com.apple/*\"; reloading /etc/pf.conf")
	if _, err := d.pf("", "-f", "/etc/pf.conf"); err != nil {
		d.lastErr = err.Error()
		d.logf("loading /etc/pf.conf: %v", err)
	}
	d.mainAnchor = d.hasMainAnchor()
	d.loaded = false // the anchor's contents must be re-checked/reloaded
}

func (d *pfd) hasMainAnchor() bool {
	out, err := d.pf("", "-s", "rules")
	return err == nil && strings.Contains(out, `anchor "com.apple/*"`)
}

// enable takes a fresh pf reference, then releases the one a previous run
// of this daemon held (in that order, so pf never drops to zero refs).
func (d *pfd) enable() {
	out, err := run("/sbin/pfctl", "-E")
	if err != nil {
		d.lastErr = err.Error()
		d.logf("pfctl -E: %v", err)
		return
	}
	tok := parseToken(out)
	old, _ := readPFToken()
	if tok != "" {
		if err := writeFileSafe(PFTokenPath, []byte(tok+"\n"), 0o600, 0, 0); err != nil {
			d.logf("writing %s: %v", PFTokenPath, err)
		}
	}
	if old != "" && old != tok {
		_, _ = run("/sbin/pfctl", "-X", old)
	}
	d.enabled = d.isEnabled()
}

// readPFToken reads our pf enable token from the root-owned run dir; only a
// plain number is accepted.
func readPFToken() (string, error) {
	b, err := readRootFile(PFTokenPath)
	if err != nil {
		return "", err
	}
	tok := strings.TrimSpace(string(b))
	if _, err := strconv.ParseUint(tok, 10, 64); err != nil {
		return "", errors.New("malformed pf token")
	}
	return tok, nil
}

func (d *pfd) isEnabled() bool {
	out, err := d.pf("", "-s", "info")
	d.enabled = err == nil && strings.Contains(out, "Status: Enabled")
	return d.enabled
}

func (d *pfd) status() PFStatus {
	return PFStatus{
		Enabled: d.enabled, RulesLoaded: d.loaded, MainAnchor: d.mainAnchor, Anchor: PFAnchor,
		UIDs: d.loadedUIDs, ListenerPorts: d.ports, ProxyPassed: d.proxyUp, Updated: time.Now().UTC().Format(time.RFC3339), Error: d.lastErr,
	}
}

func (d *pfd) writeStatus() {
	st := d.status()
	if d.writeStatusFile != nil {
		d.writeStatusFile(st)
		return
	}
	b, _ := json.Marshal(st)
	if err := writeFileSafe(PFStatusPath, b, 0o644, 0, 0); err != nil {
		d.logf("writing %s: %v", PFStatusPath, err)
	}
}

// ensureRunDirs makes RunDir root:wheel 0755 (an older layout's RunDir was
// owned by the agent: it is moved aside and deleted), SlotRunDir root:wheel
// 0755, StateDir root:wheel 0755 and, with slotDirs, one socket directory
// per slot (root:_cluxctl 0750: the slot user can't enter it, so it can't
// unlink or replace its supervisor's socket; an older layout's slot-owned
// directory is replaced). Socket directories of slots that no longer exist
// are removed. The pf daemon passes slotDirs=false: each supervisor's root
// half creates its own directory when it starts.
func ensureRunDirs(cfg *Config, slotDirs bool, logf func(string, ...any)) error {
	if err := ensureDirReplacing(RunDir, 0o755, 0, 0, logf); err != nil {
		return err
	}
	if err := ensureDirReplacing(SlotRunDir, 0o755, 0, 0, logf); err != nil {
		return err
	}
	if err := ensureDirIn(AgentRoot, 0o755, 0, 0); err != nil {
		return err
	}
	if err := ensureDirReplacing(StateDir, 0o755, 0, 0, logf); err != nil {
		return err
	}
	want := map[string]bool{}
	for _, s := range cfg.Slots {
		want[strconv.Itoa(s.N)] = true
		if !slotDirs {
			continue
		}
		if err := ensureDirReplacing(SlotSocketDir(s.N), 0o750, 0, cfg.CtlGID, logf); err != nil {
			return err
		}
	}
	entries, _ := os.ReadDir(SlotRunDir)
	for _, e := range entries {
		if !want[e.Name()] {
			if err := removeQuarantined(SlotRunDir + "/" + e.Name()); err != nil {
				logf("removing stale %s/%s: %v", SlotRunDir, e.Name(), err)
			}
		}
	}
	// Leftovers of the single-user layout.
	for _, name := range []string{"supervisor.sock", "pf.json.tmp", "pf.token.tmp", "pf.effective.rules.tmp"} {
		_ = os.Remove(RunDir + "/" + name)
	}
	return nil
}

// ensureDirReplacing is ensureDirIn for directories root may recreate: an
// entry owned by someone else, or one that is not a directory, is moved
// aside and deleted first.
func ensureDirReplacing(path string, mode os.FileMode, uid, gid int, logf func(string, ...any)) error {
	err := ensureDirIn(path, mode, uid, gid)
	if err == nil {
		return nil
	}
	var foreign *ForeignOwnerError
	if !errors.As(err, &foreign) && !strings.Contains(err.Error(), "not a directory") {
		return err
	}
	logf("replacing %s: %v", path, err)
	if err := removeQuarantined(path); err != nil {
		return err
	}
	return ensureDirIn(path, mode, uid, gid)
}
