package native

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// The slot keeper is the root half of slot reuse. A slot's supervisor runs
// as the slot user -- the same uid as the agent it supervises -- so the
// agent can stop it, kill it, or leave things behind that the supervisor
// never sees (a crontab, launchd user-domain jobs, files in shared temp
// dirs). Before a slot goes to another workspace, root therefore removes
// everything the uid left (keeper_darwin.go) and records that in a
// root-owned state file; the owner's host agent hands out only slots that
// root reports clean, and a supervisor refuses to start a workspace root
// has not recorded as holding the slot.
//
// Protocol: one JSON request line, one JSON response line per connection on
// KeeperSocket (root:_cluxctl 0660, in root-owned RunDir). The keeper serves
// only the configured owner (and root); its clients check that the socket
// was bound by root (listen-time peer credentials), see VerifyRootListener.

// Keeper ops.
const (
	KeeperOpState = "state"
	KeeperOpClaim = "claim"
	KeeperOpWipe  = "wipe"
	// KeeperOpAddSlot grows the pool by one slot (a new agent user, its
	// home, supervisor and pf coverage) and returns it; the owner asks for
	// one when no slot is free for a new workspace.
	KeeperOpAddSlot = "add_slot"
	// KeeperOpRemoveSlot takes slot Slot out of the pool. Only a slot root
	// has wiped and nobody holds may go (or one whose removal failed half-way
	// and is retried), and never the last MinSlots.
	KeeperOpRemoveSlot = "remove_slot"
	// KeeperOpPool reports the pool's size and cap; a daemon that answers it
	// can grow and shrink the pool.
	KeeperOpPool = "pool"
)

// ErrNoSuchSlot: the slot is not in the pool (root removed it).
var ErrNoSuchSlot = errors.New("no such native slot")

// PoolInfo is KeeperOpPool's answer.
type PoolInfo struct {
	Slots int `json:"slots"`
	Max   int `json:"max"`
}

// ErrKeeperOpUnsupported: the installed daemon predates the op (it answers
// "unknown op"); `clux update` (or `sudo clux native install`) brings it up
// to date.
var ErrKeeperOpUnsupported = errors.New("the native daemon is too old for this; run `clux update` (or `sudo clux native install`)")

// SlotState is the keeper's record of one slot.
type SlotState struct {
	Slot int `json:"slot"`
	// Known: root has a record of this slot (false for a slot nobody used
	// since the keeper exists, e.g. right after an upgrade).
	Known bool `json:"known"`
	// ClaimedBy is the workspace that holds the slot ("" = none).
	ClaimedBy string `json:"claimed_by,omitempty"`
	// Clean: root wiped the slot and nobody claimed it since.
	Clean bool `json:"clean"`
	// Busy: a wipe is running.
	Busy bool `json:"busy,omitempty"`
	// Removing: root started taking the slot out of the pool and did not
	// finish (it is dirty; only a retried removal may touch it).
	Removing  bool   `json:"removing,omitempty"`
	Updated   string `json:"updated,omitempty"`
	LastError string `json:"last_error,omitempty"`
}

// Free reports whether the slot may go to a new workspace as it is.
func (s SlotState) Free() bool {
	return s.Known && s.Clean && s.ClaimedBy == "" && !s.Busy && !s.Removing
}

// Removable reports whether root may take the slot out of the pool: free,
// or a removal that failed half-way (nobody can hold such a slot).
func (s SlotState) Removable() bool {
	return s.Free() || s.Removing && s.ClaimedBy == "" && !s.Busy
}

// KeeperRequest is one keeper call.
type KeeperRequest struct {
	Op          string `json:"op"`
	Slot        int    `json:"slot"`
	WorkspaceID string `json:"workspace_id,omitempty"`
	// Version / AllowDowngrade: KeeperOpUpdate's target release tag, and
	// whether it may be older than the installed one.
	Version        string `json:"version,omitempty"`
	AllowDowngrade bool   `json:"allow_downgrade,omitempty"`
}

// KeeperResponse is the reply to a KeeperRequest.
type KeeperResponse struct {
	OK         bool          `json:"ok"`
	Error      string        `json:"error,omitempty"`
	State      *SlotState    `json:"state,omitempty"`
	FreedBytes int64         `json:"freed_bytes,omitempty"`
	Update     *UpdateResult `json:"update,omitempty"`
	// Version: KeeperOpVersion's answer.
	Version string `json:"version,omitempty"`
	// NewSlot: KeeperOpAddSlot's answer.
	NewSlot *Slot `json:"new_slot,omitempty"`
	// Retired: KeeperOpRemoveSlot kept the account (it could not be deleted).
	Retired bool `json:"retired,omitempty"`
	// Pool: KeeperOpPool's answer.
	Pool *PoolInfo `json:"pool,omitempty"`
}

// claimSlot is the claim rule: a workspace may take a slot that is free,
// that it already holds, or -- for a slot root has no record of (an
// installation from before the keeper) -- whose only resident workspace is
// that workspace itself. Anything else needs a wipe first.
func claimSlot(st SlotState, id string, resident []string) (SlotState, error) {
	switch {
	case st.Busy:
		return st, fmt.Errorf("slot %d is being wiped", st.Slot)
	case st.ClaimedBy == id:
		return st, nil
	case st.ClaimedBy != "":
		return st, fmt.Errorf("slot %d is held by workspace %s", st.Slot, st.ClaimedBy)
	case !st.Known:
		if len(resident) != 1 || resident[0] != id {
			return st, fmt.Errorf("slot %d has not been wiped by root since an earlier workspace; it needs a wipe first", st.Slot)
		}
	case !st.Clean:
		return st, fmt.Errorf("slot %d has not been wiped by root since its last workspace; it needs a wipe first", st.Slot)
	}
	st.Known, st.ClaimedBy, st.Clean, st.LastError = true, id, false, ""
	return st, nil
}

// wipeAllowed: a wipe for workspace id may run on a slot it holds or on a
// slot nobody holds (id "" = wipe a slot no workspace holds).
func wipeAllowed(st SlotState, id string) error {
	switch {
	case st.Busy:
		return fmt.Errorf("slot %d is already being wiped", st.Slot)
	case st.Removing:
		return fmt.Errorf("slot %d is being removed from the pool", st.Slot)
	case st.ClaimedBy != "" && st.ClaimedBy != id:
		return fmt.Errorf("slot %d is held by workspace %s, not %q", st.Slot, st.ClaimedBy, id)
	}
	return nil
}

// validKeeperID mirrors egress.ValidWorkspaceID (ids end up in file names).
func validKeeperID(id string) bool {
	if len(id) > 64 {
		return false
	}
	for _, c := range id {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// KeeperClient is the owner's client of the slot keeper.
type KeeperClient struct {
	Socket string
	// SkipRootCheck disables VerifyRootListener (tests only).
	SkipRootCheck bool
}

// State returns slot n's record (ErrNoSuchSlot: not in the pool).
func (k *KeeperClient) State(ctx context.Context, n int) (SlotState, error) {
	r, err := k.call(ctx, KeeperRequest{Op: KeeperOpState, Slot: n})
	err = noSuchSlot(err, n)
	if err != nil || r.State == nil {
		if err == nil {
			err = errors.New("slot keeper: no state in reply")
		}
		return SlotState{}, err
	}
	return *r.State, nil
}

// Claim records workspace id as slot n's holder (ErrNoSuchSlot: not in
// the pool).
func (k *KeeperClient) Claim(ctx context.Context, n int, id string) error {
	_, err := k.call(ctx, KeeperRequest{Op: KeeperOpClaim, Slot: n, WorkspaceID: id})
	return noSuchSlot(err, n)
}

// noSuchSlot maps the keeper's "no slot n" to ErrNoSuchSlot.
func noSuchSlot(err error, n int) error {
	if err != nil && n > 0 && err.Error() == fmt.Sprintf("no slot %d", n) {
		return fmt.Errorf("%w: slot %d", ErrNoSuchSlot, n)
	}
	return err
}

// Pool asks whether the daemon manages an elastic pool, and its size.
func (k *KeeperClient) Pool(ctx context.Context) (PoolInfo, error) {
	r, err := k.call(ctx, KeeperRequest{Op: KeeperOpPool})
	if err != nil {
		return PoolInfo{}, unsupported(err)
	}
	if r.Pool == nil {
		return PoolInfo{}, errors.New("slot keeper: no pool in reply")
	}
	return *r.Pool, nil
}

// Wipe has root clear slot n (held by id, or by nobody if id is "") and
// returns the bytes its home held.
func (k *KeeperClient) Wipe(ctx context.Context, n int, id string) (int64, error) {
	r, err := k.call(ctx, KeeperRequest{Op: KeeperOpWipe, Slot: n, WorkspaceID: id})
	return r.FreedBytes, err
}

// AddSlot has root add a slot to the pool and returns it.
func (k *KeeperClient) AddSlot(ctx context.Context) (Slot, error) {
	r, err := k.call(ctx, KeeperRequest{Op: KeeperOpAddSlot})
	if err != nil {
		return Slot{}, unsupported(err)
	}
	if r.NewSlot == nil {
		return Slot{}, errors.New("slot keeper: no slot in reply")
	}
	return *r.NewSlot, nil
}

// RemoveSlot has root take slot n (wiped, held by nobody) out of the pool.
func (k *KeeperClient) RemoveSlot(ctx context.Context, n int) error {
	_, err := k.call(ctx, KeeperRequest{Op: KeeperOpRemoveSlot, Slot: n})
	return unsupported(err)
}

// unsupported maps an older daemon's "unknown op" (or its "no slot 0" for
// a machine-wide op it doesn't know) to ErrKeeperOpUnsupported.
func unsupported(err error) error {
	if err != nil && (strings.HasPrefix(err.Error(), "unknown op") || err.Error() == "no slot 0") {
		return fmt.Errorf("%w (%v)", ErrKeeperOpUnsupported, err)
	}
	return err
}

func (k *KeeperClient) call(ctx context.Context, req KeeperRequest) (KeeperResponse, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", k.Socket)
	if err != nil {
		return KeeperResponse{}, fmt.Errorf("slot keeper not reachable (%w); is native mode installed (`sudo clux native install`)?", err)
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(15 * time.Minute))
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	if !k.SkipRootCheck {
		if err := VerifyRootListener(conn, k.Socket); err != nil {
			return KeeperResponse{}, fmt.Errorf("slot keeper: %w", err)
		}
	}
	b, _ := json.Marshal(req)
	// The keeper may refuse (wrong uid) and close before reading the
	// request; its one-line reply is still in the socket, so a failed
	// write falls through to the read and reports that reply instead.
	_, werr := conn.Write(append(b, '\n'))
	var resp KeeperResponse
	line, err := bufio.NewReaderSize(conn, 4096).ReadSlice('\n')
	if err != nil {
		if ctx.Err() != nil {
			return resp, ctx.Err()
		}
		if werr != nil {
			err = werr
		}
		return resp, fmt.Errorf("slot keeper: %w", err)
	}
	if err := json.Unmarshal(line, &resp); err != nil {
		return resp, fmt.Errorf("slot keeper: %w", err)
	}
	if !resp.OK {
		msg := resp.Error
		if msg == "" {
			msg = "request failed"
		}
		return resp, errors.New(msg)
	}
	return resp, nil
}
