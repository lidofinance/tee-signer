package server

// The latch exit in parts. A start that loaded no key for a share set
// reason takes one import: a batch that holds every share it listed
// (batchLoadRefusal), and after a batch that did not complete, every key
// of that batch (batchCut). One IMPORT_SHARES_SEALED frame holds about 700
// shares and one import order names at most 1024 validators of one split,
// so above that, or with shares of several splits, no single batch can be
// sent. Such an exit may come in parts.
//
// While a batch is needed that way, a batch that holds at least one of
// the needed keys but not all of them is checked as any batch is, then
// held in memory instead of stored: its requests, opened secrets and
// order. Nothing is written. When the parts hold every needed key, the
// request that completes them stores the union as one batch (storeBatch:
// one log record, one tag, the import floor and the interchange raise of
// that moment, all or none) and loads every key. Before that, each order
// is checked again; the parts under an order that no longer holds (it
// expired, or the approvers changed) are dropped.
//
// A batch with no needed key leaves the held parts as they are; storeBatch
// refuses it. While share writes are stopped (shareWritesStopped) or the
// image check refuses, no part is held: it could never complete.
//
// One exit at a time: exitMu orders the parts, from the check of what is
// needed until the union is stored. The held parts are dropped, their
// secrets cleared,
// on a restart (memory only), after latchExitIdle without a new part,
// latchExitMaxAge after the first part, and on a part that holds a key
// already held with another request. The parts hold at most max_keys
// keys with the needed ones, at most latchExitMaxOrders orders and at
// most latchExitMaxBytes in all.

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/lidofinance/tee-signer/governance/setupwire"
	"github.com/lidofinance/tee-signer/signer-protocol"
	"github.com/lidofinance/tee-signer/signer-protocol/wire"
)

// Limits of a latch exit in parts. Variables so a test can shorten them.
var (
	latchExitIdle      = 10 * time.Minute
	latchExitMaxAge    = time.Hour
	latchExitMaxOrders = 64
	latchExitMaxBytes  = 64 << 20
)

// exitShare is one held share of a latch exit.
type exitShare struct {
	req    backend.SealedImportRequest // Sealed and Order dropped
	group  *backend.Pubkey
	secret [32]byte
	order  [32]byte // sha256 of its order, a key of latchExit.orders
}

// latchExit is the parts of a latch exit held so far.
type latchExit struct {
	shares        map[backend.Pubkey]*exitShare
	orders        map[[32]byte][]byte
	bytes         int
	started, last time.Time
	idle, age     *time.Timer
	// need is the needed keys at the last part; needN and heldN count
	// them and those the parts hold (HEALTH).
	need         map[backend.Pubkey]bool
	needN, heldN int
}

// count sets needN and heldN from need and the held shares.
func (x *latchExit) count() {
	x.needN, x.heldN = len(x.need), 0
	for pk := range x.need {
		if x.shares[pk] != nil {
			x.heldN++
		}
	}
}

// prune drops the orders no held share is under.
func (x *latchExit) prune() {
	used := map[[32]byte]bool{}
	for _, sh := range x.shares {
		used[sh.order] = true
	}
	for oh, raw := range x.orders {
		if !used[oh] {
			x.bytes -= len(raw)
			delete(x.orders, oh)
		}
	}
}

// exitBatch is what exitPart hands back to importBatch: an answer for a
// held part, or the union of the parts to store.
type exitBatch struct {
	held   bool
	answer []byte
	reqs   []backend.SealedImportRequest
	pks    []backend.Pubkey
	groups []*backend.Pubkey
	// secrets is the union secrets; the caller clears them.
	secrets [][32]byte
	// finish ends the completion once the union is stored or not: it
	// gives back the group keys claimed for the other parts if not, and
	// unlocks exitMu. Only the first call counts. release gives back
	// their reservations, after the keys loaded.
	finish  func(stored bool)
	release func()
}

// exitNeed is the set of keys a batch must hold to be taken now, nil if
// any batch is taken or none is.
func (s *Server) exitNeed() map[backend.Pubkey]bool {
	s.shareSetMu.Lock()
	defer s.shareSetMu.Unlock()
	need := map[backend.Pubkey]bool{}
	if s.loadWhy() != nil {
		if s.listedShares == nil {
			return nil
		}
		maps.Copy(need, s.listedShares)
	}
	if s.cut != nil {
		for pk := range s.cut.keys {
			need[pk] = true
		}
	}
	if len(need) == 0 {
		return nil
	}
	return need
}

// exitPart takes a checked batch (its requests, keys, group keys and
// opened secrets) into the latch exit when one is needed and the batch
// alone is not enough. It returns nil when the batch goes the usual way.
func (s *Server) exitPart(reqs []backend.SealedImportRequest, pks []backend.Pubkey, groups []*backend.Pubkey, secrets [][32]byte) (*exitBatch, error) {
	s.exitMu.Lock()
	unlock := true
	defer func() {
		if unlock {
			s.exitMu.Unlock()
		}
	}()
	need := s.exitNeed()
	if need == nil {
		s.dropExitLocked()
		return nil, nil
	}
	in := map[backend.Pubkey]bool{}
	some := false
	for _, pk := range pks {
		in[pk] = true
		some = some || need[pk]
	}
	all := true
	for pk := range need {
		all = all && in[pk]
	}
	if all {
		// The batch alone is enough, as without parts.
		s.dropExitLocked()
		return nil, nil
	}
	if !some {
		// No needed key: the usual refusal, the held parts stay.
		return nil, nil
	}
	if err := s.exitWriteRefusal(); err != nil {
		return nil, err
	}
	now := time.Now()
	x := s.exit
	if x != nil && (now.Sub(x.last) >= latchExitIdle || now.Sub(x.started) >= latchExitMaxAge) {
		s.dropExitLocked()
		x = nil
	}
	if x != nil {
		for i, pk := range pks {
			if h := x.shares[pk]; h != nil && !sameExitShare(h, &reqs[i], groups[i], &secrets[i]) {
				s.dropExitLocked()
				return nil, backend.Refused(backend.StatusBadRequest,
					"validator %s: this part holds another share request than the one held for it; every held part of the latch exit is dropped, send every part again", pk.String()[:18])
			}
		}
	}
	order := reqs[0].Order
	oh := sha256.Sum256(order)
	size := 0
	if x == nil || x.orders[oh] == nil {
		if x != nil && len(x.orders) >= latchExitMaxOrders {
			return nil, backend.Refused(backend.StatusNoMem, "the latch exit holds parts under %d import orders, the most it takes; send the rest under those orders", len(x.orders))
		}
		size += len(order)
	}
	for i := range reqs {
		if x == nil || x.shares[pks[i]] == nil {
			size += exitShareSize(&reqs[i])
		}
	}
	held := 0
	if x != nil {
		held = x.bytes
	}
	if held+size > latchExitMaxBytes {
		return nil, backend.Refused(backend.StatusNoMem, "the latch exit would hold %d bytes, over its %d", held+size, latchExitMaxBytes)
	}
	keys := maps.Clone(need)
	if x != nil {
		for pk := range x.shares {
			keys[pk] = true
		}
	}
	for _, pk := range pks {
		keys[pk] = true
	}
	if limit := s.exitMaxKeys(); len(keys) > limit {
		return nil, backend.Refused(backend.StatusNoMem, "the latch exit would hold %d keys with the needed ones, max_keys is %d", len(keys), limit)
	}
	if x == nil {
		x = &latchExit{shares: map[backend.Pubkey]*exitShare{}, orders: map[[32]byte][]byte{}, started: now}
		s.exit = x
		x.age = time.AfterFunc(latchExitMaxAge, func() { s.expireExit(x, false) })
		x.idle = time.AfterFunc(latchExitIdle, func() { s.expireExit(x, true) })
	} else {
		x.idle.Reset(latchExitIdle)
	}
	if x.orders[oh] == nil {
		x.orders[oh] = bytes.Clone(order)
	}
	for i := range reqs {
		r := reqs[i]
		r.Sealed, r.Order = nil, nil
		r.Commitments = slices.Clone(r.Commitments)
		if r.Interchange != nil {
			w := *r.Interchange
			r.Interchange = &w
		}
		sh := &exitShare{req: r, secret: secrets[i], order: oh}
		if groups[i] != nil {
			g := *groups[i]
			sh.group = &g
		}
		if old := x.shares[pks[i]]; old != nil {
			clear(old.secret[:])
		}
		x.shares[pks[i]] = sh
	}
	x.bytes += size
	x.last = now
	// A share sent again under another order leaves the old one unused.
	x.prune()
	x.need = need
	x.count()
	if x.heldN < len(need) {
		out := make([]backend.ValidatorKey, len(reqs))
		for i := range reqs {
			out[i] = backend.ValidatorKey{Pubkey: pks[i], SharePubkey: reqs[i].SharePubkey, Index: reqs[i].Index}
		}
		s.Log.Info("latch exit: part held", "shares", len(reqs), "needed", len(need), "held", x.heldN)
		return &exitBatch{held: true, answer: wire.EncodeKeys(out)}, nil
	}
	b, err := s.completeExitLocked(x, pks)
	if err == nil {
		// exitMu stays locked until the union is stored (finish): a
		// part sent meanwhile sees the outcome, not the latch before it.
		unlock = false
	}
	return b, err
}

// exitWriteRefusal refuses a part that could never complete: share writes
// are stopped until a restart, or the image check refuses.
func (s *Server) exitWriteRefusal() error {
	s.shareSetMu.Lock()
	stopped := s.shareWritesStopped
	s.shareSetMu.Unlock()
	if stopped {
		return backend.Refused(backend.StatusPlatform, "a failed share write is still vouched in the mark log: no share write until a restart, and no part of the latch exit is held")
	}
	return s.imageRefusal()
}

// completeExitLocked checks the order of every held part again and hands
// back the union to store. The parts under an order that no longer holds
// are dropped. The caller holds exitMu and sent the part with keys mine.
func (s *Server) completeExitLocked(x *latchExit, mine []backend.Pubkey) (*exitBatch, error) {
	var bad []error
	dropped := 0
	for _, oh := range slices.Collect(maps.Keys(x.orders)) {
		if err := s.checkExitOrder(x, oh); err != nil {
			bad = append(bad, err)
			dropped += s.dropOrderLocked(x, oh)
		}
	}
	if len(bad) > 0 {
		x.count()
		return nil, backend.Refused(backend.StatusForbidden,
			"latch exit: %d import orders of held parts do not hold now (%v); their %d held shares are dropped, send them again under a valid order", len(bad), bad[0], dropped)
	}
	pks := slices.SortedFunc(maps.Keys(x.shares), func(a, b backend.Pubkey) int { return bytes.Compare(a[:], b[:]) })
	// The keys of the other parts: reserved and their groups claimed, as
	// the request did for its own. A reservation another request holds
	// (a part sent at the same time) keeps the parts for the next try;
	// a group key taken twice can never complete, and drops them.
	own := map[backend.Pubkey]bool{}
	for _, pk := range mine {
		own[pk] = true
	}
	var others []backend.Pubkey
	var otherGroups []*backend.Pubkey
	for _, pk := range pks {
		if !own[pk] {
			others = append(others, pk)
			otherGroups = append(otherGroups, x.shares[pk].group)
		}
	}
	if err := s.reserveAll(others); err != nil {
		return nil, err
	}
	took, err := s.claimGroups(others, otherGroups)
	if err != nil {
		s.releaseAll(others)
		s.dropExitLocked()
		return nil, err
	}
	s.exit = nil
	x.idle.Stop()
	x.age.Stop()
	b := &exitBatch{pks: pks}
	b.reqs = make([]backend.SealedImportRequest, len(pks))
	b.groups = make([]*backend.Pubkey, len(pks))
	b.secrets = make([][32]byte, len(pks))
	for i, pk := range pks {
		sh := x.shares[pk]
		b.reqs[i], b.groups[i], b.secrets[i] = sh.req, sh.group, sh.secret
		clear(sh.secret[:])
	}
	clear(x.shares)
	clear(x.orders)
	finished := false
	b.finish = func(stored bool) {
		if finished {
			return
		}
		finished = true
		if !stored {
			s.unclaimGroups(took)
		}
		s.exitMu.Unlock()
	}
	b.release = func() { s.releaseAll(others) }
	s.Log.Info("latch exit: every needed share held, storing them as one batch", "shares", len(pks))
	return b, nil
}

// checkExitOrder checks the order oh of held parts again, as importBatch
// checks it, against every held share under it.
func (s *Server) checkExitOrder(x *latchExit, oh [32]byte) error {
	if s.Updates == nil {
		return nil
	}
	o, now, err := s.verifyImportOrder(x.orders[oh])
	if err != nil {
		return err
	}
	for _, sh := range x.shares {
		if sh.order != oh {
			continue
		}
		e, err := o.Body.Matches(s.Updates.SetupWire(), s.SetupHash, now, sh.req.Pubkey)
		if err != nil {
			return err
		}
		if err := s.checkSplit(&sh.req, &o.Body, e); err != nil {
			return err
		}
	}
	return nil
}

// dropOrderLocked drops the held shares under the order oh, secrets
// cleared, and returns how many.
func (s *Server) dropOrderLocked(x *latchExit, oh [32]byte) int {
	n := 0
	for pk, sh := range x.shares {
		if sh.order == oh {
			clear(sh.secret[:])
			delete(x.shares, pk)
			x.bytes -= exitShareSize(&sh.req)
			n++
		}
	}
	x.bytes -= len(x.orders[oh])
	delete(x.orders, oh)
	return n
}

// dropExitLocked drops the held exit, secrets cleared. The caller holds
// exitMu.
func (s *Server) dropExitLocked() {
	x := s.exit
	if x == nil {
		return
	}
	s.exit = nil
	x.idle.Stop()
	x.age.Stop()
	for _, sh := range x.shares {
		clear(sh.secret[:])
	}
	clear(x.shares)
	clear(x.orders)
}

// expireExit drops x when it is still the held exit and, for the idle
// timer, no part came within latchExitIdle.
func (s *Server) expireExit(x *latchExit, idle bool) {
	s.exitMu.Lock()
	defer s.exitMu.Unlock()
	if s.exit != x {
		return
	}
	if since := time.Since(x.last); idle && since < latchExitIdle {
		x.idle.Reset(latchExitIdle - since)
		return
	}
	s.Log.Warn("latch exit: held parts dropped", "idle", idle, "shares", len(x.shares))
	s.dropExitLocked()
}

// exitProgress is the progress of a held exit for HEALTH, "" if none.
func (s *Server) exitProgress() string {
	s.exitMu.Lock()
	defer s.exitMu.Unlock()
	if s.exit == nil {
		return ""
	}
	return fmt.Sprintf(" (exit: %d of %d listed held)", s.exit.heldN, s.exit.needN)
}

// exitMaxKeys is the most keys a latch exit may hold: max_keys under a
// setup, else the cap of any setup.
func (s *Server) exitMaxKeys() int {
	if s.Updates != nil {
		return int(s.Updates.opt.Setup.MaxKeys)
	}
	return setupwire.MaxKeysCap
}

// exitShareSize is what a held share counts against latchExitMaxBytes.
func exitShareSize(r *backend.SealedImportRequest) int {
	return 256 + 48*len(r.Commitments)
}

// sameExitShare reports whether r, with group key g and secret sec, is the
// request held as h.
func sameExitShare(h *exitShare, r *backend.SealedImportRequest, g *backend.Pubkey, sec *[32]byte) bool {
	switch {
	case h.req.SharePubkey != r.SharePubkey, h.req.Index != r.Index, h.req.T != r.T, h.req.N != r.N, h.req.ShareIndex != r.ShareIndex,
		!slices.Equal(h.req.Commitments, r.Commitments), h.secret != *sec,
		(h.req.Interchange == nil) != (r.Interchange == nil), h.req.Interchange != nil && *h.req.Interchange != *r.Interchange,
		(h.group == nil) != (g == nil), h.group != nil && *h.group != *g:
		return false
	}
	return true
}
