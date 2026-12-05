//go:build !debugimport

package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lidofinance/tee-signer/governance/importorder"
	"github.com/lidofinance/tee-signer/governance/setupwire"
	"github.com/lidofinance/tee-signer/signer-core/core"
	"github.com/lidofinance/tee-signer/signer-core/software"
	"github.com/lidofinance/tee-signer/signer-protocol"
	"github.com/lidofinance/tee-signer/signer-protocol/sealedimport"
	"github.com/lidofinance/tee-signer/signer-protocol/wire"
	wireadmin "github.com/lidofinance/tee-signer/signer-protocol/wire/admin"
	"github.com/lidofinance/tee-signer/slashing-log"
)

// exitKey is a validator key, the share this runner holds of it, and its
// split.
type exitKey struct {
	pk, sp       backend.Pubkey
	share        [32]byte
	comm         []backend.Pubkey
	t, n, shareI uint8
	index        uint64
}

// newExitKeys makes n keys of the split tt of nn with share index idx
// (1 of 1: whole keys), indexes from base on.
func newExitKeys(t *testing.T, n int, tt, nn, idx uint8, base uint64) []*exitKey {
	t.Helper()
	out := make([]*exitKey, n)
	for i := range out {
		sk, pk := newKey(t)
		k := &exitKey{pk: pk, t: tt, n: nn, shareI: idx, index: base + uint64(i)}
		if nn == 1 {
			k.share, k.comm = sk, []backend.Pubkey{pk}
		} else {
			shares, comm, err := software.SplitWithCommitments(sk, int(tt), int(nn))
			if err != nil {
				t.Fatal(err)
			}
			k.share, k.comm = shares[idx-1].Secret, comm
		}
		var err error
		if k.sp, err = core.PubkeyOf(k.share); err != nil {
			t.Fatal(err)
		}
		out[i] = k
	}
	return out
}

// exitPayload is an IMPORT_SHARES_SEALED payload of ks, all of one split,
// under one order that names them.
func (e *tgtEnv) exitPayload(ks []*exitKey) []byte {
	e.t.Helper()
	order := e.importOrder([]byte{1, 2}, ks[0].pk, func(b *importorder.Body) {
		b.T, b.N, b.ShareIndex = ks[0].t, ks[0].n, ks[0].shareI
		b.Validators = nil
		for _, k := range ks {
			b.Validators = append(b.Validators, importorder.Entry{Pubkey: k.pk, CommitmentsHash: importorder.CommitmentsHash(k.comm)})
		}
	})
	id := e.sealTo()
	reqs := make([]backend.SealedImportRequest, len(ks))
	for i, k := range ks {
		r := &reqs[i]
		*r = backend.SealedImportRequest{Pubkey: k.pk, SharePubkey: k.sp, Index: k.index, T: k.t, N: k.n, ShareIndex: k.shareI, Commitments: k.comm}
		var err error
		if r.Sealed, err = sealedimport.Seal(id, r, &k.share); err != nil {
			e.t.Fatal(err)
		}
	}
	p, err := wireadmin.EncodeImportBatch(order, reqs)
	if err != nil {
		e.t.Fatal(err)
	}
	return p
}

// sendFramed sends f to the server as the transport carries it: written
// and read back as one wire frame, so the frame limit applies.
func (e *tgtEnv) sendFramed(f wire.Frame) ([]byte, error) {
	e.t.Helper()
	var buf bytes.Buffer
	if err := wire.WriteFrame(&buf, f); err != nil {
		return nil, err
	}
	g, err := wire.ReadFrame(&buf)
	if err != nil {
		return nil, err
	}
	return e.srv.dispatch(ctx, g)
}

// sendPart sends one IMPORT_SHARES_SEALED of ks.
func (e *tgtEnv) sendPart(ks []*exitKey) error {
	e.t.Helper()
	_, err := e.sendFramed(wire.Frame{Type: wireadmin.TypeImportBatch, Payload: e.exitPayload(ks)})
	return err
}

// sendParts imports ks in parts of at most per keys, each in its own frame
// under its own order, and returns the first error.
func (e *tgtEnv) sendParts(ks []*exitKey, per int) error {
	e.t.Helper()
	for i := 0; i < len(ks); i += per {
		j := min(i+per, len(ks))
		if err := e.sendPart(ks[i:j]); err != nil {
			return fmt.Errorf("part %d-%d of %d: %w", i, j, len(ks), err)
		}
	}
	return nil
}

// newLatchEnv is a runner with a state copy and room for maxKeys keys,
// of a threshold setup if threshold is set.
func newLatchEnv(t *testing.T, threshold bool, maxKeys uint32) *tgtEnv {
	t.Helper()
	if dvtBuild() {
		t.Skip("the dvt build takes dv_share setups only (latchexit_dvt_test.go)")
	}
	change := func(s *setupwire.Setup) { s.MaxKeys = maxKeys }
	var e *tgtEnv
	if threshold {
		e = newShareTgtEnv(t, "dev", change)
	} else {
		e = newTgtEnv(t, "dev", change)
	}
	e.useRefusingCopy()
	return e
}

// useRefusingCopy gives e a state copy in a refusingCopy and restarts it.
func (e *tgtEnv) useRefusingCopy() {
	t := e.t
	t.Helper()
	e.looseLoad = true
	fl, err := markstore.NewFileLog(filepath.Join(e.dir, "copy"))
	if err != nil {
		t.Fatal(err)
	}
	e.copyLog = &refusingCopy{FileLog: fl}
	e.restart()
}

// refusingCopy is the object store of a state copy that, once armed,
// refuses the skip+1-th commit create after arming, storing nothing.
type refusingCopy struct {
	*markstore.FileLog
	mu    sync.Mutex
	armed bool
	skip  int
}

func (l *refusingCopy) Create(ctx context.Context, name string, data []byte) error {
	l.mu.Lock()
	refuse := false
	if l.armed && !strings.Contains(name, "/c/") {
		if l.skip > 0 {
			l.skip--
		} else {
			l.armed, refuse = false, true
		}
	}
	l.mu.Unlock()
	if refuse {
		return errors.New("test: the store refused the write")
	}
	return l.FileLog.Create(ctx, name, data)
}

// refuseCommit arms the copy of e to refuse the skip+1-th commit.
func (e *tgtEnv) refuseCommit(skip int) {
	l := e.copyLog.(*refusingCopy)
	l.mu.Lock()
	l.armed, l.skip = true, skip
	l.mu.Unlock()
}

// latch imports ks (in parts of 500 per split), then one more key c, and
// a vote makes the set with c the current root of the log. Then the copy
// loses its newest commit, the one with c (an admin of a store without a
// lock), and the runner starts on a new container: the stored set lacks
// c, the start loads no key and lists the records of ks.
func (e *tgtEnv) latch(ks []*exitKey, c *exitKey) {
	e.t.Helper()
	var bySplit [][]*exitKey
	for _, k := range ks {
		i := slices.IndexFunc(bySplit, func(g []*exitKey) bool { return g[0].t == k.t && g[0].n == k.n && g[0].shareI == k.shareI })
		if i < 0 {
			bySplit = append(bySplit, nil)
			i = len(bySplit) - 1
		}
		bySplit[i] = append(bySplit[i], k)
	}
	for _, g := range bySplit {
		if err := e.sendParts(g, 500); err != nil {
			e.t.Fatal(err)
		}
	}
	if err := e.sendPart([]*exitKey{c}); err != nil {
		e.t.Fatal(err)
	}
	e.clock.add(4 * testEpoch)
	en := e.signer.EpochAt(e.now())
	if err := e.signMsg(c.pk, vote(en-1, en)); err != nil {
		e.t.Fatal(err)
	}
	e.dropNewestCommit()
	e.deleteShare(c.pk)
	e.restart()
	e.wantLatched(len(ks))
}

// dropNewestCommit deletes the newest commit object of the state copy.
func (e *tgtEnv) dropNewestCommit() {
	e.t.Helper()
	copyDir := filepath.Join(e.dir, "copy")
	var commits []string
	if err := filepath.WalkDir(copyDir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && !strings.Contains(p, string(filepath.Separator)+"c"+string(filepath.Separator)) {
			commits = append(commits, p)
		}
		return err
	}); err != nil {
		e.t.Fatal(err)
	}
	slices.Sort(commits)
	if err := os.Remove(commits[len(commits)-1]); err != nil {
		e.t.Fatal(err)
	}
}

// wantLatched checks that the start loaded no key with n records listed.
func (e *tgtEnv) wantLatched(n int) {
	e.t.Helper()
	if len(e.signer.Keys()) != 0 || e.loadErr == nil || !strings.Contains(e.loadErr.Error(), "not the set the mark log vouches for") || len(e.srv.listedShares) != n {
		e.t.Fatalf("no latch: %d keys loaded, %d listed, err %v", len(e.signer.Keys()), len(e.srv.listedShares), e.loadErr)
	}
}

// wantExitDone checks that every key of ks is loaded now and after a
// restart, and that the runner is ready.
func (e *tgtEnv) wantExitDone(ks []*exitKey) {
	e.t.Helper()
	for round := range 2 {
		if round == 1 {
			e.restart()
		}
		if n := len(e.signer.Keys()); n != len(ks) || round == 1 && e.loadErr != nil {
			e.t.Fatalf("round %d: %d keys loaded, want %d, err %v", round, n, len(ks), e.loadErr)
		}
		for _, k := range ks {
			if _, err := e.signer.State(k.pk); err != nil {
				e.t.Fatalf("round %d: %s not loaded", round, k.pk.String()[:18])
			}
		}
		if h, err := e.srv.health(); err != nil || !h.Ready || h.LoadFailed != "" {
			e.t.Fatalf("round %d: health ready %t load_failed %q, err %v", round, h.Ready, h.LoadFailed, err)
		}
	}
}

// heldSecrets points at the secrets of the held exit, so a test can read
// them after the exit is dropped and see that they were cleared.
func (e *tgtEnv) heldSecrets() []*[32]byte {
	e.t.Helper()
	e.srv.exitMu.Lock()
	defer e.srv.exitMu.Unlock()
	if e.srv.exit == nil {
		return nil
	}
	var out []*[32]byte
	for _, sh := range e.srv.exit.shares {
		out = append(out, &sh.secret)
	}
	return out
}

func (e *tgtEnv) exitHeld() int {
	e.srv.exitMu.Lock()
	defer e.srv.exitMu.Unlock()
	if e.srv.exit == nil {
		return 0
	}
	return len(e.srv.exit.shares)
}

func wantCleared(t *testing.T, secrets []*[32]byte) {
	t.Helper()
	if len(secrets) == 0 {
		t.Fatal("no held secrets to check")
	}
	for i, s := range secrets {
		if *s != ([32]byte{}) {
			t.Fatalf("held secret %d not cleared", i)
		}
	}
}

// A runner with a state copy and more listed shares than one
// IMPORT_SHARES_SEALED frame holds (about 732 whole keys) and one import
// order names (1024) falls into the load latch. Importing every listed
// share again in parts, each in its own frame under its own order, lifts
// it: nothing is written until the parts hold every listed share, and the
// next start loads every key.
func TestLatchExitAboveOneFrame(t *testing.T) {
	const n = 2000
	e := newLatchEnv(t, false, n+8)
	ks := newExitKeys(t, n, 1, 1, 1, 100)
	e.latch(ks, newExitKeys(t, 1, 1, 1, 1, 99)[0])
	if err := e.sendPart(ks[:500]); err != nil {
		t.Fatalf("first part: %v", err)
	}
	if h, _ := e.srv.health(); h.Ready || !strings.Contains(h.LoadFailed, "exit: 500 of 2000 listed held") {
		t.Fatalf("health during the exit: ready %t, load_failed %q", h.Ready, h.LoadFailed)
	}
	if len(e.signer.Keys()) != 0 {
		t.Fatal("a part loaded keys before the exit completed")
	}
	if err := e.sendParts(ks[500:], 500); err != nil {
		t.Fatalf("the other parts: %v", err)
	}
	e.wantExitDone(ks)
}

// An exit idle for longer than latchExitIdle is dropped and its secrets
// are cleared in memory; parts sent after that start a new exit.
func TestLatchExitIdleTimeoutClears(t *testing.T) {
	old := latchExitIdle
	latchExitIdle = 200 * time.Millisecond
	t.Cleanup(func() { latchExitIdle = old })
	e := newLatchEnv(t, false, 16)
	ks := newExitKeys(t, 6, 1, 1, 1, 100)
	e.latch(ks, newExitKeys(t, 1, 1, 1, 1, 99)[0])
	if err := e.sendPart(ks[:2]); err != nil {
		t.Fatal(err)
	}
	held := e.heldSecrets()
	time.Sleep(4 * latchExitIdle)
	if n := e.exitHeld(); n != 0 {
		t.Fatalf("%d shares still held after the idle timeout", n)
	}
	wantCleared(t, held)
	if err := e.sendParts(ks[2:], 2); err != nil {
		t.Fatal(err)
	}
	if len(e.signer.Keys()) != 0 || e.exitHeld() != 4 {
		t.Fatalf("the exit completed without the dropped part: %d keys, %d held", len(e.signer.Keys()), e.exitHeld())
	}
	if err := e.sendPart(ks[:2]); err != nil {
		t.Fatal(err)
	}
	e.wantExitDone(ks)
}

// The exit is dropped after latchExitMaxAge, even with parts coming in.
func TestLatchExitMaxAge(t *testing.T) {
	old := latchExitMaxAge
	latchExitMaxAge = 300 * time.Millisecond
	t.Cleanup(func() { latchExitMaxAge = old })
	e := newLatchEnv(t, false, 16)
	ks := newExitKeys(t, 6, 1, 1, 1, 100)
	e.latch(ks, newExitKeys(t, 1, 1, 1, 1, 99)[0])
	if err := e.sendPart(ks[:2]); err != nil {
		t.Fatal(err)
	}
	held := e.heldSecrets()
	time.Sleep(2 * latchExitMaxAge)
	if err := e.sendPart(ks[2:4]); err != nil {
		t.Fatal(err)
	}
	if n := e.exitHeld(); n != 2 {
		t.Fatalf("%d shares held, want 2: the old exit stayed past its age", n)
	}
	wantCleared(t, held)
	if err := e.sendParts(append(ks[:2:2], ks[4:]...), 2); err != nil {
		t.Fatal(err)
	}
	e.wantExitDone(ks)
}

// A part that holds a key already held with another request drops every
// held part, secrets cleared, and is refused.
func TestLatchExitConflictingPart(t *testing.T) {
	e := newLatchEnv(t, false, 16)
	ks := newExitKeys(t, 6, 1, 1, 1, 100)
	e.latch(ks, newExitKeys(t, 1, 1, 1, 1, 99)[0])
	if err := e.sendPart(ks[:2]); err != nil {
		t.Fatal(err)
	}
	// The same part again is no conflict.
	if err := e.sendPart(ks[:2]); err != nil || e.exitHeld() != 2 {
		t.Fatalf("the same part again: %v, %d held", err, e.exitHeld())
	}
	held := e.heldSecrets()
	other := *ks[1]
	other.index++
	err := e.sendPart([]*exitKey{ks[2], &other})
	if err == nil || backend.StatusOf(err) != backend.StatusBadRequest {
		t.Fatalf("a conflicting part: %v", err)
	}
	if n := e.exitHeld(); n != 0 {
		t.Fatalf("%d shares held after a conflicting part", n)
	}
	wantCleared(t, held)
	if err := e.sendParts(ks, 2); err != nil {
		t.Fatal(err)
	}
	e.wantExitDone(ks)
}

// A restart drops the held parts: the exit starts over.
func TestLatchExitRestartMidway(t *testing.T) {
	e := newLatchEnv(t, false, 16)
	ks := newExitKeys(t, 6, 1, 1, 1, 100)
	e.latch(ks, newExitKeys(t, 1, 1, 1, 1, 99)[0])
	if err := e.sendPart(ks[:2]); err != nil {
		t.Fatal(err)
	}
	e.restart()
	e.wantLatched(6)
	if err := e.sendParts(ks[2:], 2); err != nil {
		t.Fatal(err)
	}
	if len(e.signer.Keys()) != 0 {
		t.Fatal("the exit completed with a part from before the restart")
	}
	if err := e.sendPart(ks[:2]); err != nil {
		t.Fatal(err)
	}
	e.wantExitDone(ks)
}

// An order that expired while its part was held fails the completion:
// the parts under it are dropped with their secrets cleared, the others
// stay, and the part sent again under a fresh order completes the exit.
func TestLatchExitOrderExpiresBeforeCompletion(t *testing.T) {
	e := newLatchEnv(t, false, 16)
	ks := newExitKeys(t, 6, 1, 1, 1, 100)
	e.latch(ks, newExitKeys(t, 1, 1, 1, 1, 99)[0])
	if err := e.sendPart(ks[:2]); err != nil {
		t.Fatal(err)
	}
	held := e.heldSecrets()
	e.clock.add(3601)
	if err := e.sendPart(ks[2:4]); err != nil {
		t.Fatal(err)
	}
	err := e.sendPart(ks[4:])
	if err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("completion with an expired order: %v", err)
	}
	if len(e.signer.Keys()) != 0 || e.exitHeld() != 4 {
		t.Fatalf("after the expired order: %d keys, %d held, want 0 and 4", len(e.signer.Keys()), e.exitHeld())
	}
	if h, _ := e.srv.health(); !strings.Contains(h.LoadFailed, "exit: 4 of 6 listed held") {
		t.Fatalf("health after the expired order: %q", h.LoadFailed)
	}
	wantCleared(t, held)
	if err := e.sendPart(ks[:2]); err != nil {
		t.Fatal(err)
	}
	e.wantExitDone(ks)
}

// Listed shares of several splits: one order per split, one part each.
func TestLatchExitPartsMixedSplits(t *testing.T) {
	if dvtBuild() {
		t.Skip("a dv_share runner takes shares of its own split only")
	}
	e := newLatchEnv(t, true, 16)
	a := newExitKeys(t, 2, 2, 3, 2, 100)
	b := newExitKeys(t, 2, 2, 3, 1, 110)
	c := newExitKeys(t, 2, 3, 4, 2, 120)
	ks := append(append(append([]*exitKey(nil), a...), b...), c...)
	e.latch(ks, newExitKeys(t, 1, 2, 3, 2, 99)[0])
	for _, part := range [][]*exitKey{a, b, c} {
		if err := e.sendPart(part); err != nil {
			t.Fatal(err)
		}
	}
	e.wantExitDone(ks)
}

// The store write of the completion fails: the keys of the exit are a cut
// batch larger than any part. The same exit sent again in parts, in that
// life or after a restart, completes.
func TestLatchExitCutSpansParts(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(fmt.Sprintf("restart=%v", restart), func(t *testing.T) {
			e := newLatchEnv(t, false, 16)
			ks := newExitKeys(t, 6, 1, 1, 1, 100)
			e.latch(ks, newExitKeys(t, 1, 1, 1, 1, 99)[0])
			// The fourth record of the union does not land.
			e.refuseCommit(3)
			err := e.sendParts(ks, 2)
			if err == nil {
				t.Fatal("the exit went through with a failed write")
			}
			if restart {
				e.restart()
				e.wantLatched(6)
			} else if e.srv.cut == nil || len(e.srv.cut.keys) != 6 {
				t.Fatalf("cut after the failed completion: %+v", e.srv.cut)
			}
			if err := e.sendParts(ks, 2); err != nil {
				t.Fatal(err)
			}
			e.wantExitDone(ks)
		})
	}
}

// Bounds: at most latchExitMaxOrders orders, and new keys only within
// max_keys.
func TestLatchExitBounds(t *testing.T) {
	old := latchExitMaxOrders
	latchExitMaxOrders = 2
	t.Cleanup(func() { latchExitMaxOrders = old })
	e := newLatchEnv(t, false, 8)
	ks := newExitKeys(t, 6, 1, 1, 1, 100)
	e.latch(ks, newExitKeys(t, 1, 1, 1, 1, 99)[0])
	if err := e.sendParts(ks[:4], 2); err != nil {
		t.Fatal(err)
	}
	if err := e.sendPart(ks[4:]); err == nil || backend.StatusOf(err) != backend.StatusNoMem {
		t.Fatalf("a third order: %v", err)
	}
	if e.exitHeld() != 4 {
		t.Fatalf("%d held after a refused part, want 4", e.exitHeld())
	}
	latchExitMaxOrders = old
	// 6 listed and max_keys 8: two new keys fit, a third does not, also
	// when it comes in another part.
	extra := newExitKeys(t, 3, 1, 1, 1, 200)
	if err := e.sendPart(append(ks[4:5:5], extra[:2]...)); err != nil {
		t.Fatal(err)
	}
	if err := e.sendPart(append(ks[5:6:6], extra[2])); err == nil || backend.StatusOf(err) != backend.StatusNoMem {
		t.Fatalf("a third new key in another part, over max_keys: %v", err)
	}
	if err := e.sendPart(ks[5:6]); err != nil {
		t.Fatal(err)
	}
	e.wantExitDone(append(append([]*exitKey(nil), ks...), extra[:2]...))
}

// A batch with no listed share is refused as before and leaves the held
// parts as they are.
func TestLatchExitUnrelatedBatchKeepsParts(t *testing.T) {
	e := newLatchEnv(t, false, 16)
	ks := newExitKeys(t, 6, 1, 1, 1, 100)
	e.latch(ks, newExitKeys(t, 1, 1, 1, 1, 99)[0])
	if err := e.sendPart(ks[:2]); err != nil {
		t.Fatal(err)
	}
	if err := e.sendPart(newExitKeys(t, 2, 1, 1, 1, 300)); backend.StatusOf(err) != backend.StatusNotReady {
		t.Fatalf("a batch with no listed share: %v, want NOT_READY", err)
	}
	if n := e.exitHeld(); n != 2 {
		t.Fatalf("%d shares held after a batch with no listed share, want 2", n)
	}
	if err := e.sendParts(ks[2:], 2); err != nil {
		t.Fatal(err)
	}
	e.wantExitDone(ks)
}

// A part sent while the completion stores the union waits for it, then
// finds the latch gone: it is not held as the start of a new exit.
func TestLatchExitPartDuringCompletion(t *testing.T) {
	e := newLatchEnv(t, false, 16)
	ks := newExitKeys(t, 6, 1, 1, 1, 100)
	e.latch(ks, newExitKeys(t, 1, 1, 1, 1, 99)[0])
	if err := e.sendParts(ks[:4], 2); err != nil {
		t.Fatal(err)
	}
	storing, release := make(chan struct{}), make(chan struct{})
	exitStoreHook = func() {
		close(storing)
		<-release
	}
	t.Cleanup(func() { exitStoreHook = nil })
	done := make(chan error, 1)
	go func() { done <- e.sendPart(ks[4:]) }()
	<-storing
	exitStoreHook = nil
	raced := make(chan error, 1)
	p := e.exitPayload(ks[:2])
	go func() {
		_, err := e.sendFramed(wire.Frame{Type: wireadmin.TypeImportBatch, Payload: p})
		raced <- err
	}()
	time.Sleep(100 * time.Millisecond)
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("the completing part: %v", err)
	}
	if err := <-raced; err == nil {
		t.Fatal("a part sent during the completion was taken")
	}
	if n := e.exitHeld(); n != 0 {
		t.Fatalf("%d shares held after the exit completed", n)
	}
	e.wantExitDone(ks)
}

// A share sent again under a newer order leaves the older order unused:
// it is dropped, so its expiry does not fail the completion.
func TestLatchExitResentUnderNewOrder(t *testing.T) {
	e := newLatchEnv(t, false, 16)
	ks := newExitKeys(t, 6, 1, 1, 1, 100)
	e.latch(ks, newExitKeys(t, 1, 1, 1, 1, 99)[0])
	if err := e.sendPart(ks[:2]); err != nil {
		t.Fatal(err)
	}
	e.clock.add(3000)
	if err := e.sendPart(ks[:2]); err != nil {
		t.Fatal(err)
	}
	e.srv.exitMu.Lock()
	orders := len(e.srv.exit.orders)
	e.srv.exitMu.Unlock()
	if orders != 1 {
		t.Fatalf("%d orders held for one part sent twice, want 1", orders)
	}
	e.clock.add(700) // the first order expired, the second holds
	if err := e.sendParts(ks[2:], 2); err != nil {
		t.Fatal(err)
	}
	e.wantExitDone(ks)
}

// No part is held while share writes are stopped or the image check
// refuses: it could never complete.
func TestLatchExitRefusedWhileWritesCannotComplete(t *testing.T) {
	t.Run("share writes stopped", func(t *testing.T) {
		e := newLatchEnv(t, false, 16)
		ks := newExitKeys(t, 6, 1, 1, 1, 100)
		e.latch(ks, newExitKeys(t, 1, 1, 1, 1, 99)[0])
		e.srv.shareSetMu.Lock()
		e.srv.shareWritesStopped = true
		e.srv.shareSetMu.Unlock()
		if err := e.sendPart(ks[:2]); err == nil || !strings.Contains(err.Error(), "until a restart") {
			t.Fatalf("a part while share writes are stopped: %v", err)
		}
		if n := e.exitHeld(); n != 0 {
			t.Fatalf("%d shares held while share writes are stopped", n)
		}
	})
	t.Run("image refused", func(t *testing.T) {
		e := newLatchEnv(t, false, 16)
		ks := newExitKeys(t, 6, 1, 1, 1, 100)
		e.latch(ks, newExitKeys(t, 1, 1, 1, 1, 99)[0])
		g, err := NewImageGate(ctx, ImageGateOptions{Platform: "gcp", SelfImage: selfIs(testImage(setupwire.ImageGCP, 1)), Log: quiet})
		if err != nil {
			t.Fatal(err)
		}
		e.srv.Image = g
		if e.srv.imageRefusal() == nil {
			t.Fatal("the image check does not refuse")
		}
		if err := e.sendPart(ks[:2]); err == nil {
			t.Fatal("a part was taken while the image check refuses")
		}
		if n := e.exitHeld(); n != 0 {
			t.Fatalf("%d shares held while the image check refuses", n)
		}
	})
}

// A completed exit leaves no secret in the held memory.
func TestLatchExitClearsOnCompletion(t *testing.T) {
	e := newLatchEnv(t, false, 16)
	ks := newExitKeys(t, 6, 1, 1, 1, 100)
	e.latch(ks, newExitKeys(t, 1, 1, 1, 1, 99)[0])
	if err := e.sendParts(ks[:4], 2); err != nil {
		t.Fatal(err)
	}
	held := e.heldSecrets()
	if err := e.sendPart(ks[4:]); err != nil {
		t.Fatal(err)
	}
	wantCleared(t, held)
	e.wantExitDone(ks)
}
