//go:build !debugimport

package server

import (
	"context"
	"errors"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lidofinance/tee-signer/signer-protocol"
	"github.com/lidofinance/tee-signer/signer-protocol/wire"
	wireadmin "github.com/lidofinance/tee-signer/signer-protocol/wire/admin"
	"github.com/lidofinance/tee-signer/slashing-log"
)

// lostCommitLog is a state copy's object store that, once armed, lands
// the next commit object and loses its reply and the read after it.
type lostCommitLog struct {
	*markstore.FileLog
	mu    sync.Mutex
	armed bool
	// drop: the armed commit does not land, its write still fails as a
	// lost reply.
	drop bool
	// reads: the reads lost after the armed commit; 0 means 1.
	reads         int
	lostReadsLeft int
}

func (l *lostCommitLog) Create(ctx context.Context, name string, data []byte) error {
	l.mu.Lock()
	hit := l.armed && !strings.Contains(name, "/c/")
	drop := hit && l.drop
	l.mu.Unlock()
	if !drop {
		if err := l.FileLog.Create(ctx, name, data); err != nil || !hit {
			return err
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.armed, l.lostReadsLeft = false, max(l.reads, 1)
	return errors.New("injected: the reply was lost")
}

func (l *lostCommitLog) read() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.lostReadsLeft > 0 {
		l.lostReadsLeft--
		return errors.New("injected: the read was lost")
	}
	return nil
}

func (l *lostCommitLog) List(ctx context.Context, prefix string) ([]markstore.Entry, error) {
	if err := l.read(); err != nil {
		return nil, err
	}
	return l.FileLog.List(ctx, prefix)
}

func (l *lostCommitLog) Get(ctx context.Context, e markstore.Entry) ([]byte, error) {
	if err := l.read(); err != nil {
		return nil, err
	}
	return l.FileLog.Get(ctx, e)
}

// With a state copy, a share write whose commit lands while its reply and
// the read back after it are lost: the copy finds its commit, so the
// import stands and the mark log vouches for the set the copy holds. The
// next import goes through, and a start loads every key, B with its
// history.
func TestShareWriteStateCopyLostReply(t *testing.T) {
	e := newVariantEnv(t, "dev", nil)
	e.looseLoad = true
	fl, err := markstore.NewFileLog(filepath.Join(e.dir, "copy"))
	if err != nil {
		t.Fatal(err)
	}
	cl := &lostCommitLog{FileLog: fl}
	e.copyLog = cl
	e.restart()
	_, pkb, _ := historyPair(t, e)
	skc, pkc := newKey(t)
	cl.mu.Lock()
	cl.armed = true
	cl.mu.Unlock()
	if err := e.importSealed(pkc, skc, 7, nil); err != nil {
		t.Errorf("an import whose commit landed with its reply lost: %v", err)
	}
	skd, pkd := newKey(t)
	if err := e.importSealed(pkd, skd, 8, nil); err != nil {
		t.Errorf("the next import: %v", err)
	}
	e.restart()
	if n := len(e.signer.Keys()); n != 4 || e.loadErr != nil {
		t.Fatalf("after a restart: %d keys loaded, err %v", n, e.loadErr)
	}
	if !e.recordOf(pkb).History {
		t.Fatal("B lost its history")
	}
	for _, pk := range []backend.Pubkey{pkb, pkc, pkd} {
		e.wantGroupKey(pk) // dv_share keys in the dvt build
	}
}

// newStateCopyEnv is a runner with a state copy in cl and two imported
// keys, A without history and B with it.
func newStateCopyEnv(t *testing.T) (e *tgtEnv, cl *lostCommitLog, pka, pkb backend.Pubkey) {
	t.Helper()
	e = newVariantEnv(t, "dev", nil)
	e.looseLoad = true
	fl, err := markstore.NewFileLog(filepath.Join(e.dir, "copy"))
	if err != nil {
		t.Fatal(err)
	}
	cl = &lostCommitLog{FileLog: fl}
	e.copyLog = cl
	e.restart()
	pka, pkb, _ = historyPair(t, e)
	return e, cl, pka, pkb
}

// wantKeysAfterRestart restarts e and checks that exactly pks load, B
// with its history, and that one more import goes through.
func wantKeysAfterRestart(t *testing.T, e *tgtEnv, pkb backend.Pubkey, pks ...backend.Pubkey) {
	t.Helper()
	e.restart()
	if n := len(e.signer.Keys()); n != len(pks) || e.loadErr != nil {
		t.Fatalf("after a restart: %d keys loaded, want %d, err %v", n, len(pks), e.loadErr)
	}
	for _, pk := range pks {
		if _, err := e.signer.State(pk); err != nil {
			t.Fatalf("after a restart: %s not loaded: %v", pk.String()[:18], err)
		}
		e.wantGroupKey(pk) // dv_share keys in the dvt build
	}
	if !e.recordOf(pkb).History {
		t.Fatal("B lost its history")
	}
	ske, pke := newKey(t)
	if err := e.importSealed(pke, ske, 9, nil); err != nil {
		t.Fatalf("an import after the restart: %v", err)
	}
	e.restart()
	if n := len(e.signer.Keys()); n != len(pks)+1 || e.loadErr != nil {
		t.Fatalf("after the next restart: %d keys loaded, want %d, err %v", n, len(pks)+1, e.loadErr)
	}
}

// wantFailedImport checks that the import of pkc failed and left it
// unloaded, and that the next import is refused until a restart.
func wantFailedImport(t *testing.T, e *tgtEnv, pkc backend.Pubkey, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("the import whose store write failed went through")
	}
	if _, serr := e.signer.State(pkc); serr == nil {
		t.Fatal("the key of the failed import is loaded")
	}
	skd, pkd := newKey(t)
	if err := e.importSealed(pkd, skd, 8, nil); err == nil || !strings.Contains(err.Error(), "until a restart") {
		t.Errorf("the next import before a restart: %v", err)
	}
}

// With a state copy, a share write whose commit lands and whose local
// write then fails: the copy restores the record at the next start, so the
// mark log must still vouch for the set with it. The import fails, share
// writes stop until a restart, and the restart loads every key, C too.
func TestShareWriteStateCopyLocalWriteFails(t *testing.T) {
	e, _, pka, pkb := newStateCopyEnv(t)
	skc, pkc := newKey(t)
	e.store.mu.Lock()
	e.store.failPut = func(k string) bool { return k == shareKey(pkc) }
	e.store.mu.Unlock()
	err := e.importSealed(pkc, skc, 7, nil)
	e.store.mu.Lock()
	e.store.failPut = nil
	e.store.mu.Unlock()
	wantFailedImport(t, e, pkc, err)
	wantKeysAfterRestart(t, e, pkb, pka, pkb, pkc)
}

// With a state copy, a share write whose commit reply is lost and whose
// read backs all fail: the copy may hold the commit or not. Either way
// the import fails, share writes stop until a restart, and the restart
// loads the keys of the set the copy holds.
func TestShareWriteStateCopyLostReplyNoReadBack(t *testing.T) {
	for _, landed := range []bool{true, false} {
		name := "landed"
		if !landed {
			name = "not-landed"
		}
		t.Run(name, func(t *testing.T) {
			e, cl, pka, pkb := newStateCopyEnv(t)
			skc, pkc := newKey(t)
			cl.mu.Lock()
			cl.armed, cl.drop, cl.reads = true, !landed, 3
			cl.mu.Unlock()
			wantFailedImport(t, e, pkc, e.importSealed(pkc, skc, 7, nil))
			if landed {
				wantKeysAfterRestart(t, e, pkb, pka, pkb, pkc)
			} else {
				wantKeysAfterRestart(t, e, pkb, pka, pkb)
			}
		})
	}
}

// With a state copy, a batch import whose write the copy may hold
// (platform.ErrMaybeStored): the batch fails and becomes the cut batch.
// A restart loads A and B and none of the batch keys; the batch again
// goes through and the next restart loads all five.
func TestBatchStateCopyMaybeStored(t *testing.T) {
	for _, name := range []string{"local write fails", "unknown, landed", "unknown, dropped"} {
		t.Run(name, func(t *testing.T) {
			e, cl, pka, pkb := newStateCopyEnv(t)
			sks, pks := batchKeys(t, 3)
			switch name {
			case "local write fails":
				e.failPuts(pks[0])
			default:
				cl.mu.Lock()
				cl.armed, cl.drop, cl.reads = true, name == "unknown, dropped", 3
				cl.mu.Unlock()
			}
			if _, err := e.importBatch(sks, pks); err == nil {
				t.Fatal("a batch whose store write failed went through")
			}
			e.failPuts()
			e.restart()
			if e.loadErr != nil {
				t.Fatalf("start after the failed batch: %v", e.loadErr)
			}
			e.wantLoaded("start after the failed batch", []backend.Pubkey{pka, pkb}, true)
			e.wantLoaded("start after the failed batch", pks, false)
			if _, err := e.importBatch(sks, pks); err != nil {
				t.Fatalf("the batch again: %v", err)
			}
			e.restart()
			all := append([]backend.Pubkey{pka, pkb}, pks...)
			if n := len(e.signer.Keys()); n != len(all) || e.loadErr != nil {
				t.Fatalf("start after the batch again: %d keys loaded, want %d, err %v", n, len(all), e.loadErr)
			}
			e.wantLoaded("start after the batch again", all, true)
			if !e.recordOf(pkb).History {
				t.Fatal("B lost its history")
			}
		})
	}
}

// heldLog is the object store of a state copy that, once armed, never
// answers a commit create (the skip+1-th after arming): the process is cut
// with the request in flight. land stores the held commits later, as a
// store that applies a request late; with landFirst set, the next commit
// create lands them first. When the test ends, the blocked goroutine exits
// without running anything after the create, as a dead process does.
type heldLog struct {
	*markstore.FileLog
	mu        sync.Mutex
	armed     bool
	skip      int
	landFirst bool
	held      [][2][]byte
	sent      chan struct{}
	release   chan struct{}
	commits   int // commit creates that reached the store
	// released: the test ended; a create from then on fails, as the
	// process is dead.
	released bool
	once     sync.Once
}

// end releases the held create.
func (l *heldLog) end() { l.once.Do(func() { close(l.release) }) }

func (l *heldLog) Create(ctx context.Context, name string, data []byte) error {
	commit := !strings.Contains(name, "/c/")
	l.mu.Lock()
	if l.released {
		l.mu.Unlock()
		return errors.New("test: the process is dead")
	}
	if l.armed && commit {
		if l.skip > 0 {
			l.skip--
		} else {
			l.armed = false
			l.held = append(l.held, [2][]byte{[]byte(name), append([]byte(nil), data...)})
			l.mu.Unlock()
			close(l.sent)
			<-l.release
			l.mu.Lock()
			l.released = true
			l.mu.Unlock()
			runtime.Goexit()
		}
	}
	first := commit && l.landFirst && len(l.held) > 0
	if first {
		l.landFirst = false
	}
	if commit {
		l.commits++
	}
	l.mu.Unlock()
	if first {
		l.land()
	}
	return l.FileLog.Create(ctx, name, data)
}

// land stores the held commits; it returns their create errors.
func (l *heldLog) land() []error {
	l.mu.Lock()
	held := l.held
	l.held = nil
	l.mu.Unlock()
	var out []error
	for _, h := range held {
		out = append(out, l.FileLog.Create(context.Background(), string(h[0]), h[1]))
	}
	return out
}

func (l *heldLog) commitCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.commits
}

// newHeldEnv is a runner with a state copy in a heldLog and two imported
// keys, A without history and B with it.
func newHeldEnv(t *testing.T) (e *tgtEnv, cl *heldLog, pka, pkb backend.Pubkey) {
	t.Helper()
	e = newVariantEnv(t, "dev", nil)
	e.looseLoad = true
	fl, err := markstore.NewFileLog(filepath.Join(e.dir, "copy"))
	if err != nil {
		t.Fatal(err)
	}
	cl = &heldLog{FileLog: fl, sent: make(chan struct{}), release: make(chan struct{})}
	t.Cleanup(cl.end)
	e.copyLog = cl
	e.restart()
	pka, pkb, _ = historyPair(t, e)
	return e, cl, pka, pkb
}

// cutWith arms cl (after skip commits), sends payload of type typ in the
// background and waits until its commit is held: the process is then cut.
func (e *tgtEnv) cutWith(cl *heldLog, skip int, typ wire.MsgType, payload []byte) {
	e.t.Helper()
	cl.mu.Lock()
	cl.armed, cl.skip = true, skip
	cl.mu.Unlock()
	srv, done := e.srv, make(chan struct{})
	go func() {
		defer close(done)
		srv.dispatch(ctx, wire.Frame{Type: typ, Payload: payload}) //nolint:errcheck
	}()
	// The dead process ends before the test removes its files.
	e.t.Cleanup(func() {
		cl.end()
		select {
		case <-done:
		case <-time.After(30 * time.Second):
		}
	})
	select {
	case <-cl.sent:
	case <-time.After(30 * time.Second):
		e.t.Fatal("the commit never reached the store")
	}
}

// With a state copy, the process is cut while the commit of a single
// import (C) is in flight. The next start restores the copy without C,
// loads A and B, and commits to the copy at once (Settle) to close the
// name the held commit would take.
//
// If the held commit lands before that (landFirst), the settle fails and
// the log keeps vouching for the set with C, whatever that life writes to
// the log: the start after loads A, B and C. A share write in that life
// is refused (single import and batch alike).
//
// If the start settles first, the held commit finds the name taken and
// never lands, and that life drops the pending root. The vote case
// needs the settle at the start. The import case is a control: the
// import settles before its write.
func TestShareWriteStateCopyCutInFlight(t *testing.T) {
	for _, then := range []string{"vote", "import", "batch", "nothing"} {
		t.Run("landed before the settle/"+then, func(t *testing.T) {
			e, cl, pka, pkb := newHeldEnv(t)
			skc, pkc := newKey(t)
			e.cutWith(cl, 0, wireadmin.TypeImportSealed, e.sealedImportPayload(pkc, skc, 7, nil))
			cl.mu.Lock()
			cl.landFirst = true
			cl.mu.Unlock()
			e.restart()
			if n := len(e.signer.Keys()); n != 2 || e.loadErr != nil {
				t.Fatalf("start after the cut: %d keys loaded, want 2, err %v", n, e.loadErr)
			}
			skd, pkd := newKey(t)
			switch then {
			case "vote":
				e.clock.add(4 * testEpoch)
				en := e.signer.EpochAt(e.now())
				if err := e.signMsg(pka, vote(en-1, en)); err != nil {
					t.Fatal(err)
				}
			case "import":
				if err := e.importSealed(pkd, skd, 8, nil); err == nil {
					t.Fatal("an import over a landed commit went through")
				}
			case "batch":
				if _, err := e.importBatch([][32]byte{skd}, []backend.Pubkey{pkd}); err == nil {
					t.Fatal("a batch over a landed commit went through")
				}
			}
			wantKeysAfterRestart(t, e, pkb, pka, pkb, pkc)
		})
	}
	for _, then := range []string{"vote", "import"} {
		t.Run("settled first/"+then, func(t *testing.T) {
			e, cl, pka, pkb := newHeldEnv(t)
			skc, pkc := newKey(t)
			e.cutWith(cl, 0, wireadmin.TypeImportSealed, e.sealedImportPayload(pkc, skc, 7, nil))
			e.restart()
			if n := len(e.signer.Keys()); n != 2 || e.loadErr != nil {
				t.Fatalf("start after the cut: %d keys loaded, want 2, err %v", n, e.loadErr)
			}
			want := []backend.Pubkey{pka, pkb}
			switch then {
			case "vote":
				e.clock.add(4 * testEpoch)
				en := e.signer.EpochAt(e.now())
				if err := e.signMsg(pka, vote(en-1, en)); err != nil {
					t.Fatal(err)
				}
			case "import":
				skd, pkd := newKey(t)
				if err := e.importSealed(pkd, skd, 8, nil); err != nil {
					t.Fatalf("an import after the settle: %v", err)
				}
				want = append(want, pkd)
			}
			for _, err := range cl.land() {
				if !errors.Is(err, markstore.ErrExists) {
					t.Fatalf("the held commit landed after the settle: %v", err)
				}
			}
			wantKeysAfterRestart(t, e, pkb, want...)
		})
	}
}

// The start settles at once: the record it writes next leaves the
// pending root out, so a cut import does not stay vouched until some
// later share write.
func TestShareSetCarriedEndsAtStart(t *testing.T) {
	e, cl, _, _ := newHeldEnv(t)
	skc, pkc := newKey(t)
	e.cutWith(cl, 0, wireadmin.TypeImportSealed, e.sealedImportPayload(pkc, skc, 7, nil))
	e.restart()
	if set, _ := e.hooks.ShareSet(); set == nil || set.Pending != nil {
		t.Fatalf("after a settle at the start the share set still has a pending root: %+v", set)
	}
	e.srv.shareSetMu.Lock()
	carried := e.srv.carried
	e.srv.shareSetMu.Unlock()
	if carried {
		t.Fatal("after a settle at the start the root is still carried")
	}
}

// A cut batch is stored, and then the process is cut while the commit of
// a single import (C) is in flight. The next start leaves the batch out,
// keeps the pending root and settles: the held commit finds the name
// taken, and the start after loads A and B.
func TestShareWriteStateCopyCutInFlightAfterCutBatch(t *testing.T) {
	e, cl, pka, pkb := newHeldEnv(t)
	sks, pks := batchKeys(t, 3)
	e.failPuts(pks[0])
	if _, err := e.importBatch(sks, pks); err == nil {
		t.Fatal("a batch whose store write failed went through")
	}
	e.failPuts()
	e.restart()
	if e.srv.cut == nil || e.loadErr != nil {
		t.Fatalf("start after the failed batch: cut batch %v, err %v", e.srv.cut != nil, e.loadErr)
	}
	skc, pkc := newKey(t)
	e.cutWith(cl, 0, wireadmin.TypeImportSealed, e.sealedImportPayload(pkc, skc, 7, nil))
	e.restart()
	if n := len(e.signer.Keys()); n != 2 || e.loadErr != nil || e.srv.cut == nil {
		t.Fatalf("start after the cut: %d keys loaded, want 2, cut batch %v, err %v", n, e.srv.cut != nil, e.loadErr)
	}
	for _, err := range cl.land() {
		if !errors.Is(err, markstore.ErrExists) {
			t.Fatalf("the held commit landed after the settle: %v", err)
		}
	}
	e.clock.add(4 * testEpoch)
	en := e.signer.EpochAt(e.now())
	if err := e.signMsg(pka, vote(en-1, en)); err != nil {
		t.Fatal(err)
	}
	e.restart()
	if n := len(e.signer.Keys()); n != 2 || e.loadErr != nil {
		t.Fatalf("start after the late commit: %d keys loaded, want 2, err %v", n, e.loadErr)
	}
	e.wantLoaded("start after the late commit", []backend.Pubkey{pka, pkb}, true)
}

// After a single import the copy may hold, every share write is refused
// until a restart, a batch as well as a single import, and a refused
// write does not lift the stop.
func TestShareWritesStoppedUntilRestart(t *testing.T) {
	e, cl, _, _ := newStateCopyEnv(t)
	skc, pkc := newKey(t)
	cl.mu.Lock()
	cl.armed, cl.drop, cl.reads = true, true, 3
	cl.mu.Unlock()
	wantFailedImport(t, e, pkc, e.importSealed(pkc, skc, 7, nil))
	const stopped = "still vouched in the mark log"
	sks, pks := batchKeys(t, 2)
	for range 2 {
		if _, err := e.importBatch(sks, pks); err == nil || !strings.Contains(err.Error(), stopped) {
			t.Fatalf("a batch after the stop: %v", err)
		}
		skd, pkd := newKey(t)
		if err := e.importSealed(pkd, skd, 8, nil); err == nil || !strings.Contains(err.Error(), stopped) {
			t.Fatalf("an import after a refused batch: %v", err)
		}
	}
	e.wantLoaded("after the stop", pks, false)
}

// wantNoCarry checks that the start kept no pending root and wrote no
// commit to the copy (cl nil: no copy).
func (e *tgtEnv) wantNoCarry(cl *heldLog, commits int) {
	e.t.Helper()
	if set, _ := e.hooks.ShareSet(); set != nil && set.Pending != nil {
		e.t.Fatalf("the start keeps a pending root: %+v", set)
	}
	if cl != nil && cl.commitCount() != commits {
		e.t.Fatalf("the start wrote %d commits to the copy", cl.commitCount()-commits)
	}
}

// The start keeps a pending root only on a store with a state copy and
// with the stored set at the current root. A cut batch does not change
// that: the start keeps the batch's full set vouched until it settles.
func TestShareSetCarryConditions(t *testing.T) {
	t.Run("no copy", func(t *testing.T) {
		e := newVariantEnv(t, "dev", nil)
		e.looseLoad = true
		e.restart()
		historyPair(t, e)
		skc, pkc := newKey(t)
		sent, release := make(chan struct{}), make(chan struct{})
		t.Cleanup(func() { close(release) })
		e.store.mu.Lock()
		e.store.failPut = func(k string) bool {
			if k == shareKey(pkc) {
				close(sent)
				<-release
				runtime.Goexit()
			}
			return false
		}
		e.store.mu.Unlock()
		srv := e.srv
		go srv.dispatch(ctx, wire.Frame{Type: wireadmin.TypeImportSealed, Payload: e.sealedImportPayload(pkc, skc, 7, nil)}) //nolint:errcheck
		<-sent
		e.store.mu.Lock()
		e.store.failPut = nil
		e.store.mu.Unlock()
		if rs := e.records(); rs[len(rs)-1].Shares.Pending == nil {
			t.Fatal("the newest log record has no pending root")
		}
		e.restart()
		e.wantNoCarry(nil, 0)
	})
	t.Run("cut batch", func(t *testing.T) {
		e, cl, _, _ := newHeldEnv(t)
		sks, pks := batchKeys(t, 3)
		e.cutWith(cl, 1, wireadmin.TypeImportBatch, e.batchPayload(sks, pks, nil))
		n := cl.commitCount()
		e.restart()
		if e.srv.cut == nil {
			t.Fatal("no cut batch at the start")
		}
		// Carried and settled at the start: one commit to the copy, and
		// the pending root is gone.
		if set, _ := e.hooks.ShareSet(); set == nil || set.Pending != nil {
			t.Fatalf("after the settle the share set still has a pending root: %+v", set)
		}
		if got := cl.commitCount() - n; got != 1 {
			t.Fatalf("the start wrote %d commits to the copy, want 1 (the settle)", got)
		}
	})
	t.Run("stored set at the pending root", func(t *testing.T) {
		e, cl, _, _ := newHeldEnv(t)
		skc, pkc := newKey(t)
		e.cutWith(cl, 0, wireadmin.TypeImportSealed, e.sealedImportPayload(pkc, skc, 7, nil))
		for _, err := range cl.land() {
			if err != nil {
				t.Fatal(err)
			}
		}
		n := cl.commitCount()
		e.restart()
		if _, err := e.signer.State(pkc); err != nil {
			t.Fatal("C did not load from the landed commit")
		}
		e.wantNoCarry(cl, n)
	})
}
