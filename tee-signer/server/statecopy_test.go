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

// heldLog is a state copy's object store that, once armed, never answers
// the next commit create: the process is cut with the request in flight.
// land stores the held commit later, as a store that applies a request
// late. When the test ends, the blocked goroutine exits without running
// anything after the create, as a dead process does.
type heldLog struct {
	*markstore.FileLog
	mu      sync.Mutex
	armed   bool
	held    [][2][]byte
	sent    chan struct{}
	release chan struct{}
}

func (l *heldLog) Create(ctx context.Context, name string, data []byte) error {
	l.mu.Lock()
	if l.armed && !strings.Contains(name, "/c/") {
		l.armed = false
		l.held = append(l.held, [2][]byte{[]byte(name), append([]byte(nil), data...)})
		l.mu.Unlock()
		close(l.sent)
		<-l.release
		runtime.Goexit()
	}
	l.mu.Unlock()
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

// With a state copy, the process is cut while the commit of a single
// import (C) is in flight. The next start restores the copy without C and
// loads A and B; then the commit lands. Whatever that life writes to the
// mark log, the start after loads the set the copy then holds. A share
// write in that life first commits at the version of the held commit,
// so a commit that lands later finds the name taken.
func TestShareWriteStateCopyCutInFlight(t *testing.T) {
	for _, then := range []string{"nothing", "vote", "import", "import before landing"} {
		t.Run(then, func(t *testing.T) {
			e := newVariantEnv(t, "dev", nil)
			e.looseLoad = true
			fl, err := markstore.NewFileLog(filepath.Join(e.dir, "copy"))
			if err != nil {
				t.Fatal(err)
			}
			cl := &heldLog{FileLog: fl, sent: make(chan struct{}), release: make(chan struct{})}
			t.Cleanup(func() { close(cl.release) })
			e.copyLog = cl
			e.restart()
			pka, pkb, _ := historyPair(t, e)
			skc, pkc := newKey(t)
			cl.mu.Lock()
			cl.armed = true
			cl.mu.Unlock()
			srv, p := e.srv, e.sealedImportPayload(pkc, skc, 7, nil)
			go srv.dispatch(ctx, wire.Frame{Type: wireadmin.TypeImportSealed, Payload: p}) //nolint:errcheck
			select {
			case <-cl.sent:
			case <-time.After(30 * time.Second):
				t.Fatal("the commit of C never reached the store")
			}
			e.restart()
			if n := len(e.signer.Keys()); n != 2 || e.loadErr != nil {
				t.Fatalf("start after the cut: %d keys loaded, want 2, err %v", n, e.loadErr)
			}
			want := []backend.Pubkey{pka, pkb, pkc}
			land := func() {
				for _, err := range cl.land() {
					if then == "import before landing" && !errors.Is(err, markstore.ErrExists) {
						t.Fatalf("the held commit landed after a commit at its version: %v", err)
					}
					if then != "import before landing" && err != nil {
						t.Fatalf("land: %v", err)
					}
				}
			}
			skd, pkd := newKey(t)
			switch then {
			case "nothing":
				land()
			case "vote":
				land()
				e.clock.add(4 * testEpoch)
				en := e.signer.EpochAt(e.now())
				if err := e.signMsg(pka, vote(en-1, en)); err != nil {
					t.Fatal(err)
				}
			case "import":
				land()
				// The commit at the held version finds C's: the copy
				// changes nothing more, the import fails.
				if err := e.importSealed(pkd, skd, 8, nil); err == nil {
					t.Fatal("an import over a landed commit went through")
				}
			case "import before landing":
				if err := e.importSealed(pkd, skd, 8, nil); err != nil {
					t.Fatalf("an import before the held commit lands: %v", err)
				}
				land()
				want = []backend.Pubkey{pka, pkb, pkd}
			}
			wantKeysAfterRestart(t, e, pkb, want...)
		})
	}
}
