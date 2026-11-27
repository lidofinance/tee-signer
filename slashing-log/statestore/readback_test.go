package statestore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lidofinance/tee-signer/platform"
	"github.com/lidofinance/tee-signer/slashing-log"
)

// lostReplyLog lands the next commit object and then fails the create
// without an answer: at once (spent: false), or once the caller's time
// limit has run out (spent: true). With lostReads set, that many reads
// after it fail too (lostReadsLeft counts them down). A read under a context that has ended fails, as with
// a real store client.
type lostReplyLog struct {
	*memLog
	mu            sync.Mutex
	armed         bool
	spent         bool
	exists        bool // the armed create answers markstore.ErrExists
	lostReads     int
	lostReadsLeft int
}

func (l *lostReplyLog) Create(ctx context.Context, name string, data []byte) error {
	err := l.memLog.Create(ctx, name, data)
	l.mu.Lock()
	hit := err == nil && l.armed && !strings.Contains(name, "/c/")
	if hit {
		l.armed = false
	}
	spent, exists := l.spent, l.exists
	l.mu.Unlock()
	if !hit {
		return err
	}
	if exists {
		return markstore.ErrExists
	}
	if spent {
		<-ctx.Done()
		return ctx.Err()
	}
	return errors.New("injected: the reply was lost")
}

func (l *lostReplyLog) read(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.lostReadsLeft > 0 {
		l.lostReadsLeft--
		return errors.New("injected: the read was lost")
	}
	return nil
}

func (l *lostReplyLog) List(ctx context.Context, prefix string) ([]markstore.Entry, error) {
	if err := l.read(ctx); err != nil {
		return nil, err
	}
	return l.memLog.List(ctx, prefix)
}

func (l *lostReplyLog) Get(ctx context.Context, e markstore.Entry) ([]byte, error) {
	if err := l.read(ctx); err != nil {
		return nil, err
	}
	return l.memLog.Get(ctx, e)
}

// A commit lands but its reply is lost, and so is the first read back or
// the rest of the commit's time limit. The store reads the name back on a
// context of its own and finds its commit: the change stands, the local
// store holds it, and the next change commits too (no ErrLost).
func TestCommitLandedReplyAndReadBackLost(t *testing.T) {
	for name, l := range map[string]*lostReplyLog{
		"read back lost":   {lostReads: 1},
		"time limit spent": {spent: true},
	} {
		t.Run(name, func(t *testing.T) {
			old := putTimeout
			putTimeout = 50 * time.Millisecond
			t.Cleanup(func() { putTimeout = old })
			l.memLog = newMemLog()
			local := newLocal(t)
			s, err := open(t, local, l, keysOf("image-a"), Options{})
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Put("shares/aa", []byte("a")); err != nil {
				t.Fatal(err)
			}
			l.mu.Lock()
			l.armed, l.lostReadsLeft = true, l.lostReads
			l.mu.Unlock()
			if err := s.Put("shares/bb", []byte("b")); err != nil {
				t.Errorf("a commit that landed with its reply and read back lost: %v", err)
			}
			if v, err := local.Get("shares/bb"); err != nil || !bytes.Equal(v, []byte("b")) {
				t.Errorf("the local store after the landed commit: %q %v", v, err)
			}
			if err := s.Put("shares/cc", []byte("c")); err != nil {
				t.Errorf("the next commit: %v", err)
			}
			fresh := newLocal(t)
			if _, err := open(t, fresh, l.memLog, keysOf("image-a"), Options{}); err != nil {
				t.Fatal(err)
			}
			for k, want := range map[string]string{"shares/aa": "a", "shares/bb": "b", "shares/cc": "c"} {
				if v, err := fresh.Get(k); err != nil || string(v) != want {
					t.Errorf("restored %s: %q %v", k, v, err)
				}
			}
		})
	}
}

// A commit's reply is lost and so is every read back: Apply fails with
// ErrUnknown, whether the commit landed or not, and a start restores what
// the copy holds.
func TestCommitReplyAndEveryReadBackLost(t *testing.T) {
	for _, landed := range []bool{true, false} {
		t.Run(fmt.Sprintf("landed=%v", landed), func(t *testing.T) {
			ml := newMemLog()
			var l markstore.Log = &lostReplyLog{memLog: ml}
			lr := l.(*lostReplyLog)
			if !landed {
				l = &faultLog{Log: ml}
			}
			s, err := open(t, newLocal(t), l, keysOf("image-a"), Options{})
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Put("shares/aa", []byte("a")); err != nil {
				t.Fatal(err)
			}
			if landed {
				lr.mu.Lock()
				lr.armed, lr.lostReadsLeft = true, readBackTries
				lr.mu.Unlock()
			} else {
				fl := l.(*faultLog)
				fl.failAt = fl.creates + 1
			}
			err = s.Put("shares/bb", []byte("b"))
			if !errors.Is(err, ErrUnknown) || !errors.Is(err, platform.ErrMaybeStored) || errors.Is(err, ErrCommitted) {
				t.Fatalf("a commit whose outcome is unknown: %v", err)
			}
			fresh := newLocal(t)
			if _, err := open(t, fresh, ml, keysOf("image-a"), Options{}); err != nil {
				t.Fatal(err)
			}
			v, err := fresh.Get("shares/bb")
			if landed && (err != nil || string(v) != "b") {
				t.Errorf("restored shares/bb: %q %v", v, err)
			}
			if !landed && !errors.Is(err, platform.ErrNotFound) {
				t.Errorf("restored shares/bb that never landed: %q %v", v, err)
			}
		})
	}
}

// failingLocal is a local store whose writes fail while fail is set,
// only those of key failKey if that is set.
type failingLocal struct {
	*memLocal
	fail    bool
	failKey string
}

func (f *failingLocal) Put(k string, v []byte) error {
	if f.fail && (f.failKey == "" || k == f.failKey) {
		return errors.New("injected: local write failed")
	}
	return f.memLocal.Put(k, v)
}

// The local write fails after the commit: Apply fails with ErrCommitted,
// later changes fail without that mark (they are not in the copy), and a
// start restores the committed change.
func TestLocalWriteFailsAfterCommit(t *testing.T) {
	ml := newMemLog()
	local := &failingLocal{memLocal: newMemLocal()}
	s, err := open(t, local, ml, keysOf("image-a"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Put("shares/aa", []byte("a")); err != nil {
		t.Fatal(err)
	}
	local.fail = true
	err = s.Put("shares/bb", []byte("b"))
	if !errors.Is(err, ErrCommitted) || !errors.Is(err, platform.ErrMaybeStored) || errors.Is(err, ErrUnknown) {
		t.Fatalf("a commit the local store did not take: %v", err)
	}
	local.fail = false
	err = s.Put("shares/cc", []byte("c"))
	if err == nil || errors.Is(err, platform.ErrMaybeStored) {
		t.Fatalf("a change after the broken one: %v", err)
	}
	fresh := newLocal(t)
	if _, err := open(t, fresh, ml, keysOf("image-a"), Options{}); err != nil {
		t.Fatal(err)
	}
	if v, err := fresh.Get("shares/bb"); err != nil || string(v) != "b" {
		t.Errorf("restored shares/bb: %q %v", v, err)
	}
	if _, err := fresh.Get("shares/cc"); !errors.Is(err, platform.ErrNotFound) {
		t.Errorf("restored shares/cc, which never committed: %v", err)
	}
}

// Each way a commit can fail after its create was sent: those after which
// the copy may hold it match ErrUnknown and platform.ErrMaybeStored, a
// name taken by an object that is not a commit matches neither.
func TestCommitErrorMarksPerSite(t *testing.T) {
	cases := []struct {
		name  string
		maybe bool
		// fail makes s's next commit fail at the site; l is s's log.
		fail func(t *testing.T, s *Store, l *memLog, lr *lostReplyLog)
		want error
	}{
		{"exists, read back fails", true, func(t *testing.T, s *Store, l *memLog, lr *lostReplyLog) {
			lr.mu.Lock()
			lr.armed, lr.exists, lr.lostReadsLeft = true, true, readBackTries
			lr.mu.Unlock()
		}, nil},
		{"name taken by an object that is not a commit", false, func(t *testing.T, s *Store, l *memLog, lr *lostReplyLog) {
			if err := l.Create(context.Background(), Name(s.setup, s.signer, s.version+1), []byte("not a commit")); err != nil {
				t.Fatal(err)
			}
		}, markstore.ErrNameTaken},
		{"a clone's commit at the version", true, func(t *testing.T, s *Store, l *memLog, lr *lostReplyLog) {
			b, err := open(t, newLocal(t), l, keysOf("image-a"), Options{})
			if err != nil {
				t.Fatal(err)
			}
			if err := b.Put("shares/bb", []byte("b's")); err != nil {
				t.Fatal(err)
			}
		}, ErrLost},
		{"hidden", true, nil, ErrLost},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ml := newMemLog()
			lr := &lostReplyLog{memLog: ml}
			var l markstore.Log = lr
			if c.fail == nil {
				l = hiddenLog{ml}
			}
			s, err := open(t, newLocal(t), l, keysOf("image-a"), Options{})
			if err != nil {
				t.Fatal(err)
			}
			if c.fail != nil {
				if err := s.Put("shares/aa", []byte("a")); err != nil {
					t.Fatal(err)
				}
				c.fail(t, s, ml, lr)
			}
			err = s.Put("shares/cc", []byte("c"))
			if err == nil || c.want != nil && !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
			if errors.Is(err, platform.ErrMaybeStored) != c.maybe || errors.Is(err, ErrUnknown) != c.maybe || errors.Is(err, ErrCommitted) {
				t.Fatalf("platform.ErrMaybeStored %v, want %v: %v", errors.Is(err, platform.ErrMaybeStored), c.maybe, err)
			}
		})
	}
}

// A change with durable and local-only keys whose local-only write fails
// after the commit: the copy holds the durable keys, so the error matches
// ErrCommitted.
func TestMixedChangeLocalOnlyWriteFails(t *testing.T) {
	ml := newMemLog()
	local := &failingLocal{memLocal: newMemLocal()}
	s, err := open(t, local, ml, keysOf("image-a"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	local.fail, local.failKey = true, "mark-hint/x"
	c := &platform.Change{}
	c.Put("shares/aa", []byte("a"))
	c.Put("mark-hint/x", []byte("h"))
	err = s.Apply(c)
	if !errors.Is(err, ErrCommitted) || !errors.Is(err, platform.ErrMaybeStored) || errors.Is(err, ErrUnknown) {
		t.Fatalf("a mixed change whose local-only write failed after the commit: %v", err)
	}
	if v, ok := restoreFrom(t, ml)["shares/aa"]; !ok || string(v) != "a" {
		t.Fatalf("the copy does not hold shares/aa: %q", v)
	}
}

// A commit another process sent at the next version lands only after
// Settle: the name is taken, and a start restores the state Settle
// committed.
func TestSettleBlocksALateCommit(t *testing.T) {
	for _, empty := range []bool{true, false} {
		t.Run(fmt.Sprintf("empty=%v", empty), func(t *testing.T) {
			ml := newMemLog()
			s, err := open(t, newLocal(t), ml, keysOf("image-a"), Options{})
			if err != nil {
				t.Fatal(err)
			}
			if !empty {
				if err := s.Put("shares/aa", []byte("a")); err != nil {
					t.Fatal(err)
				}
			}
			// The other process: the same copy, a commit it seals now and
			// whose create arrives late.
			late := &lostReplyLog{memLog: newMemLog()}
			o, err := open(t, newLocal(t), ml, keysOf("image-a"), Options{})
			if err != nil {
				t.Fatal(err)
			}
			o.log = late
			if err := o.Put("shares/cc", []byte("late")); err != nil {
				t.Fatal(err)
			}
			if err := s.Settle(context.Background()); err != nil {
				t.Fatal(err)
			}
			for name, objs := range late.objs {
				if !strings.Contains(name, "/c/") {
					if err := ml.Create(context.Background(), name, objs[0]); !errors.Is(err, markstore.ErrExists) {
						t.Fatalf("a late commit after Settle: %v", err)
					}
				} else if err := ml.Create(context.Background(), name, objs[0]); err != nil && !errors.Is(err, markstore.ErrExists) {
					t.Fatal(err)
				}
			}
			if _, ok := restoreFrom(t, ml)["shares/cc"]; ok {
				t.Fatal("a start restored the late commit")
			}
			if err := s.Put("shares/dd", []byte("d")); err != nil {
				t.Fatalf("a change after Settle: %v", err)
			}
		})
	}
}
