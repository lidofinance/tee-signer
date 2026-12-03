package backend

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// operatorFake is a fakeRunner that holds an operator key, or fails.
type operatorFake struct {
	fakeRunner
	pub []byte
	err error
}

func (f *operatorFake) OperatorIdentity(context.Context) ([]byte, error) { return f.pub, f.err }

func (f *operatorFake) OperatorSign(_ context.Context, d [32]byte) ([]byte, error) {
	return append(append([]byte(nil), f.pub...), d[:]...), f.err
}

// The operator calls go to the gateway's one signer: its answer, or its
// error by name. With more than one signer there is no operator key, as
// it would come from whichever answers.
func TestOperatorCalls(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	op := &operatorFake{pub: []byte{7}}
	s := newSigners([]string{"s1"}, []runner{op}, 0, time.Second, log)
	if pub, err := s.OperatorIdentity(context.Background()); err != nil || string(pub) != "\x07" {
		t.Fatalf("identity: %x, %v", pub, err)
	}
	if sig, err := s.OperatorSign(context.Background(), [32]byte{9}); err != nil || len(sig) != 33 || sig[1] != 9 {
		t.Fatalf("sign: %x, %v", sig, err)
	}
	for _, c := range []struct {
		names   []string
		runners []runner
		want    string
	}{
		{[]string{"s1"}, []runner{&operatorFake{err: errors.New("down")}}, "s1: down"},
		{[]string{"s1"}, []runner{&fakeRunner{}}, "s1: " + errNoOperator.Error()},
		{[]string{"s1", "s2"}, []runner{op, op}, "exactly one signer"},
	} {
		s := newSigners(c.names, c.runners, 0, time.Second, log)
		if _, err := s.OperatorIdentity(context.Background()); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%v: %v, want %q", c.names, err, c.want)
		}
	}
}
