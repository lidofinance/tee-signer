package backend

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lidofinance/tee-signer/gateway/internal/certreload"
	"github.com/lidofinance/tee-signer/gateway/internal/metrics"
	proto "github.com/lidofinance/tee-signer/signer-protocol"
)

// These tests check how a request ends when its deadline passes.

// deadlineSigners makes the signers of a threshold-of-n key (1 of 1 is a
// whole key on a single-mode signer), behind pools of one connection when
// pooled is set.
func deadlineSigners(t *testing.T, threshold, n int, pooled bool, timeout time.Duration) (*Signers, *testKey, []*fakeRunner, *metrics.Gateway) {
	t.Helper()
	k := splitKey(t, threshold, n)
	fakes := cluster([]*testKey{k}, n)
	setRoot(fakes)
	m := metrics.New()
	rs := make([]runner, n)
	for i, f := range fakes {
		if n == 1 {
			f.mode = "single"
		}
		rs[i] = f
		if pooled {
			p, err := newPool("fake", poolConfig{size: 1, name: names(n)[i], m: m}, func(*certreload.Pair) (runner, error) { return f, nil })
			if err != nil {
				t.Fatal(err)
			}
			rs[i] = p
		}
	}
	// The key load gets a long timeout, so a slow machine does not fail
	// it; timeout then bounds the SIGN of a request without a deadline.
	s := newSigners(names(n), rs, 0, time.Minute, discard())
	s.m = m
	t.Cleanup(func() { s.Close() })
	if _, err := s.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.timeout = timeout

	return s, k, fakes, m
}

// signTogether sends rounds of 16 requests at once, each with the
// deadline d (none for 0), and returns their errors.
func signTogether(s *Signers, k *testKey, rounds int, d time.Duration) []error {
	var mu sync.Mutex
	var errs []error
	for range rounds {
		var wg sync.WaitGroup
		for range 16 {
			wg.Go(func() {
				ctx := context.Background()
				if d > 0 {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, d)
					defer cancel()
				}
				_, err := s.Sign(ctx, k.pk, attestationJob())
				mu.Lock()
				errs = append(errs, err)
				mu.Unlock()
			})
		}
		wg.Wait()
	}

	return errs
}

// outcomesOf maps each signer of a SignError to its result and reason.
func outcomesOf(t *testing.T, err error) map[string]Outcome {
	t.Helper()
	var se *SignError
	if !errors.As(err, &se) {
		t.Fatalf("no SignError: %v", err)
	}
	out := map[string]Outcome{}
	for _, o := range se.Outcomes {
		out[o.Signer] = o
	}

	return out
}

// silent reports whether o is a signer that did not answer in time.
func silent(o Outcome) bool {
	return o.Result == ResultPending || o.Result == ResultError && o.Reason == "timeout"
}

// A request whose signers do not answer before its deadline is a timeout:
// its error is the deadline, and it does not count as below_threshold. So
// it is for a 1 of 1 key and a threshold key, with and without pools, and
// with the deadline of the request or of signers.timeout.
func TestDeadlineIsATimeout(t *testing.T) {
	for _, c := range []struct {
		threshold, n int
		pooled, own  bool
	}{{1, 1, false, true}, {1, 1, true, true}, {2, 3, false, true}, {2, 3, true, true}, {1, 1, true, false}, {2, 3, false, false}} {
		t.Run(fmt.Sprintf("%d of %d pooled %v own deadline %v", c.threshold, c.n, c.pooled, c.own), func(t *testing.T) {
			timeout, d := time.Minute, 20*time.Millisecond
			if !c.own {
				timeout, d = 20*time.Millisecond, 0
			}
			s, k, fakes, m := deadlineSigners(t, c.threshold, c.n, c.pooled, timeout)
			hang := make(chan struct{})
			defer close(hang)
			for _, f := range fakes {
				f.set(func(f *fakeRunner) { f.hang = hang })
			}
			errs := signTogether(s, k, 20, d)
			other := 0
			for _, err := range errs {
				if !errors.Is(err, context.DeadlineExceeded) {
					other++
					t.Logf("not a timeout: %v", err)

					continue
				}
				for name, o := range outcomesOf(t, err) {
					if !silent(o) {
						t.Fatalf("%s: outcome %+v, want pending or a timeout", name, o)
					}
				}
			}
			if below := m.CombineFailures.Value("below_threshold"); other != 0 || below != 0 {
				t.Fatalf("%d of %d requests did not end as a timeout, %v counted as below_threshold", other, len(errs), below)
			}
		})
	}
}

// answered counts the SIGN calls of a runner that returned.
type answered struct {
	runner
	n atomic.Int32
}

func (a *answered) Sign(ctx context.Context, req proto.SignRequest) (proto.Signature, error) {
	defer a.n.Add(1)

	return a.runner.Sign(ctx, req)
}

// One signer of a 2 of 3 key refuses at once and the others do not answer:
// the refusal alone does not decide, so at the deadline the request is a
// timeout, not a denial, and the refusal stays in the outcomes. The test
// passes the deadline by hand once the refusal is in, so every request
// must show it.
func TestRefusalThenDeadlineIsATimeout(t *testing.T) {
	for _, pooled := range []bool{false, true} {
		t.Run(fmt.Sprintf("pooled %v", pooled), func(t *testing.T) {
			s, k, fakes, m := deadlineSigners(t, 2, 3, pooled, time.Minute)
			first := &answered{runner: s.nodes[0]}
			s.nodes[0] = first
			hang := make(chan struct{})
			defer close(hang)
			fakes[0].set(func(f *fakeRunner) { f.err = proto.Refused(proto.StatusSlashTarget, "double vote") })
			fakes[1].set(func(f *fakeRunner) { f.hang = hang })
			fakes[2].set(func(f *fakeRunner) { f.hang = hang })
			for i := range 3 {
				ctx := newDeadlineCtx(t, context.Background())
				done := make(chan error, 1)
				go func() {
					_, err := s.Sign(ctx, k.pk, attestationJob())
					done <- err
				}()
				waitFor(t, "the refusal of signer-1", 30*time.Second, func() bool { return int(first.n.Load()) == i+1 })
				// fanOut reads the answer right after the call returns.
				time.Sleep(100 * time.Millisecond)
				ctx.pass()
				err := <-done
				var denied *DeniedError
				if !errors.Is(err, context.DeadlineExceeded) || errors.As(err, &denied) {
					t.Fatalf("want a timeout and no denial, got %v", err)
				}
				out := outcomesOf(t, err)
				if o := out["signer-1"]; o.Result != ResultDenied || o.Reason != proto.StatusSlashTarget.String() || o.Detail != "double vote" {
					t.Fatalf("signer-1: outcome %+v, want the denial", o)
				}
				if out["signer-2"].Result != ResultPending || out["signer-3"].Result != ResultPending {
					t.Fatalf("outcomes %+v, want signer-2 and signer-3 pending", out)
				}
				var se *SignError
				errors.As(err, &se)
				if got := fmt.Sprint(se.LogAttr().Value); !strings.Contains(got, "signer-1=[result=denied reason="+proto.StatusSlashTarget.String()) ||
					!strings.Contains(got, "signer-2=[result=pending]") || !strings.Contains(got, "signer-3=[result=pending]") {
					t.Fatalf("log group %s", got)
				}
			}
			// With the deadline of the request itself the refusal and
			// the deadline race, so signer-1 is denied or silent.
			for _, err := range signTogether(s, k, 2, 20*time.Millisecond) {
				var denied *DeniedError
				if !errors.Is(err, context.DeadlineExceeded) || errors.As(err, &denied) {
					t.Fatalf("want a timeout and no denial, got %v", err)
				}
				out := outcomesOf(t, err)
				if o := out["signer-1"]; o.Result != ResultDenied && !silent(o) {
					t.Fatalf("signer-1: outcome %+v", o)
				}
				if !silent(out["signer-2"]) || !silent(out["signer-3"]) {
					t.Fatalf("outcomes %+v, want signer-2 and signer-3 pending or a timeout", out)
				}
			}
			expectMetric(t, "below_threshold", m.CombineFailures.Value("below_threshold"), 0)
		})
	}
}

// Refusals and failures that put the threshold out of reach before the
// deadline end the request at once, as a denial or an error, and count as
// below_threshold, also while another signer is still silent.
func TestRefusalBeforeTheDeadlineStays(t *testing.T) {
	refusal := proto.Refused(proto.StatusSlashTarget, "double vote")
	down := errors.New("connection refused")
	for _, c := range []struct {
		name         string
		threshold, n int
		errs         []error // nil: the signer does not answer
		denied       bool
	}{
		{"1 of 1 refused", 1, 1, []error{refusal}, true},
		{"1 of 1 failed", 1, 1, []error{down}, false},
		{"2 of 3, two refused", 2, 3, []error{refusal, refusal, nil}, true},
		{"2 of 3, one refused, one failed", 2, 3, []error{refusal, down, nil}, true},
		{"2 of 3, two failed", 2, 3, []error{down, down, nil}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, k, fakes, m := deadlineSigners(t, c.threshold, c.n, true, time.Minute)
			hang := make(chan struct{})
			defer close(hang)
			for i, f := range fakes {
				f.set(func(f *fakeRunner) {
					if f.err = c.errs[i]; f.err == nil {
						f.hang = hang
					}
				})
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			_, err := s.Sign(ctx, k.pk, attestationJob())
			var denied *DeniedError
			if err == nil || errors.Is(err, context.DeadlineExceeded) || errors.As(err, &denied) != c.denied {
				t.Fatalf("denied %v wanted, got %v", c.denied, err)
			}
			out := outcomesOf(t, err)
			for i, want := range c.errs {
				o := out[names(c.n)[i]]
				switch {
				case want == nil && o.Result != ResultPending, want == refusal && o.Result != ResultDenied,
					want == down && (o.Result != ResultError || o.Reason != "failed"):
					t.Errorf("%s: outcome %+v", names(c.n)[i], o)
				}
			}
			expectMetric(t, "below_threshold", m.CombineFailures.Value("below_threshold"), 1)
		})
	}
}
