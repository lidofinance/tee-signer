package backend

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lidofinance/tee-signer/gateway/internal/certreload"
	"github.com/lidofinance/tee-signer/gateway/internal/metrics"
	proto "github.com/lidofinance/tee-signer/signer-protocol"
)

// These tests send a burst to a fake signer. The times say how the lines
// share the connections, not how fast a real signer is.

// burstSigner is the fake signer behind every connection of one pool. A
// SIGN takes network on its own connection and then sign. With serial
// set, sign runs under one lock for all connections, as a runner signs
// (its core holds one lock for the whole of a SIGN, the write of a mark
// included), and the first attestation holds the lock for markWrite
// more. Without serial every connection signs on its own.
type burstSigner struct {
	network, sign, markWrite time.Duration
	serial                   bool
	// started and step, if set, let a test lead the signer by hand: every
	// SIGN sends its letter to started when it arrives and answers after
	// it read from step.
	started chan byte
	step    chan struct{}

	lock  sync.Mutex
	wrote bool
}

// letter names a SIGN in the tests: a for an attestation, s for a sync
// committee selection proof, p for a selection proof.

func letter(m proto.Message) byte {
	switch m.(type) {
	case *proto.AttestationData:
		return 'a'
	case *proto.SyncSelectionProof:
		return 's'
	}

	return 'p'
}

type burstConn struct {
	lineConn
	s *burstSigner
}

func (c *burstConn) Sign(ctx context.Context, req proto.SignRequest) (proto.Signature, error) {
	s := c.s
	if s.step != nil {
		s.started <- letter(req.Message)
		<-s.step

		return proto.Signature{}, nil
	}
	wait := s.network
	if !s.serial {
		wait += s.sign
	}
	select {
	case <-time.After(wait):
	case <-ctx.Done():
		return proto.Signature{}, ctx.Err()
	}
	if s.serial {
		s.lock.Lock()
		hold := s.sign
		if letter(req.Message) == 'a' && !s.wrote {
			s.wrote = true
			hold += s.markWrite
		}
		time.Sleep(hold)
		s.lock.Unlock()
	}

	return proto.Signature{}, nil
}

// burst is one run: proofs selection proofs arrive at once, syncProofs
// sync committee selection proofs lead/2 later and attestations
// attestations lead later. Every request has the deadline timeout, as
// signers.timeout gives it.
type burst struct {
	connections, proofs, syncProofs, attestations int
	lead, timeout                                 time.Duration
	// oneLine puts every request in the normal line, which serves them in
	// the order of arrival, as the pool did before it had classes.
	oneLine bool
}

// took is how long the requests of one kind took, sorted, and how many
// ran out of time.
type took struct {
	d        []time.Duration
	timeouts int
}

func (r took) at(q float64) time.Duration { return r.d[min(int(q*float64(len(r.d))), len(r.d)-1)] }

func (r took) String() string {
	if len(r.d) == 0 {
		return ""
	}
	ms := func(d time.Duration) string { return fmt.Sprintf("%6.0f", float64(d.Microseconds())/1000) }

	return fmt.Sprintf("p50 %s  p99 %s  worst %s ms  timeouts %4d", ms(r.at(0.5)), ms(r.at(0.99)), ms(r.d[len(r.d)-1]), r.timeouts)
}

func burstPool(t *testing.T, connections int, s *burstSigner) *node {
	t.Helper()
	n, err := newPool("fake", poolConfig{size: connections, name: "s1", m: metrics.New()},
		func(*certreload.Pair) (runner, error) { return &burstConn{s: s}, nil })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Close() })

	return n
}

// send starts count SIGN requests of msg in the line of class cl.
func (b burst) send(n *node, wg *sync.WaitGroup, count int, cl class, msg proto.Message, out *took) {
	if b.oneLine {
		cl = classNormal
	}
	var mu sync.Mutex
	for range count {
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(withClass(context.Background(), cl), b.timeout)
			defer cancel()
			t0 := time.Now()
			_, err := n.Sign(ctx, proto.SignRequest{Message: msg})
			d := time.Since(t0)
			mu.Lock()
			defer mu.Unlock()
			out.d = append(out.d, d)
			if err != nil {
				out.timeouts++
			}
		})
	}
}

func (b burst) run(t *testing.T, s *burstSigner) (attestations, syncProofs, proofs took) {
	t.Helper()
	n := burstPool(t, b.connections, s)
	var wg sync.WaitGroup
	b.send(n, &wg, b.proofs, classNormal, &proto.SelectionProof{}, &proofs)
	time.Sleep(b.lead / 2)
	b.send(n, &wg, b.syncProofs, classUrgent, &proto.SyncSelectionProof{}, &syncProofs)
	time.Sleep(b.lead / 2)
	b.send(n, &wg, b.attestations, classUrgent, &proto.AttestationData{}, &attestations)
	wg.Wait()
	for _, r := range []*took{&attestations, &syncProofs, &proofs} {
		slices.Sort(r.d)
	}

	return attestations, syncProofs, proofs
}

// A burst of selection proofs with attestations behind it, all in line
// before the signer answers the first one. The test lets the signer
// answer one SIGN at a time and reads the order in which the requests
// reach it, so no clock decides. With two lines the attestations follow
// the proofs that were under way, with one proof after every urgentRun of
// them; with one line every proof goes first.
func TestBurstAttestationsPassSelectionProofs(t *testing.T) {
	const connections, proofs, attestations = 2, 200, 24
	for _, oneLine := range []bool{false, true} {
		s := &burstSigner{started: make(chan byte, proofs+attestations), step: make(chan struct{})}
		var end sync.Once
		t.Cleanup(func() { end.Do(func() { close(s.step) }) })
		n := burstPool(t, connections, s)
		b := burst{timeout: 10 * time.Minute, oneLine: oneLine}
		inLine := func(cl class) int { return int(n.pc.m.SignerWaiting.Value("s1", cl.String())) }
		var wg sync.WaitGroup
		var att, prf took
		b.send(n, &wg, proofs, classNormal, &proto.SelectionProof{}, &prf)
		waitFor(t, "the selection proofs in line", 30*time.Second, func() bool { return inLine(classNormal) == proofs-connections })
		b.send(n, &wg, attestations, classUrgent, &proto.AttestationData{}, &att)
		waitFor(t, "the attestations in line", 30*time.Second, func() bool {
			return inLine(classNormal)+inLine(classUrgent) == proofs-connections+attestations
		})
		var order []byte
		for i := range proofs + attestations {
			if i >= connections {
				s.step <- struct{}{}
			}
			select {
			case kind := <-s.started:
				order = append(order, kind)
			case <-time.After(30 * time.Second):
				t.Fatalf("one line %v: request %d did not reach the signer", oneLine, i+1)
			}
		}
		end.Do(func() { close(s.step) })
		wg.Wait()
		if att.timeouts+prf.timeouts != 0 {
			t.Fatalf("one line %v: %d requests failed", oneLine, att.timeouts+prf.timeouts)
		}
		want := strings.Repeat("p", proofs) + strings.Repeat("a", attestations)
		if !oneLine {
			want = strings.Repeat("p", connections)
			for left := attestations; left > 0; left -= urgentRun {
				want += strings.Repeat("a", min(left, urgentRun))
				if left > urgentRun {
					want += "p"
				}
			}
			want += strings.Repeat("p", proofs+attestations-len(want))
		}
		if got := string(order); got != want {
			t.Errorf("one line %v: the requests reached the signer in the order\n%s\nwant\n%s", oneLine, got, want)
		}
	}
}

func envDuration(t *testing.T, name string, def time.Duration) time.Duration {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}

	return d
}

// TestBurstTable prints how long the attestations and the selection
// proofs of one slot of an operator with about 2,000 keys take, in one
// line and in two, at 2, 4, 8 and 16 connections, against two fake
// signers:
//
//   - parallel: every connection signs on its own, network+sign per SIGN.
//   - serial: network per SIGN on its own connection, then sign under one
//     lock, and one mark write under that lock at the first attestation.
//
// The last part adds the sync committee selection proofs of 64 slots (and
// of 256, four seats) ahead of the attestations, in the urgent line.
//
// It runs with GATEWAY_BURST=1. GATEWAY_BURST_NETWORK (default 4ms),
// GATEWAY_BURST_SIGN (1ms) and GATEWAY_BURST_MARK (30ms) set the assumed
// times:
//
//	GATEWAY_BURST=1 go test -count=1 -timeout 20m -run TestBurstTable -v ./internal/backend
func TestBurstTable(t *testing.T) {
	if os.Getenv("GATEWAY_BURST") == "" {
		t.Skip("set GATEWAY_BURST=1 to run")
	}
	network := envDuration(t, "GATEWAY_BURST_NETWORK", 4*time.Millisecond)
	sign := envDuration(t, "GATEWAY_BURST_SIGN", time.Millisecond)
	mark := envDuration(t, "GATEWAY_BURST_MARK", 30*time.Millisecond)
	signer := func(serial bool) *burstSigner {
		return &burstSigner{network: network, sign: sign, markWrite: mark, serial: serial}
	}
	t.Logf("fake signer: network %v and sign %v per SIGN, mark write %v; 2000 selection proofs at once, 63 attestations 20 ms later; deadline 5 s",
		network, sign, mark)
	for _, serial := range []bool{false, true} {
		mode := "parallel"
		if serial {
			mode = "serial  "
		}
		for _, connections := range []int{2, 4, 8, 16} {
			for _, oneLine := range []bool{true, false} {
				b := burst{connections: connections, proofs: 2000, attestations: 63, lead: 20 * time.Millisecond,
					timeout: 5 * time.Second, oneLine: oneLine}
				att, _, proofs := b.run(t, signer(serial))
				lines := "two lines"
				if oneLine {
					lines = "one line "
				}
				t.Logf("%s %2d connections, %s: attestations      %v", mode, connections, lines, att)
				t.Logf("%s %2d connections, %s: selection proofs  %v", mode, connections, lines, proofs)
			}
		}
	}
	t.Log("sync committee selection proofs 10 ms before the attestations, two lines, serial signer")
	for _, connections := range []int{2, 4, 8, 16} {
		for _, syncProofs := range []int{0, 64, 256} {
			b := burst{connections: connections, proofs: 2000, syncProofs: syncProofs, attestations: 63,
				lead: 20 * time.Millisecond, timeout: 5 * time.Second}
			att, sp, _ := b.run(t, signer(true))
			t.Logf("serial   %2d connections, %3d sync proofs: attestations      %v", connections, syncProofs, att)
			if syncProofs > 0 {
				t.Logf("serial   %2d connections, %3d sync proofs: sync proofs       %v", connections, syncProofs, sp)
			}
		}
	}
}
