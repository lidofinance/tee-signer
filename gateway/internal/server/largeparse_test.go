package server

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/attestantio/go-eth2-client/spec/phase0"

	"github.com/lidofinance/tee-signer/gateway/internal/policy"
	"github.com/lidofinance/tee-signer/web3signer-api/eth2"
	"github.com/lidofinance/tee-signer/web3signer-api/signing"
)

// largeParseServer is a Server with one key whose large bodies wait at most wait.
func largeParseServer(t *testing.T, logs io.Writer, wait time.Duration) (*Server, *httptest.Server, string) {
	t.Helper()
	pol, err := policy.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	h, err := eth2.NewHasher("mainnet")
	if err != nil {
		t.Fatal(err)
	}
	pk := phase0.BLSPubKey{1}
	signer := &countingSigner{keys: map[phase0.BLSPubKey]bool{pk: true}, started: make(chan struct{}, 100)}
	s := New(signer, pol, signing.Chain{Hasher: h, SlotsPerEpoch: 32}, slog.New(slog.NewTextHandler(logs, nil)), 0)
	s.parseWait = wait
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)

	return s, srv, fmt.Sprintf("%#x", pk[:])
}

// largeAttestation signs, and its body is over largeBodyBytes.
func largeAttestation() string {
	return strings.Replace(attestationBody(100), "{", `{"other":"`+strings.Repeat("0", largeBodyBytes)+`",`, 1)
}

// With every turn taken, a large body waits and then gets 503. A small one
// signs at once. A large one signs when a turn comes free while it waits.
func TestLargeBodiesWait(t *testing.T) {
	s, srv, key := largeParseServer(t, io.Discard, 50*time.Millisecond)
	for range maxLargeParses {
		s.largeParses <- struct{}{}
	}
	if code, _, out := post(t, srv, key, "", attestationBody(100)); code != http.StatusOK {
		t.Fatalf("a small body: %d %s", code, out)
	}
	if code, _, out := post(t, srv, key, "", largeAttestation()); code != http.StatusServiceUnavailable {
		t.Fatalf("a large body with no turn free: %d %s", code, out)
	}

	s, srv, key = largeParseServer(t, io.Discard, time.Minute)
	for range maxLargeParses {
		s.largeParses <- struct{}{}
	}
	time.AfterFunc(50*time.Millisecond, func() { <-s.largeParses })
	if code, _, out := post(t, srv, key, "", largeAttestation()); code != http.StatusOK {
		t.Fatalf("a large body that got a turn: %d %s", code, out)
	}
}

// Every large body gives its turn back, also after a 400.
func TestLargeBodiesGiveTheirTurnBack(t *testing.T) {
	s, srv, key := largeParseServer(t, io.Discard, time.Minute)
	var wg sync.WaitGroup
	for i := range 4 * maxLargeParses {
		body, want := largeAttestation(), http.StatusOK
		if i%2 == 1 {
			body, want = body[:len(body)-1], http.StatusBadRequest
		}
		wg.Go(func() {
			if code, _, out := post(t, srv, key, "", body); code != want {
				t.Errorf("request %d: %d %s, want %d", i, code, out, want)
			}
		})
	}
	wg.Wait()
	if n := len(s.largeParses); n != 0 {
		t.Errorf("%d turns still taken", n)
	}
}

// The identifier comes from the URL. A long one is cut in the log.
func TestLongIdentifierInLog(t *testing.T) {
	var logs lockedBuffer
	_, srv, _ := largeParseServer(t, &logs, time.Minute)
	if code, _, _ := post(t, srv, strings.Repeat("a", 10_000), "", attestationBody(100)); code != http.StatusNotFound {
		t.Fatalf("got %d", code)
	}
	lines := logs.lines("unknown public key")
	if len(lines) != 1 || len(lines[0]) > 1000 {
		t.Fatalf("%d lines: %.200s", len(lines), lines)
	}
}
