//go:build unix

package core_test

import (
	"bytes"
	"encoding/hex"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/lidofinance/tee-signer/signer-core/core"
	"github.com/lidofinance/tee-signer/signer-core/software"
	"github.com/lidofinance/tee-signer/signer-protocol"
)

// tracebackSecretEnv holds the secret, in hex, of the child process of
// TestTracebackHidesSecret.
const tracebackSecretEnv = "CORE_TRACEBACK_SECRET"

// tracebackWorker calls one function that takes a secret in a loop, in the
// child process. name is how a traceback names the function.
type tracebackWorker struct {
	name string
	run  func(sec *[32]byte)
}

// tracebackWorkers run on a goroutine each in the child process.
// traceback_dvt_test.go adds AddValidatorGroup.
//
// The AddValidator frame cannot show the secret even by value: a frame
// prints at most ten argument words, and the receiver and the 48-byte
// pubkey come first. Its worker stays for the other frames of the call,
// which the test reads like every frame.
var tracebackWorkers = []tracebackWorker{
	{"core.PubkeyOf", func(sec *[32]byte) {
		for {
			_, _ = core.PubkeyOf(sec)
		}
	}},
	{"core.(*Signer).AddValidator", func(sec *[32]byte) {
		s, pk := tracebackSigner(sec)
		for {
			_, _ = s.AddValidator(pk, sec, 7, nil) // a duplicate after the first
		}
	}},
	{"software.Split", func(sec *[32]byte) {
		for {
			shares, _ := software.Split(sec, 2, 3)
			for i := range shares {
				clear(shares[i].Secret[:])
			}
		}
	}},
	{"software.SplitWithCommitments", func(sec *[32]byte) {
		for {
			shares, _, _ := software.SplitWithCommitments(sec, 2, 3)
			for i := range shares {
				clear(shares[i].Secret[:])
			}
		}
	}},
}

// tracebackSigner is a signer for the child process, and the public key
// of sec.
func tracebackSigner(sec *[32]byte) (*core.Signer, backend.Pubkey) {
	pk, err := core.PubkeyOf(sec)
	if err != nil {
		os.Exit(6)
	}
	hooks := software.NewMemHooks()
	hooks.Clock = clockAtEpoch(20)
	s, err := core.NewSigner(software.DevConfig(genesis, 12, 32), 16, 16, hooks)
	if err != nil {
		os.Exit(7)
	}
	return s, pk
}

// A dump of all goroutines (SIGQUIT, or a fatal runtime error) prints up
// to ten argument words of every frame, array elements included. The
// functions that take a secret take it by pointer, so no frame shows its
// bytes. A child process runs tracebackWorkers and quits on SIGQUIT; the
// test reads every line of the dump on its stderr for four bytes in a row
// of the secret, and checks that each worker's function was in a dump.
func TestTracebackHidesSecret(t *testing.T) {
	if os.Getenv(tracebackSecretEnv) != "" {
		tracebackChild()
		return
	}
	sk, err := software.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	leaks := 0
	for run := 0; run < 5; run++ {
		cmd := exec.Command(os.Args[0], "-test.run=^TestTracebackHidesSecret$")
		cmd.Env = append(os.Environ(), tracebackSecretEnv+"="+hex.EncodeToString(sk[:]), "GOTRACEBACK=all")
		out, _ := cmd.CombinedOutput()
		if !strings.Contains(string(out), "SIGQUIT") {
			t.Fatalf("the child did not quit on SIGQUIT:\n%s", out)
		}
		for _, l := range strings.Split(string(out), "\n") {
			for _, w := range tracebackWorkers {
				if strings.Contains(l, w.name+"(") {
					if seen[w.name]++; seen[w.name] == 1 {
						t.Logf("first frame of %s: %s", w.name, strings.TrimSpace(l))
					}
				}
			}
			if off := secretRun(l, &sk); off >= 0 {
				if leaks++; leaks <= 5 {
					t.Errorf("the dump shows the secret from byte %d: %s", off, strings.TrimSpace(l))
				}
			}
		}
	}
	for _, w := range tracebackWorkers {
		if seen[w.name] == 0 {
			t.Errorf("no dump had a frame of %s, so the test checked nothing for it (frames seen: %v)", w.name, seen)
		}
	}
}

// tracebackChild runs each of tracebackWorkers on its own goroutine, with
// its own copy of the secret, and sends itself SIGQUIT.
func tracebackChild() {
	b, err := hex.DecodeString(os.Getenv(tracebackSecretEnv))
	if err != nil || len(b) != 32 {
		os.Exit(5)
	}
	for _, w := range tracebackWorkers {
		sec := [32]byte(b)
		go w.run(&sec)
	}
	time.Sleep(100 * time.Millisecond)
	_ = syscall.Kill(os.Getpid(), syscall.SIGQUIT)
	time.Sleep(10 * time.Second)
	os.Exit(3) // SIGQUIT did not end the process
}

// secretRun returns the offset in sk of four bytes of sk that line prints
// in a row, or -1. A traceback prints an array argument as {0x1, 0x2, ...}
// and a byte-sized scalar as 0x1; a run is a sequence of such values, with
// any braces between them, and any four in a row of it count.
func secretRun(line string, sk *[32]byte) int {
	var run []byte
	check := func() int {
		defer func() { run = run[:0] }()
		for i := 0; i+4 <= len(run); i++ {
			if off := bytes.Index(sk[:], run[i:i+4]); off >= 0 {
				return off
			}
		}
		return -1
	}
	for _, f := range strings.FieldsFunc(line, func(r rune) bool { return strings.ContainsRune(",{}() \t", r) }) {
		v, err := strconv.ParseUint(strings.TrimSuffix(f, "?"), 0, 64)
		if err == nil && v <= 0xff {
			run = append(run, byte(v))
			continue
		}
		if off := check(); off >= 0 {
			return off
		}
	}
	return check()
}

func TestSecretRun(t *testing.T) {
	var sk [32]byte
	for i := range sk {
		sk[i] = byte(0xa0 + i)
	}
	for _, c := range []struct {
		line string
		want int
	}{
		{"core.PubkeyOf({0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, ...})", 0},
		{"core.PubkeyOf(0xc000012345)", -1},
		{"f(0x1, {0xa0, 0xa1, 0xa2, 0xa3, ...})", 0},
		{"f({0xaa, 0xbb}, {0xa5, 0xa6, 0xa7, 0xa8, ...})", 5},
		{"f({0x1, 0x2}, 0x3, {0xb0, 0xb1, 0xb2, 0xb3})", 16},
		{"f(0xa0?, 0xa1?, 0xa2?, 0xa3?)", 0},
		{"f({0xa0, 0xa1, 0xa2}, 0xc000012345, 0xa3)", -1},
		{"f({0xa0, 0xa1, 0xa2, ...}, ...)", -1},
		{"f({0xa3, 0xa2, 0xa1, 0xa0})", -1},
		{"goroutine 7 [running]:", -1},
	} {
		if got := secretRun(c.line, &sk); got != c.want {
			t.Errorf("secretRun(%q) = %d, want %d", c.line, got, c.want)
		}
	}
}
