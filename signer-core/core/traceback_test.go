//go:build unix

package core_test

import (
	"encoding/hex"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/lidofinance/tee-signer/signer-core/core"
	"github.com/lidofinance/tee-signer/signer-core/software"
)

// tracebackSecretEnv holds the secret, in hex, of the child process of
// TestTracebackHidesSecret.
const tracebackSecretEnv = "CORE_TRACEBACK_SECRET"

// tracebackFuncs are the functions that take a secret, as a traceback
// names them; the child process calls each of them.
var tracebackFuncs = []string{"core.PubkeyOf", "core.(*Signer).AddValidator", "software.SplitWithCommitments"}

// tracebackFrame matches a frame of one of tracebackFuncs, and captures
// its name and the arguments the traceback prints.
var tracebackFrame = regexp.MustCompile(`(` + quoteAll(tracebackFuncs) + `)\((.*)\)\s*$`)

func quoteAll(names []string) string {
	q := make([]string, len(names))
	for i, n := range names {
		q[i] = regexp.QuoteMeta(n)
	}
	return strings.Join(q, "|")
}

// A dump of all goroutines (SIGQUIT, or a fatal runtime error) prints up
// to ten argument words of every frame, array elements included. The
// functions that take a secret take it by pointer, so the dump shows an
// address there and no byte of the secret. A child process calls each of
// them in a loop on its own goroutine and quits on SIGQUIT; the test reads
// the dump on its stderr.
func TestTracebackHidesSecret(t *testing.T) {
	if os.Getenv(tracebackSecretEnv) != "" {
		tracebackChild()
		return
	}
	sk, err := software.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	seen, leaks := map[string]int{}, map[string]string{}
	for run := 0; run < 5; run++ {
		cmd := exec.Command(os.Args[0], "-test.run=^TestTracebackHidesSecret$")
		cmd.Env = append(os.Environ(), tracebackSecretEnv+"="+hex.EncodeToString(sk[:]), "GOTRACEBACK=all")
		out, _ := cmd.CombinedOutput()
		if !strings.Contains(string(out), "SIGQUIT") {
			t.Fatalf("the child did not quit on SIGQUIT:\n%s", out)
		}
		for _, l := range strings.Split(string(out), "\n") {
			m := tracebackFrame.FindStringSubmatch(l)
			if m == nil {
				continue
			}
			if seen[m[1]]++; seen[m[1]] == 1 {
				t.Logf("first frame of %s: %s", m[1], strings.TrimSpace(l))
			}
			if off := secretRun(m[2], &sk); off >= 0 && leaks[m[1]] == "" {
				leaks[m[1]] = strings.TrimSpace(l)
				t.Errorf("the dump shows the secret from byte %d in a frame of %s: %s", off, m[1], leaks[m[1]])
			}
		}
	}
	for _, f := range tracebackFuncs {
		if seen[f] == 0 {
			t.Errorf("no dump had a frame of %s, so the test checked nothing for it (frames seen: %v)", f, seen)
		}
	}
}

// tracebackChild calls each function that takes a secret in a loop, on
// its own goroutine, and sends itself SIGQUIT.
func tracebackChild() {
	b, err := hex.DecodeString(os.Getenv(tracebackSecretEnv))
	if err != nil || len(b) != 32 {
		os.Exit(5)
	}
	go func() {
		sec := [32]byte(b)
		for {
			_, _ = core.PubkeyOf(&sec)
		}
	}()
	go func() {
		sec := [32]byte(b)
		pk, err := core.PubkeyOf(&sec)
		if err != nil {
			os.Exit(6)
		}
		hooks := software.NewMemHooks()
		hooks.Clock = clockAtEpoch(20)
		s, err := core.NewSigner(software.DevConfig(genesis, 12, 32), 16, 16, hooks)
		if err != nil {
			os.Exit(7)
		}
		for {
			_, _ = s.AddValidator(pk, &sec, 7, nil) // a duplicate after the first
		}
	}()
	go func() {
		sec := [32]byte(b)
		for {
			shares, _, _ := software.SplitWithCommitments(&sec, 2, 3)
			for i := range shares {
				clear(shares[i].Secret[:])
			}
		}
	}()
	time.Sleep(100 * time.Millisecond)
	_ = syscall.Kill(os.Getpid(), syscall.SIGQUIT)
	time.Sleep(10 * time.Second)
	os.Exit(3) // SIGQUIT did not end the process
}

// secretRun returns the offset in sk at which a run of four or more bytes
// printed in args starts, or -1. A traceback prints an array argument as
// {0x1, 0x2, ...}; a run is a sequence of such elements without a gap.
func secretRun(args string, sk *[32]byte) int {
	var run []byte
	check := func() int {
		defer func() { run = run[:0] }()
		if len(run) < 4 {
			return -1
		}
		for o := 0; o+len(run) <= len(sk); o++ {
			if string(sk[o:o+len(run)]) == string(run) {
				return o
			}
		}
		return -1
	}
	for _, f := range strings.FieldsFunc(args, func(r rune) bool { return r == ',' || r == '{' || r == '}' || r == ' ' }) {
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
