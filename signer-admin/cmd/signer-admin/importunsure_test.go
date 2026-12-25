package main

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/lidofinance/tee-signer/signer-admin/fakerunner"
	"github.com/lidofinance/tee-signer/signer-core/core"
	"github.com/lidofinance/tee-signer/signer-core/software"
)

// sharesFile writes n fresh whole keys as a shares file and returns its
// path and the keys.
func sharesFile(t *testing.T, fc *fakeCluster, n int) (string, []string) {
	t.Helper()
	var (
		lines []byte
		keys  []string
	)
	for i := range n {
		sk, err := software.NewSecret()
		if err != nil {
			t.Fatal(err)
		}
		pk, err := core.PubkeyOf(sk)
		if err != nil {
			t.Fatal(err)
		}
		lines = fmt.Appendf(lines, "%s %d 0x%x\n", pk, i+1, sk)
		keys = append(keys, pk.String())
	}
	p := fc.path("shares.txt")
	if err := os.WriteFile(p, lines, 0o600); err != nil {
		t.Fatal(err)
	}
	return p, keys
}

const unsureRuleText = "Keep the shares file"

// A batch whose answer does not say whether the runner stored it is
// reported as maybe imported, with each of its keys and the rule for them.
// A batch the runner refused before it wrote anything stays not imported.
func TestImportBatchUnclearResult(t *testing.T) {
	const (
		noAnswer = "may be imported: no answer from the runner ("
		open     = "may be imported: the runner's answer leaves open whether it stored the shares ("
		before   = "was not written: the runner's store holds a record of one of its keys from an earlier request, not loaded ("
	)
	for _, tc := range []struct {
		name  string
		fault fakerunner.ImportFault
		held  bool   // the fake runner loaded the keys
		later bool   // it loads them at its restart
		why   string // of the maybe imported line; "": a plain refusal
	}{
		{"no answer", fakerunner.ImportDrop, true, false, noAnswer},
		{"an answer that does not decode", fakerunner.ImportGarbage, true, false, noAnswer},
		{"store error", fakerunner.ImportStoreError, false, false, open},
		{"stored, not loaded", fakerunner.ImportStoredNotLoaded, false, true, open},
		{"records of an earlier request stored, not loaded", fakerunner.ImportStoredAlready, false, false, before},
		{"refused", fakerunner.ImportRefuse, false, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fc := newFakeCluster(t)
			r := fc.runners["s1"]
			r.ServeBatch()
			r.FaultImport(1, tc.fault)
			mustTool(t, "pin", "-cluster", fc.cluster)
			file, keys := sharesFile(t, fc, 5)
			out := failTool(t, "import", "-cluster", fc.cluster, "-signer", "s1", "-shares", file)
			if tc.why == "" {
				wantIn(t, out, "refused, it and the 0 shares after it are not imported", "validator already loaded", "imported 0 shares, skipped 0 already held, in ")
				if strings.Contains(out, "maybe") || strings.Contains(out, "may be") {
					t.Fatalf("a plain refusal is reported as unclear:\n%s", out)
				}
				return
			}
			if strings.Contains(out, "not imported") || strings.Contains(out, "no clear answer") {
				t.Fatalf("an unclear result is reported as not imported, or a runner answer as none:\n%s", out)
			}
			wantIn(t, out, "batch 1 of 1 (5 shares, from "+keys[0]+") "+tc.why, "imported 0 shares, skipped 0 already held, 5 maybe imported",
				"load these shares in no other signer", "-skip-loaded", unsureRuleText, "can still have a stored record",
				"The other signers of a threshold cluster still take their own shares")
			if tc.why == before {
				wantIn(t, out, "Sending them again changes nothing")
			}
			for _, k := range keys {
				wantIn(t, out, "s1 maybe imported "+k+"\n")
			}
			if got := len(r.Keys()); tc.held != (got == 5) {
				t.Fatalf("the runner holds %d keys", got)
			}
			if r.Restart(); !tc.held && !tc.later {
				return
			}
			// After the restart the runner lists the keys, and a second
			// run leaves them out.
			out = mustTool(t, "import", "-cluster", fc.cluster, "-signer", "s1", "-shares", file, "-skip-loaded")
			wantIn(t, out, "imported 0 shares, skipped 5 already held")
		})
	}
}

// One share per request, to a runner without the batch message. A request
// without a clear answer is maybe imported, and so is one the runner
// answers with the core's refusal of the load: it comes after the record
// is stored. A refusal from before the write stays refused, and the
// shares after an unclear one are still sent.
func TestImportOneByOneUnclearResult(t *testing.T) {
	const (
		noAnswer = ": no answer from the runner ("
		open     = ": the runner's answer leaves open whether it stored the share ("
	)
	for _, tc := range []struct {
		name  string
		fault fakerunner.ImportFault
		why   string // of the maybe imported line; "": a plain refusal
	}{
		{"no answer", fakerunner.ImportDrop, noAnswer},
		{"an answer that does not decode", fakerunner.ImportGarbage, noAnswer},
		{"store error", fakerunner.ImportStoreError, open},
		{"stored, not loaded", fakerunner.ImportStoredNotLoaded, open},
		{"refused", fakerunner.ImportRefuse, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fc := newFakeCluster(t)
			r := fc.runners["s1"]
			r.FaultImport(2, tc.fault)
			mustTool(t, "pin", "-cluster", fc.cluster)
			file, keys := sharesFile(t, fc, 3)
			out := failTool(t, "import", "-cluster", fc.cluster, "-signer", "s1", "-shares", file)
			wantIn(t, out, "s1 imported "+keys[0], "s1 imported "+keys[2])
			if tc.why == "" {
				wantIn(t, out, "s1 "+keys[1]+" refused: ", "imported 2 shares, skipped 0 already held, in ")
				if strings.Contains(out, "maybe") {
					t.Fatalf("a plain refusal is reported as unclear:\n%s", out)
				}
				return
			}
			wantIn(t, out, "s1 maybe imported "+keys[1]+tc.why, "imported 2 shares, skipped 0 already held, 1 maybe imported",
				"load this share in no other signer", unsureRuleText)
			if strings.Contains(out, keys[1]+" refused") || strings.Contains(out, "no clear answer") {
				t.Fatalf("an unclear result is reported as refused, or a runner answer as none:\n%s", out)
			}
		})
	}
}
