package main

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

// listFile is a proof file whose list name holds n copies of entry.
func listFile(t *testing.T, name, entry string, n int) string {
	t.Helper()
	text := `{"version":1,"challenge":{"version":1,"nonce":"","created":"2026-01-01T00:00:00Z","expires":"2026-01-02T00:00:00Z"},"signers":[],` +
		fmt.Sprintf("%q:[%s]}", name, strings.TrimSuffix(strings.Repeat(entry+",", n), ","))
	if name == "signers" {
		text = strings.Replace(text, `"signers":[],`, "", 1)
	}
	return writeFile(t, filepath.Join(t.TempDir(), "proof.json"), text)
}

// A proof file is refused before it is decoded when one of its lists has
// more entries than a proof can need: the file's size alone does not bound
// the memory its entries take.
func TestProofFileListLimits(t *testing.T) {
	entries := map[string]string{"signers": "{}", "orders": `""`, "setups": `""`, "updates": `""`, "commitments": "[]"}
	if len(entries) != len(proofListLimits) {
		t.Fatalf("the test knows %d lists, the tool %d", len(entries), len(proofListLimits))
	}
	for name, entry := range entries {
		limit := proofListLimits[name]
		var p proofFile
		if err := readProofJSON(listFile(t, name, entry, limit), &p); err != nil {
			t.Errorf("%s with %d entries: %v", name, limit, err)
		}
		p = proofFile{}
		err := readProofJSON(listFile(t, name, entry, limit+1), &p)
		if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("more than %d %s", limit, name)) {
			t.Errorf("%s with %d entries: %v", name, limit+1, err)
		}
		if len(p.Signers)+len(p.Orders)+len(p.Setups)+len(p.Updates)+len(p.Commitments) != 0 {
			t.Errorf("%s: the refused file was decoded", name)
		}
	}
	// A list under a name that only the decoder's case folding takes for
	// a field, and a second copy of a list, get no way around the count.
	for _, name := range []string{"Signers", "SIGNERS", "\u017figners"} {
		if err := readProofJSON(listFile(t, name, "{}", 3), &proofFile{}); err == nil {
			t.Errorf("a list named %q is read", name)
		}
	}
	twice := writeFile(t, filepath.Join(t.TempDir(), "proof.json"), `{"signers":[],"signers":[`+strings.Repeat("{},", proofListLimits["signers"])+`{}]}`)
	if err := readProofJSON(twice, &proofFile{}); err == nil || !strings.Contains(err.Error(), "signers") {
		t.Errorf("a second signers list over the limit: %v", err)
	}
	// The points of all commitment lists together.
	inner := "[" + strings.TrimSuffix(strings.Repeat(`"",`, 1024), ",") + "]"
	err := readProofJSON(listFile(t, "commitments", inner, maxProofPoints/1024+1), &proofFile{})
	if err == nil || !strings.Contains(err.Error(), "commitments") {
		t.Errorf("commitment lists with more than %d points: %v", maxProofPoints, err)
	}
	// A text that is no JSON object is left to the decoder.
	for _, text := range []string{"[1,2]", `[{"signers":[]}]`, "7", `{"signers":[{}`, ""} {
		if err := readProofJSON(writeFile(t, filepath.Join(t.TempDir(), "proof.json"), text), &proofFile{}); err == nil {
			t.Errorf("%q is read as a proof file", text)
		}
	}
	// The command refuses such a file with one line.
	pc := newProofCluster(t)
	newProofEnv(t, pc)
	out := failTool(t, "proof-verify", "-challenge", pc.path("challenge.json"), "-proof", listFile(t, "signers", "{}", proofListLimits["signers"]+1),
		"-measurements", writeFile(t, pc.path("published.txt"), "## ci-test, prod images\nallowed_image_measurements = azure 0x"+testAzureIm+"\n"),
		"-chain", "ci-test", "-keys", pc.keysFile, "-layout", pc.layoutFile)
	if !strings.Contains(out, "more than") || strings.Contains(out, "RESULT") {
		t.Fatalf("%s", out)
	}
}

func checkCount(lines []checkLine, check string) (n int) {
	for _, c := range lines {
		if c.Check == check {
			n++
		}
	}
	return n
}

// Entries that fail in the same way give a few lines and a count, not one
// line each.
func TestProofVerifyBoundsRepeatedLines(t *testing.T) {
	e := newProofEnv(t, newProofCluster(t))
	p := e.proof(t)
	for range 500 {
		p.Orders = append(p.Orders, []byte("no order"))
		p.Setups = append(p.Setups, []byte("no setup"))
		p.Updates = append(p.Updates, []byte("no update"))
		p.Commitments = append(p.Commitments, nil)
	}
	r := check(e, p, e.options(t))
	for _, c := range []string{"orders", "setups", "updates", "keys"} {
		if n := checkCount(r.Checks, c); r.OK || n == 0 || n > maxSameLines+4 {
			t.Errorf("%d %q lines for 500 bad entries, ok=%v", n, c, r.OK)
		}
	}
	wantIn(t, reportText(r), fmt.Sprintf("%d more orders of the file", 500-maxSameLines), "RESULT: FAIL")
}

// A runner the file shows again fails at that line: its orders and history
// are not checked once more for every copy.
func TestProofVerifyStopsAtARepeatedRunner(t *testing.T) {
	e := newProofEnv(t, newProofCluster(t))
	p := e.proof(t)
	for range 20 {
		p.Signers = append(p.Signers, p.Signers[0])
	}
	r := check(e, p, e.options(t))
	if r.OK || len(r.Signers) != 23 {
		t.Fatalf("ok=%v, %d signers", r.OK, len(r.Signers))
	}
	for _, s := range r.Signers[3:] {
		if checkCount(s.Checks, "runner") != 1 || checkCount(s.Checks, "orders") != 0 || checkCount(s.Checks, "locked config") != 0 {
			t.Fatalf("%s: %+v", s.Name, s.Checks)
		}
	}
	if checkCount(r.Signers[0].Checks, "orders") != 1 {
		t.Fatalf("signer 1 lost its orders line: %+v", r.Signers[0].Checks)
	}
}

// The command's time limit holds for the checks too, not only for its
// requests.
func TestProofVerifyStopsAtTheTimeLimit(t *testing.T) {
	e := newProofEnv(t, newProofCluster(t))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := verifyProof(ctx, &e.ch, e.proof(t), e.options(t))
	if l := line(t, r, "", "signers"); r.OK || l.Status != statusFail || !strings.Contains(l.Detail, "time limit") || len(r.Signers) != 0 {
		t.Fatalf("ok=%v, %d signers, %s %s", r.OK, len(r.Signers), l.Status, l.Detail)
	}
}
