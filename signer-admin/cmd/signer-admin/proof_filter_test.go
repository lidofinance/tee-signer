package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lidofinance/tee-signer/governance/importorder"
	"github.com/lidofinance/tee-signer/governance/setuppublic"
	"github.com/lidofinance/tee-signer/governance/setupwire"
)

// copyFile copies src to dst, making dst's folder.
func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, mustRead(t, src), 0o644); err != nil {
		t.Fatal(err)
	}
}

// copyDir copies the regular files of src into dst, each under prefix and
// its own name.
func copyDir(t *testing.T, src, dst, prefix string) {
	t.Helper()
	ents, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if e.Type().IsRegular() {
			copyFile(t, filepath.Join(src, e.Name()), filepath.Join(dst, prefix+e.Name()))
		}
	}
}

// pushFees gives the cluster a locked update (two fee recipients), pushed
// to its runners, and returns the signed file.
func pushFees(t *testing.T, pc *proofCluster) string {
	t.Helper()
	mustTool(t, "pin", "-cluster", pc.cluster)
	_, signed := pc.update(t, "fees", "locked", lockedText(pc.keys[:3], 2, 0, fee1, fee2), "0s", 0, 2)
	wantIn(t, mustTool(t, "push", "-cluster", pc.cluster, signed), "locked v1")
	return signed
}

// The folders an operator points attest-proof at can hold the files of
// its other clusters. Only what belongs to the signers of cluster.json
// goes into the proof: their setups, the orders for them, the update
// bodies of their locked config, the commitments of keys they hold. Each
// file left out is named with the reason.
func TestAttestProofTakesOnlyItsClustersFiles(t *testing.T) {
	pc, other := newProofCluster(t), newProofCluster(t)
	pushFees(t, pc)
	otherSigned := pushFees(t, other)

	orders := pc.path("mix/orders")
	copyDir(t, pc.orders, orders, "")
	copyDir(t, other.orders, orders, "other-")
	copyFile(t, otherSigned, pc.path("updates/other-fees.signed"))
	writeFile(t, pc.path("updates/broken.signed"), "not an update\n")
	otherSplit := pc.path("other-split.json")
	copyFile(t, other.split, otherSplit)

	ch, out := pc.path("challenge.json"), pc.path("proof.json")
	mustTool(t, "proof-challenge", "-out", ch)
	text := mustTool(t, "attest-proof", "-cluster", pc.cluster, "-challenge", ch, "-orders", orders,
		"-split", pc.split, "-split", otherSplit, "-out", out)
	wantIn(t, text,
		"other-s2-0.signed: an order for no signer of cluster.json, left out",
		"notes.txt: skipped, not an import order",
		"other-fees.signed: an update of another cluster, left out",
		"broken.signed: skipped, not a signed update",
		"other-split.json: 3 keys that no signer of cluster.json holds, left out",
		"added 6 orders, 3 setups, 1 updates, commitments of 3 keys")
	// A note names a file, never what is in it.
	for _, n := range names {
		if strings.Contains(text, other.hashes[n]) || strings.Contains(text, other.hashes[n][:8]) {
			t.Errorf("the output names a setup hash of the other cluster")
		}
	}

	p := readProof(t, out)
	mine := map[string]bool{}
	for _, h := range pc.hashes {
		mine[h] = true
	}
	if len(p.Setups) != 3 || len(p.Orders) != 6 || len(p.Updates) != 1 || len(p.Commitments) != 3 {
		t.Fatalf("%d setups, %d orders, %d updates, %d commitment lists", len(p.Setups), len(p.Orders), len(p.Updates), len(p.Commitments))
	}
	var cluster [32]byte
	for _, raw := range p.Setups {
		s, err := setuppublic.Decode(raw)
		if err != nil {
			t.Fatal(err)
		}
		h, _ := s.Hash()
		if !mine[fullHex(h)] {
			t.Errorf("the proof holds a setup of another cluster")
		}
		cluster = s.ClusterID
	}
	for _, raw := range p.Orders {
		o, err := importorder.Decode(raw)
		if err != nil {
			t.Fatal(err)
		}
		if !mine[fullHex(o.Body.Target)] {
			t.Errorf("the proof holds an order for another cluster's signer")
		}
	}
	for _, raw := range p.Updates {
		b, err := setupwire.DecodeUpdateBody(raw)
		if err != nil || b.ClusterID != cluster {
			t.Errorf("the proof holds an update of another cluster (%v)", err)
		}
	}
	for _, c := range p.Commitments {
		found := false
		for _, pk := range pc.pks {
			found = found || c[0] == pk
		}
		if !found {
			t.Errorf("the proof holds commitments of a key no signer holds: %s", c[0])
		}
	}
	// The proof still passes: nothing it needs was left out.
	list := writeFile(t, pc.path("published.txt"), "## ci-test, prod images\nallowed_image_measurements = azure 0x"+strings.Repeat("aa", 32)+"\n")
	rep := failTool(t, "proof-verify", "-challenge", ch, "-proof", out, "-measurements", list, "-chain", "ci-test",
		"-keys", pc.keysFile, "-layout", pc.layoutFile, "-fee-recipient", fee1, "-withdrawal-address", wcAddr, "-allow-dev")
	wantIn(t, rep, "OK    locked config: version 1", "OK    keys: all 3 keys", "(3 checks failed)") // the two fee recipients
}

// attest-proof writes no file that proof-verify must fail for a missing
// part, and says what is missing.
func TestAttestProofRefusesAnIncompleteProof(t *testing.T) {
	pc := newProofCluster(t)
	ch := pc.path("challenge.json")
	mustTool(t, "proof-challenge", "-out", ch)
	n := 0
	run := func(t *testing.T, args ...string) string {
		t.Helper()
		n++
		out := pc.path("proof-" + string(rune('a'+n)) + ".json")
		text := failTool(t, append([]string{"attest-proof", "-cluster", pc.cluster, "-challenge", ch, "-out", out}, args...)...)
		if _, err := os.Stat(out); err == nil {
			t.Fatalf("a proof file was written:\n%s", text)
		}
		return text
	}
	orders := pc.orders

	t.Run("no -orders for signers that hold keys", func(t *testing.T) {
		wantIn(t, run(t, "-split", pc.split), "signer s1: orders: no import order for this signer's setup", "signer s3: orders:", "no -orders folder was given")
	})
	t.Run("no order for one signer", func(t *testing.T) {
		part := pc.path("part/orders")
		for _, f := range []string{"s1-0.signed", "s1-1.signed", "s2-0.signed", "s2-1.signed"} {
			copyFile(t, filepath.Join(orders, f), filepath.Join(part, f))
		}
		wantIn(t, run(t, "-orders", part, "-split", pc.split), "signer s3: orders: no import order for this signer's setup in the proof (check the folder of -orders)")
	})
	t.Run("two split files that disagree", func(t *testing.T) {
		// The same keys, dealt again: other commitments.
		again := dealProofKey(t, 2, 3)
		again.comm[0] = pc.pks[0]
		split2 := writeJSONFile(t, pc.path("split-2.json"), map[string]any{"t": 2, "n": 3, "shares": map[string]int{"s1": 1, "s2": 2, "s3": 3},
			"validators": []map[string]any{{"pubkey": pc.pks[0], "commitments": again.comm}}})
		text := run(t, "-orders", orders, "-split", pc.split, "-split", split2)
		wantIn(t, text, pc.pks[0].String(), "split.json", "split-2.json", "different commitments")
	})
	t.Run("the same split file twice is fine", func(t *testing.T) {
		copy2 := pc.path("split-copy.json")
		copyFile(t, pc.split, copy2)
		out := pc.path("proof-twice.json")
		wantIn(t, mustTool(t, "attest-proof", "-cluster", pc.cluster, "-challenge", ch, "-out", out, "-orders", orders, "-split", pc.split, "-split", copy2),
			"commitments of 3 keys")
	})
	t.Run("the body of the locked update in force is missing", func(t *testing.T) {
		pushFees(t, pc)
		// push keeps a copy in the updates folder; without it the values
		// in force cannot be shown.
		ents, err := os.ReadDir(pc.path("updates"))
		if err != nil || len(ents) == 0 {
			t.Fatalf("updates folder: %v", err)
		}
		for _, e := range ents {
			os.Remove(filepath.Join(pc.path("updates"), e.Name()))
		}
		wantIn(t, run(t, "-orders", orders, "-split", pc.split), "locked version 1", "no signed update", "updates")
	})
}
