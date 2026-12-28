package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lidofinance/tee-signer/governance/importorder"
	cloud "github.com/lidofinance/tee-signer/signer-protocol"
)

// attestArgs are the arguments of attest-proof for the cluster, writing
// out, with the orders folder and split file of the cluster unless extra
// names its own.
func attestArgs(pc *proofCluster, ch, out string, extra ...string) []string {
	args := []string{"attest-proof", "-cluster", pc.cluster, "-challenge", ch, "-out", out}
	has := func(flag string) bool {
		for _, a := range extra {
			if a == flag {
				return true
			}
		}
		return false
	}
	if !has("-orders") && !has("-no-orders") {
		args = append(args, "-orders", pc.orders)
	}
	if !has("-split") && !has("-no-split") {
		args = append(args, "-split", pc.split)
	}
	for _, a := range extra {
		if a != "-no-orders" && a != "-no-split" {
			args = append(args, a)
		}
	}
	return args
}

// verifyArgs are the arguments of proof-verify for a proof of the cluster.
func verifyArgs(t *testing.T, pc *proofCluster, ch, proof string) []string {
	t.Helper()
	list := writeFile(t, pc.path("published.txt"), "## ci-test, prod images\nallowed_image_measurements = azure 0x"+strings.Repeat("aa", 32)+"\n")
	return []string{"proof-verify", "-challenge", ch, "-proof", proof, "-measurements", list, "-chain", "ci-test",
		"-keys", pc.keysFile, "-layout", pc.layoutFile, "-fee-recipient", fee1, "-withdrawal-address", wcAddr, "-allow-dev"}
}

// refused runs attest-proof, wants it to refuse, and checks that it wrote
// no file.
func refused(t *testing.T, pc *proofCluster, ch string, extra ...string) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "proof.json")
	text := failTool(t, attestArgs(pc, ch, out, extra...)...)
	if _, err := os.Stat(out); err == nil {
		t.Fatalf("a proof file was written:\n%s", text)
	}
	return text
}

// written runs attest-proof, wants a proof, and checks that proof-verify
// passes it: what attest-proof writes must verify, as far as the files go.
func written(t *testing.T, pc *proofCluster, ch string, extra ...string) (text string, p proofFile) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "proof.json")
	text = mustTool(t, attestArgs(pc, ch, out, extra...)...)
	wantIn(t, mustTool(t, verifyArgs(t, pc, ch, out)...), "RESULT: OK")
	return text, readProof(t, out)
}

func newChallenge(t *testing.T, pc *proofCluster) string {
	t.Helper()
	ch := pc.path("challenge.json")
	mustTool(t, "proof-challenge", "-out", ch)
	return ch
}

// attest-proof runs the verifier's file checks on the proof before it
// writes it, so an honest operator learns of a proof that must fail from
// its own terminal, with the signer and the part named.
func TestAttestProofChecksItsProof(t *testing.T) {
	t.Run("a good proof", func(t *testing.T) {
		pc := newProofCluster(t)
		text, p := written(t, pc, newChallenge(t, pc))
		wantIn(t, text, "checked: the orders, the locked history and the commitments of 3 signers fit what the signers attest")
		if len(p.Orders) != 6 || len(p.Commitments) != 3 {
			t.Fatalf("%d orders, %d commitment lists", len(p.Orders), len(p.Commitments))
		}
	})
	// rv-qens.1: an order for a signer's setup that names a key the
	// signer does not hold is left out with a note.
	t.Run("an order with a key the signer does not hold", func(t *testing.T) {
		pc := newProofCluster(t)
		stale := signedOrder(t, mustRead(t, pc.path("setups/s1.setup")), 1, []cloud.Pubkey{pc.pks[0], testPubkey(99)}, pc.keys, 0, 1)
		if err := os.WriteFile(filepath.Join(pc.orders, "s1-stale.signed"), stale, 0o644); err != nil {
			t.Fatal(err)
		}
		text, p := written(t, pc, newChallenge(t, pc))
		wantIn(t, text, "s1-stale.signed: names 1 key that signer s1 does not hold, left out")
		if len(p.Orders) != 6 {
			t.Fatalf("%d orders in the proof", len(p.Orders))
		}
	})
	// rv-qens.2: a copy of an order with too few signatures, next to the
	// complete one.
	t.Run("a half-signed copy of an order", func(t *testing.T) {
		pc := newProofCluster(t)
		// The copy has the complete order's own body, with one signature
		// less. An order signed again would get a not_after of its own
		// second, and then it is another order, not a copy.
		complete, err := importorder.Decode(mustRead(t, filepath.Join(pc.orders, "s1-0.signed")))
		if err != nil {
			t.Fatal(err)
		}
		complete.Approvals = complete.Approvals[:1]
		half, err := complete.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pc.orders, "s1-0.partial"), half, 0o644); err != nil {
			t.Fatal(err)
		}
		text, p := written(t, pc, newChallenge(t, pc))
		wantIn(t, text, "s1-0.partial: its approver signatures do not verify, and s1-0.signed is a complete copy, left out")
		if len(p.Orders) != 6 {
			t.Fatalf("%d orders in the proof", len(p.Orders))
		}
		// Without a complete copy the order stays, and the check refuses.
		if err := os.Remove(filepath.Join(pc.orders, "s1-0.signed")); err != nil {
			t.Fatal(err)
		}
		wantIn(t, refused(t, pc, newChallengeAt(t, pc, "ch2.json")), "signer s1: orders:", "approvals_needed is 2")
	})
	// rv-qens.3: one of a signer's two orders is not in the folder.
	t.Run("an order is missing", func(t *testing.T) {
		pc := newProofCluster(t)
		if err := os.Remove(filepath.Join(pc.orders, "s1-1.signed")); err != nil {
			t.Fatal(err)
		}
		wantIn(t, refused(t, pc, newChallenge(t, pc)), "no proof written", "signer s1: order keys: 1 of the 3 keys the signer holds are named by no order", "-orders")
	})
	// rv-qens.4: a symbolic link is not read, and is named.
	t.Run("a symbolic link in the orders folder", func(t *testing.T) {
		pc := newProofCluster(t)
		real := pc.path("elsewhere-s2-1.signed")
		if err := os.Rename(filepath.Join(pc.orders, "s2-1.signed"), real); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(real, filepath.Join(pc.orders, "s2-1.signed")); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(pc.orders, "old"), 0o755); err != nil {
			t.Fatal(err)
		}
		text := refused(t, pc, newChallenge(t, pc))
		wantIn(t, text, "s2-1.signed: skipped, not a regular file (a symbolic link is not followed)", "signer s2: order keys: 1 of the 3 keys")
		if strings.Contains(text, "old:") {
			t.Errorf("a folder is named:\n%s", text)
		}
	})
	// A second copy of an order is named too.
	t.Run("a second copy of an order", func(t *testing.T) {
		pc := newProofCluster(t)
		copyFile(t, filepath.Join(pc.orders, "s3-0.signed"), filepath.Join(pc.orders, "s3-0-copy.signed"))
		text, p := written(t, pc, newChallenge(t, pc))
		wantIn(t, text, "s3-0.signed: a second copy of s3-0-copy.signed, left out")
		if len(p.Orders) != 6 {
			t.Fatalf("%d orders", len(p.Orders))
		}
	})
	// rv-qens.7: a threshold signer's keys need their commitments.
	t.Run("no split file for split keys", func(t *testing.T) {
		pc := newProofCluster(t)
		wantIn(t, refused(t, pc, newChallenge(t, pc), "-no-split"), "no proof written", "no commitments", "signer s1", "3 keys", "-split")
	})
	// rv-qens.5: off AWS a gap in the locked history is no failure by
	// itself, but orders signed before an approver rotation need the body
	// that the gap hides.
	t.Run("a history gap that hides the approvers of an order", func(t *testing.T) {
		pc := newProofCluster(t)
		mustTool(t, "pin", "-cluster", pc.cluster)
		_, rot := pc.update(t, "rot", "locked", lockedText(pc.keys[1:4], 2, 0, fee1), "0s", 0, 1, 2, 3)
		mustTool(t, "push", "-cluster", pc.cluster, rot)
		_, v2 := pc.update(t, "v2", "locked", lockedText(pc.keys[1:4], 3, 0, fee1), "0s", 1, 2, 3)
		mustTool(t, "push", "-cluster", pc.cluster, v2)
		// With both signed updates the proof is written and verifies.
		written(t, pc, newChallenge(t, pc))
		ents, err := os.ReadDir(pc.path("updates"))
		if err != nil {
			t.Fatal(err)
		}
		removed := 0
		for _, e := range ents {
			if f := filepath.Join(pc.path("updates"), e.Name()); bytes.Equal(mustRead(t, f), mustRead(t, rot)) {
				removed++
				os.Remove(f)
			}
		}
		if removed != 1 {
			t.Fatalf("removed %d files of the rotation update", removed)
		}
		text := refused(t, pc, newChallengeAt(t, pc, "ch2.json"))
		wantIn(t, text, "signer s1: orders:", "does not verify", "locked update of version 1")
		if strings.Contains(text, "proof-verify will warn") {
			t.Errorf("the output still forecasts a warning only:\n%s", text)
		}
	})
}

func newChallengeAt(t *testing.T, pc *proofCluster, name string) string {
	t.Helper()
	ch := pc.path(name)
	mustTool(t, "proof-challenge", "-out", ch)
	return ch
}

// rv-qens.13, rv-qens.11: the setups come from cluster.json, and an orders
// folder without orders is fine for signers without keys.
func TestAttestProofSetupsFromTheCluster(t *testing.T) {
	pc := newProofCluster(t)
	ch := newChallenge(t, pc)
	wantIn(t, failTool(t, "attest-proof", "-cluster", pc.cluster, "-challenge", ch, "-setups", pc.path("setups"), "-out", pc.path("x.json")),
		"flag provided but not defined: -setups")
	_, p := written(t, pc, ch)
	if len(p.Setups) != 3 {
		t.Fatalf("%d setups in the proof", len(p.Setups))
	}

	empty := noKeys(t, newFakeCluster(t))
	dir := empty.path("no-orders")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "readme.txt"), "nothing yet\n")
	out := empty.path("proof.json")
	text := mustTool(t, "attest-proof", "-cluster", empty.cluster, "-challenge", newChallenge(t, empty), "-orders", dir, "-out", out)
	wantIn(t, text, "readme.txt: skipped, not an import order", "added 0 orders, 3 setups")
}

// rv-qens.12, rv-qens.19: split files are compared only on the keys the
// signers hold, and two files of one name are told apart by their paths.
func TestAttestProofSplitFiles(t *testing.T) {
	pc, other := newProofCluster(t), newProofCluster(t)
	ch := newChallenge(t, pc)
	// Two files that disagree on a key of another cluster: no matter.
	again := dealProofKey(t, 2, 3)
	again.comm[0] = other.pks[0]
	a := writeJSONFile(t, pc.path("a/split.json"), map[string]any{"t": 2, "n": 3, "shares": map[string]int{"s1": 1, "s2": 2, "s3": 3},
		"validators": []map[string]any{{"pubkey": other.pks[0], "commitments": again.comm}}})
	b := pc.path("b/split.json")
	copyFile(t, other.split, b)
	text, p := written(t, pc, ch, "-split", pc.split, "-split", a, "-split", b)
	if len(p.Commitments) != 3 {
		t.Fatalf("%d commitment lists", len(p.Commitments))
	}
	// Three files named split.json: the notes say which.
	wantIn(t, text, a+": 1 key that no signer of cluster.json holds, left out", b+": 3 keys that no signer of cluster.json holds, left out")

	// A conflict on a held key names both paths.
	mine := dealProofKey(t, 2, 3)
	mine.comm[0] = pc.pks[1]
	c := writeJSONFile(t, pc.path("c/split.json"), map[string]any{"t": 2, "n": 3, "shares": map[string]int{"s1": 1, "s2": 2, "s3": 3},
		"validators": []map[string]any{{"pubkey": pc.pks[1], "commitments": mine.comm}}})
	wantIn(t, refused(t, pc, newChallengeAt(t, pc, "ch2.json"), "-split", pc.split, "-split", c), pc.split+" and "+c+" give different commitments for key "+pc.pks[1].String())
}
