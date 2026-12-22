package main

import (
	"strings"
	"testing"

	"github.com/lidofinance/tee-signer/signer-core/threshold"
	cloud "github.com/lidofinance/tee-signer/signer-protocol"
)

// forgedCommitments are three commitments with commitment 0 = v whose value
// at share index 1 is s, made from public values only: v, s and a random
// point. It takes the polynomial g through (1, v), (2, s) and (3, random)
// and shifts it by one, f(x) = g(x + 1), so f(0) = v and f(1) = s.
func forgedCommitments(t *testing.T, v, s cloud.Pubkey) []cloud.Pubkey {
	t.Helper()
	g, err := commitmentsFromShares([]uint64{1, 2, 3}, []cloud.Pubkey{v, s, dealProofKey(t, 1, 1).pk})
	if err != nil {
		t.Fatal(err)
	}
	f1, err := threshold.FeldmanEval([]cloud.Pubkey{g[1], g[2]}, 2) // g1 + 2 g2
	if err != nil {
		t.Fatal(err)
	}
	c := []cloud.Pubkey{v, f1, g[2]}
	if got, err := threshold.FeldmanEval(c, 1); err != nil || got != s {
		t.Fatalf("the forged commitments give %s at index 1, want %s (%v)", got, s, err)
	}
	return c
}

// dvHolder is a dv_share signer that lists the share keys given, each
// under the share's own key.
func dvHolder(n int, cluster byte, shares ...cloud.Pubkey) provenSigner {
	s := provenSigner{n: n, cluster: [32]byte{cluster}, mode: modeDV}
	for _, k := range shares {
		s.keys = append(s.keys, cloud.ValidatorKey{Pubkey: k, SharePubkey: k})
	}
	return s
}

func statusLines(l checkLines, status string) (out []string) {
	for _, c := range l {
		if c.Status == status {
			out = append(out, c.Check+": "+c.Detail)
		}
	}
	return out
}

// rv-1e1y.1: the operator declared one 3-of-4 cluster and one dv_share
// 3-of-4 signer. Key a is in the threshold cluster. Keys b and c are listed
// too, and no signer holds any share of them. The dv_share signer holds two
// unrelated keys; the operator writes commitments that put them on b and c.
// The link from a share key to a validator is the operator's word, so b
// and c are shown, not proven.
func TestDVShareKeysAreShownNotProven(t *testing.T) {
	a, b, c := dealProofKey(t, 3, 4), dealProofKey(t, 3, 4), dealProofKey(t, 3, 4)
	x, y := dealProofKey(t, 1, 1).pk, dealProofKey(t, 1, 1).pk
	kc := newKeysCase("3-of-4\ndv_share 3-of-4", a)
	kc.facts.keys = []cloud.Pubkey{a.pk, b.pk, c.pk}
	for i := 1; i <= 4; i++ {
		kc.holder(i, 1, modeTh, i, a)
	}
	kc.signers = append(kc.signers, dvHolder(5, 2, x, y))
	kc.facts.commitments[b.pk] = forgedCommitments(t, b.pk, x)
	kc.facts.commitments[c.pk] = forgedCommitments(t, c.pk, y)
	res, l := kc.run()
	if len(res.Proven) != 1 || res.Proven[0] != a.pk.String() {
		t.Errorf("proven %v, want only %s", res.Proven, a.pk)
	}
	if len(res.Shown) != 2 || len(res.Unproven) != 0 {
		t.Errorf("shown %v, unproven %v; want b and c shown", res.Shown, res.Unproven)
	}
	wantLines(t, l) // shown is a warning, not a failure
	warns := strings.Join(statusLines(l, statusWarn), "\n")
	for _, want := range []string{"2 of the 3 keys", "shown, not proven", "operator", b.pk.String(), c.pk.String()} {
		if !strings.Contains(warns, want) {
			t.Errorf("no %q in the WARN lines:\n%s", want, warns)
		}
	}
	// No line says more than is proven.
	for _, ok := range statusLines(l, statusOK) {
		if strings.Contains(ok, "all 3 keys") || strings.Contains(ok, "all keys") {
			t.Errorf("an OK line says all keys are proven: %s", ok)
		}
		if strings.HasPrefix(ok, "keys:") && !strings.Contains(ok, "1 of the 3 keys") {
			t.Errorf("the keys OK line does not give the proven count: %s", ok)
		}
	}
}

// rv-1e1y.1, second case: a key split 5 of 7 passes as dv_share 3-of-4
// held by an unrelated key. With only dv_share clusters no key is proven.
func TestDVShareOnlyProvesNoKey(t *testing.T) {
	b := dealProofKey(t, 5, 7)
	x := dealProofKey(t, 1, 1).pk
	kc := newKeysCase("dv_share 3-of-4", b)
	kc.signers = append(kc.signers, dvHolder(1, 2, x))
	kc.facts.commitments[b.pk] = forgedCommitments(t, b.pk, x)
	res, l := kc.run()
	if len(res.Proven) != 0 || len(res.Shown) != 1 {
		t.Fatalf("proven %v, shown %v", res.Proven, res.Shown)
	}
	wantLines(t, l)
	if ok := statusLines(l, statusOK); len(ok) != 0 {
		t.Errorf("OK lines for a proof that proves no key: %v", ok)
	}
	// The cluster's threshold is the commitments' too: said, not confirmed.
	info := strings.Join(statusLines(l, statusInfo), "\n")
	if !strings.Contains(info, "cluster 1 (dv_share 3-of-4)") || !strings.Contains(info, "not proven") {
		t.Errorf("the layout line of the dv_share cluster:\n%s", info)
	}
	// An honest dv_share signer gets the same answer: shown.
	a := dealProofKey(t, 5, 7)
	kc = newKeysCase("dv_share 5-of-7", a)
	kc.holder(1, 1, modeDV, 3, a)
	res, l = kc.run()
	wantLines(t, l)
	if len(res.Proven) != 0 || len(res.Shown) != 1 || res.Shown[0] != a.pk.String() {
		t.Fatalf("honest dv_share: proven %v, shown %v", res.Proven, res.Shown)
	}
}

// Threshold and dv_share clusters in one proof: a dv_share claim neither
// weakens a key a threshold cluster proves nor lifts one it fails.
func TestDVShareNextToThreshold(t *testing.T) {
	a, b, d := dealProofKey(t, 3, 4), dealProofKey(t, 3, 4), dealProofKey(t, 3, 4)
	x, y := dealProofKey(t, 1, 1).pk, dealProofKey(t, 1, 1).pk
	build := func(indices ...int) *keysCase {
		kc := newKeysCase("3-of-4\ndv_share 3-of-4", a, b, d)
		for n, i := range indices {
			kc.holder(n+1, 1, modeTh, i, a, b)
		}
		return kc
	}

	// The threshold cluster proves a and b. The dv_share signer shows d
	// (an honest share, index 2) and nothing else.
	kc := build(1, 2, 3, 4)
	kc.signers = append(kc.signers, dvHolder(9, 2, d.shares[1]))
	res, l := kc.run()
	wantLines(t, l)
	if len(res.Proven) != 2 || len(res.Shown) != 1 || res.Shown[0] != d.pk.String() || len(res.Unproven) != 0 {
		t.Fatalf("proven %v, shown %v, unproven %v", res.Proven, res.Shown, res.Unproven)
	}
	if ok := strings.Join(statusLines(l, statusOK), "\n"); !strings.Contains(ok, "2 of the 3 keys") {
		t.Errorf("OK lines:\n%s", ok)
	}

	// The same proof without the dv_share signer's claim is the threshold
	// result alone: the claim changed nothing for a and b.
	alone := newKeysCase("3-of-4", a, b)
	for n := 1; n <= 4; n++ {
		alone.holder(n, 1, modeTh, n, a, b)
	}
	resAlone, lAlone := alone.run()
	wantLines(t, lAlone)
	if len(resAlone.Proven) != 2 || len(resAlone.Shown) != 0 || !strings.Contains(strings.Join(statusLines(lAlone, statusOK), "\n"), "all 2 keys of the key list are held as declared") {
		t.Fatalf("threshold alone: %+v\n%v", resAlone, lAlone)
	}

	// A dv_share claim on a key the threshold cluster proves: still
	// proven, once, with a line that names the claim.
	kc = build(1, 2, 3, 4)
	kc.facts.keys = []cloud.Pubkey{a.pk, b.pk}
	delete(kc.facts.commitments, d.pk)
	claim := forgedCommitments(t, a.pk, x)
	kc.signers = append(kc.signers, dvHolder(9, 2, x))
	// The proof can hold one commitment list per key: the forged one
	// replaces the real one, so the threshold cluster's shares no longer
	// fit, and the key fails. It is not shown instead.
	kc.facts.commitments[a.pk] = claim
	res, l = kc.run()
	if len(res.Proven) != 1 || res.Proven[0] != b.pk.String() || len(res.Shown) != 0 || len(res.Unproven) != 1 {
		t.Fatalf("forged commitments for a proven key: proven %v, shown %v, unproven %v\n%v", res.Proven, res.Shown, res.Unproven, l)
	}
	wantLines(t, l, "1 of the 2 keys of the key list are not proven: "+a.pk.String())

	// The honest share of a held by a dv_share signer as well (the real
	// commitments): a stays proven by its threshold cluster.
	kc = build(1, 2, 3, 4)
	kc.facts.keys = []cloud.Pubkey{a.pk, b.pk}
	kc.signers = append(kc.signers, dvHolder(9, 2, a.shares[0]))
	res, l = kc.run()
	wantLines(t, l)
	if len(res.Proven) != 2 || len(res.Shown) != 0 {
		t.Fatalf("a dv_share claim on a proven key: proven %v, shown %v", res.Proven, res.Shown)
	}
	if info := strings.Join(statusLines(l, statusInfo), "\n"); !strings.Contains(info, "also") || !strings.Contains(info, "cluster 2") {
		t.Errorf("no line names the dv_share claim on a proven key:\n%s", info)
	}

	// The threshold cluster lacks share index 4 of a and b; a dv_share
	// signer shows that very share. The keys fail: not proven, not shown.
	kc = build(1, 2, 3)
	kc.facts.keys = []cloud.Pubkey{a.pk, b.pk}
	kc.signers = append(kc.signers, dvHolder(9, 2, a.shares[3], b.shares[3]))
	res, l = kc.run()
	wantLines(t, l, "share index 4 is shown by no signer that passed", "2 of the 2 keys of the key list are not proven")
	if len(res.Proven) != 0 || len(res.Shown) != 0 || len(res.Unproven) != 2 {
		t.Fatalf("a dv_share share for a failed key: proven %v, shown %v, unproven %v", res.Proven, res.Shown, res.Unproven)
	}

	// A listed key in no cluster stays a failure next to shown keys, and a
	// warning with -allow-unproven.
	kc = build(1, 2, 3, 4)
	kc.facts.keys = append(kc.facts.keys, y)
	kc.signers = append(kc.signers, dvHolder(9, 2, d.shares[1]))
	res, l = kc.run()
	wantLines(t, l, "1 of the 4 keys of the key list are not proven: "+y.String())
	if len(res.Shown) != 1 || len(res.Unproven) != 1 {
		t.Fatalf("shown %v, unproven %v", res.Shown, res.Unproven)
	}
	kc.facts.allowUnproven = true
	_, l = kc.run()
	wantLines(t, l)
	if w := statusLines(l, statusWarn); len(w) != 2 {
		t.Fatalf("want a warning for the shown key and one for the missing key: %v", w)
	}
}

// A share key that fits the commitments of two validators is no evidence
// for either, on every run.
func TestDVShareAmbiguousShareKey(t *testing.T) {
	a, b := dealProofKey(t, 3, 4), dealProofKey(t, 3, 4)
	x := dealProofKey(t, 1, 1).pk
	for range 8 {
		kc := newKeysCase("dv_share 3-of-4", a, b)
		kc.facts.commitments[a.pk] = forgedCommitments(t, a.pk, x)
		kc.facts.commitments[b.pk] = forgedCommitments(t, b.pk, x)
		kc.signers = append(kc.signers, dvHolder(1, 1, x))
		res, l := kc.run()
		wantLines(t, l, "fits the commitments of more than one validator", "2 of the 2 keys of the key list are not proven")
		if len(res.Shown) != 0 || len(res.Proven) != 0 {
			t.Fatalf("shown %v, proven %v", res.Shown, res.Proven)
		}
	}
}

// rv-d11u.1: a cluster_id with a dv_share signer and threshold signers is
// a layout failure, and the keys its threshold signers list are listed
// keys whatever the order of the signers in the proof: missing or failed,
// never "shown", and a key another cluster proves is then held twice.
func TestMixedClusterListsItsThresholdKeys(t *testing.T) {
	a, k := dealProofKey(t, 3, 4), dealProofKey(t, 3, 4)
	for _, dvFirst := range []bool{true, false} {
		kc := newKeysCase("3-of-4\n3-of-4\ndv_share 3-of-4", a, k)
		for n := 1; n <= 4; n++ {
			kc.holder(n, 1, modeTh, n, a)
		}
		// cluster_id 2: one dv_share signer and four threshold signers
		// that list k and a.
		dv := dvHolder(5, 2, dealProofKey(t, 1, 1).pk)
		if dvFirst {
			kc.signers = append(kc.signers, dv)
		}
		for n := 1; n <= 4; n++ {
			kc.holder(n+5, 2, modeTh, n, k, a)
		}
		if !dvFirst {
			kc.signers = append(kc.signers, dv)
		}
		// A dv_share cluster of its own shows a share of k.
		kc.signers = append(kc.signers, dvHolder(10, 3, k.shares[0]))
		res, l := kc.run()
		wantLines(t, l, "more than one signing_mode",
			"key "+a.pk.String()+" is held in cluster 1 and cluster 2",
			"2 of the 2 keys of the key list are not proven")
		if len(res.Shown) != 0 || len(res.Proven) != 0 || len(res.Unproven) != 2 {
			t.Errorf("dv_share signer first %v: proven %v, shown %v, unproven %v", dvFirst, res.Proven, res.Shown, res.Unproven)
		}
	}
}
