package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/lidofinance/tee-signer/governance/setupwire"
	"github.com/lidofinance/tee-signer/signer-core/core"
	"github.com/lidofinance/tee-signer/signer-core/software"
	"github.com/lidofinance/tee-signer/signer-core/threshold"
	cloud "github.com/lidofinance/tee-signer/signer-protocol"
)

// proofKey is a validator key split t of n: its commitments and the share
// key of each index, shares[0] for index 1.
type proofKey struct {
	pk     cloud.Pubkey
	comm   []cloud.Pubkey
	shares []cloud.Pubkey
}

func dealProofKey(t testing.TB, tt, n int) proofKey {
	t.Helper()
	sk, err := software.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	pk, err := core.PubkeyOf(sk)
	if err != nil {
		t.Fatal(err)
	}
	_, comm, err := software.SplitWithCommitments(sk, tt, n)
	if err != nil {
		t.Fatal(err)
	}
	d := proofKey{pk: pk, comm: comm}
	for i := 1; i <= n; i++ {
		s, err := threshold.FeldmanEval(comm, uint64(i))
		if err != nil {
			t.Fatal(err)
		}
		d.shares = append(d.shares, s)
	}
	return d
}

// keysCase is the input of checkProofKeys for some dealt keys.
type keysCase struct {
	facts   keyFacts
	signers []provenSigner
}

// holder adds signer n of cluster with the share of each key at index.
func (c *keysCase) holder(n int, cluster byte, mode setupwire.SigningMode, index int, keys ...proofKey) {
	s := provenSigner{n: n, cluster: [32]byte{cluster}, mode: mode}
	for _, k := range keys {
		vk := cloud.ValidatorKey{Pubkey: k.pk, SharePubkey: k.shares[index-1]}
		if mode == setupwire.SigningModeDVShare {
			// A dv_share runner lists a share under the share's own key.
			vk.Pubkey = vk.SharePubkey
		}
		s.keys = append(s.keys, vk)
	}
	c.signers = append(c.signers, s)
}

func newKeysCase(layout string, keys ...proofKey) *keysCase {
	c := &keysCase{facts: keyFacts{commitments: map[cloud.Pubkey][]cloud.Pubkey{}}}
	var err error
	if c.facts.layout, err = parseProofLayout(layout); err != nil {
		panic(err)
	}
	for _, k := range keys {
		c.facts.keys = append(c.facts.keys, k.pk)
		c.facts.commitments[k.pk] = k.comm
	}
	return c
}

func (c *keysCase) run() (*keysResult, checkLines) {
	var l checkLines
	return checkProofKeys(c.signers, &c.facts, &l), l
}

// wantLines checks that l fails exactly when one of fails is given, and
// that each text of fails is in a FAIL line.
func wantLines(t *testing.T, l checkLines, fails ...string) {
	t.Helper()
	var text []string
	nfail := 0
	for _, c := range l {
		text = append(text, fmt.Sprintf("%s %s: %s", c.Status, c.Check, c.Detail))
		if c.Status == statusFail {
			nfail++
		}
	}
	all := strings.Join(text, "\n")
	if (nfail > 0) != (len(fails) > 0) {
		t.Fatalf("%d FAIL lines, want %d texts:\n%s", nfail, len(fails), all)
	}
	for _, f := range fails {
		found := false
		for _, c := range l {
			found = found || c.Status == statusFail && strings.Contains(c.Detail, f)
		}
		if !found {
			t.Fatalf("no FAIL line with %q in:\n%s", f, all)
		}
	}
}

const modeTh, modeSingle, modeDV = setupwire.SigningModeThreshold, setupwire.SigningModeSingle, setupwire.SigningModeDVShare

func TestCheckKeysThreshold(t *testing.T) {
	a, b := dealProofKey(t, 3, 4), dealProofKey(t, 3, 4)
	good := func() *keysCase {
		c := newKeysCase("3-of-4", a, b)
		// The proof lists the signers in another order than their indices.
		for n, idx := range []int{2, 4, 1, 3} {
			c.holder(n+1, 1, modeTh, idx, a, b)
		}
		return c
	}
	res, l := good().run()
	wantLines(t, l)
	if len(res.Proven) != 2 || len(res.Unproven) != 0 || len(res.Clusters) != 1 {
		t.Fatalf("result %+v", res)
	}
	cl := res.Clusters[0]
	if cl.Layout != "3-of-4" || cl.Keys != 2 || len(cl.Signers) != 4 || cl.Signers[0].Signer != "signer 1" || cl.Signers[0].ShareIndex != 2 {
		t.Fatalf("cluster %+v", cl)
	}

	// rv-hhse.1, rv-hhse.2: a signer left out. n is the declared one, so
	// its share index is missing whatever the orders in the proof say.
	c := good()
	c.signers = c.signers[:3] // indices 2, 4, 1
	_, l = c.run()
	wantLines(t, l, "share index 3", "2 keys")

	// The same signer set declared as the smaller cluster it shows: the
	// commitments say t = 3, and 3 of 3 is not what was declared.
	c = good()
	c.signers = c.signers[:3]
	c.facts.layout, _ = parseProofLayout("3-of-3")
	_, l = c.run()
	wantLines(t, l, "is not the value of its commitments at any share index 1 to 3", "share index 3 is shown by no signer")

	// rv-hhse.5: every signer is there, but each key is in three of them.
	c = newKeysCase("3-of-4", a, b)
	c.holder(1, 1, modeTh, 1, a, b)
	c.holder(2, 1, modeTh, 2, a)
	c.holder(3, 1, modeTh, 3, b)
	c.holder(4, 1, modeTh, 4, a, b)
	res, l = c.run()
	wantLines(t, l, "share index 3", "share index 2")
	if len(res.Proven) != 0 || len(res.Unproven) != 2 {
		t.Fatalf("proven %v, unproven %v", res.Proven, res.Unproven)
	}

	// One share index in two signers.
	c = good()
	c.signers[1].keys = c.signers[0].keys
	_, l = c.run()
	wantLines(t, l, "share index 2 is shown by signer 1 and signer 2", "share index 4")

	// A share key that is no value of the committed polynomial.
	c = good()
	c.signers[2].keys[0].SharePubkey = b.shares[0]
	_, l = c.run()
	wantLines(t, l, "is not the value of its commitments at any share index 1 to 4", "share index 1")

	// Commitments that are not the key's: another constant term.
	c = good()
	c.facts.commitments[a.pk] = b.comm
	_, l = c.run()
	wantLines(t, l, "commitment 0 is not the validator key")

	// A threshold raised on paper: a zero top coefficient (the identity).
	c = good()
	identity := cloud.Pubkey{0xc0}
	c.facts.commitments[a.pk] = append(append([]cloud.Pubkey(nil), a.comm...), identity)
	_, l = c.run()
	wantLines(t, l, "identity")

	// No commitments for a key that is split.
	c = good()
	delete(c.facts.commitments, b.pk)
	_, l = c.run()
	wantLines(t, l, "no commitments")

	// Keys of two thresholds in one cluster.
	low := dealProofKey(t, 2, 4)
	c = newKeysCase("3-of-4", a, low)
	for n := 1; n <= 4; n++ {
		c.holder(n, 1, modeTh, n, a, low)
	}
	_, l = c.run()
	wantLines(t, l, "2 of n", "3 of n")
}

func TestCheckKeysFacts(t *testing.T) {
	a, b, extra := dealProofKey(t, 3, 4), dealProofKey(t, 3, 4), dealProofKey(t, 3, 4)
	c := newKeysCase("cluster 3-of-4", a, b)
	for n := 1; n <= 4; n++ {
		c.holder(n, 1, modeTh, n, a, extra)
	}
	c.facts.commitments[extra.pk] = extra.comm

	// A key of the staking module that no signer shows.
	res, l := c.run()
	wantLines(t, l, "1 of the 2 keys", b.pk.String())
	if len(res.Unproven) != 1 || res.Unproven[0] != b.pk.String() || len(res.Proven) != 1 {
		t.Fatalf("proven %v, unproven %v", res.Proven, res.Unproven)
	}
	// For a migration: said, not failed.
	c.facts.allowUnproven = true
	res, l = c.run()
	wantLines(t, l)
	warned, info := false, false
	for _, x := range l {
		warned = warned || x.Status == statusWarn && strings.Contains(x.Detail, b.pk.String())
		// A key the signers hold that is not in the list.
		info = info || x.Status == statusInfo && strings.Contains(x.Detail, "1 key") && strings.Contains(x.Detail, "not in the key list")
	}
	if !warned || !info || len(res.Unlisted) != 1 || res.Unlisted[0] != extra.pk.String() {
		t.Fatalf("warned %v, info %v, unlisted %v:\n%+v", warned, info, res.Unlisted, l)
	}

	// A key held in two clusters.
	c = newKeysCase("3-of-4\n3-of-4", a)
	for n := 1; n <= 4; n++ {
		c.holder(n, 1, modeTh, n, a)
		c.holder(n+4, 2, modeTh, n, a)
	}
	_, l = c.run()
	wantLines(t, l, "is held in cluster 1 and cluster 2")

	// The layout: one declared cluster more, one less, another threshold.
	two := func(layout string) checkLines {
		c := newKeysCase(layout, a, b)
		for n := 1; n <= 4; n++ {
			c.holder(n, 1, modeTh, n, a)
			c.holder(n+4, 2, modeTh, n, b)
		}
		_, l := c.run()
		return l
	}
	wantLines(t, two("3-of-4\n3-of-4"))
	wantLines(t, two("3-of-4"), "cluster 2", "no declared cluster is left")
	wantLines(t, two("3-of-4\n3-of-4\n3-of-4"), "declared 3-of-4", "no cluster of the proof")
	wantLines(t, two("3-of-4\n4-of-5"), "declared 4-of-5")
	wantLines(t, two("3-of-4\nsingle"), "declared single")

	// On a prod chain a declared split needs 2t - n >= 2.
	k := dealProofKey(t, 2, 3)
	c = newKeysCase("2-of-3", k)
	for n := 1; n <= 3; n++ {
		c.holder(n, 1, modeTh, n, k)
	}
	wantLines(t, func() checkLines { _, l := c.run(); return l }())
	c.facts.thresholdRule = func(tt, n int) error {
		return setupwire.CheckThreshold(cloud.Version{}, cloud.Root{}, tt, n) // mainnet
	}
	_, l = c.run()
	wantLines(t, l, "2 of 3 on a prod chain")

	// Signers without keys are no cluster of the layout.
	c = newKeysCase("3-of-4", a)
	for n := 1; n <= 4; n++ {
		c.holder(n, 1, modeTh, n, a)
	}
	c.holder(5, 2, modeTh, 1)
	_, l = c.run()
	wantLines(t, l)

	// No signer passed at all.
	c = newKeysCase("3-of-4", a)
	_, l = c.run()
	wantLines(t, l, "declared 3-of-4", "1 of the 1 keys")
}

func TestCheckKeysSingleAndDVShare(t *testing.T) {
	// Single mode: the signer holds the whole key, and needs no commitments.
	w := dealProofKey(t, 1, 1)
	c := newKeysCase("single", w)
	delete(c.facts.commitments, w.pk)
	c.holder(1, 1, modeSingle, 1, w)
	res, l := c.run()
	wantLines(t, l)
	if len(res.Proven) != 1 || res.Clusters[0].Layout != "single" {
		t.Fatalf("%+v", res)
	}
	// Two single signers with one key are two clusters that hold it.
	c.holder(2, 2, modeSingle, 1, w)
	c.facts.layout, _ = parseProofLayout("single\nsingle")
	_, l = c.run()
	wantLines(t, l, "is held in cluster 1 and cluster 2")
	// A single-mode signer with a share of a split key.
	k := dealProofKey(t, 3, 4)
	c = newKeysCase("single", k)
	c.holder(1, 1, modeSingle, 2, k)
	_, l = c.run()
	wantLines(t, l, "single")

	// dv_share: the signer holds one share of each validator; the others
	// are with other operators. The key must be in the list and its share
	// shown; the other indices are not asked for.
	a, b := dealProofKey(t, 5, 7), dealProofKey(t, 5, 7)
	c = newKeysCase("dv_share 5-of-7", a, b)
	c.holder(1, 1, modeDV, 3, a, b)
	res, l = c.run()
	wantLines(t, l)
	said := false
	for _, x := range l {
		said = said || x.Status == statusInfo && strings.Contains(x.Detail, "other operators")
	}
	if !said || len(res.Proven) != 0 || len(res.Shown) != 2 || res.Clusters[0].Signers[0].ShareIndex != 3 || res.Clusters[0].Layout != "dv_share 5-of-7" {
		t.Fatalf("said %v, %+v\n%+v", said, res, l)
	}
	// A listed key whose share the signer does not show.
	c = newKeysCase("dv_share 5-of-7", a, b)
	c.holder(1, 1, modeDV, 3, a)
	_, l = c.run()
	wantLines(t, l, "1 of the 2 keys", b.pk.String())
	// A share key no commitments of the proof explain.
	c = newKeysCase("dv_share 5-of-7", a)
	c.holder(1, 1, modeDV, 3, a, b)
	delete(c.facts.commitments, b.pk)
	res, l = c.run()
	wantLines(t, l, "no commitments")
	// Two signers of one dv_share cluster with the same share.
	c = newKeysCase("dv_share 5-of-7", a)
	c.holder(1, 1, modeDV, 3, a)
	c.holder(2, 1, modeDV, 3, a)
	_, l = c.run()
	wantLines(t, l, "share index 3 is shown by signer 1 and signer 2")
}

func TestParseLayoutAndKeys(t *testing.T) {
	l, err := parseProofLayout("# what the operator declared\n\ncluster 3-of-4\n3-of-4  # the second\nsingle\ndv_share 5-of-7\nCluster 4 of 5\n")
	if err != nil || len(l) != 5 {
		t.Fatalf("%+v, %v", l, err)
	}
	want := []layoutEntry{{kindThreshold, 3, 4}, {kindThreshold, 3, 4}, {kindSingle, 1, 1}, {kindDVShare, 5, 7}, {kindThreshold, 4, 5}}
	for i, w := range want {
		if l[i] != w {
			t.Errorf("entry %d: %+v, want %+v", i, l[i], w)
		}
	}
	if l[0].String() != "3-of-4" || l[2].String() != "single" || l[3].String() != "dv_share 5-of-7" {
		t.Errorf("names %s, %s, %s", l[0], l[2], l[3])
	}
	for _, bad := range []string{"", "# nothing\n", "3-of-2", "0-of-3", "2-of-4", "1-of-1", "three-of-four", "cluster", "single 1-of-1", "3-of-4 extra", "dv_share", "300-of-400"} {
		if _, err := parseProofLayout(bad); err == nil {
			t.Errorf("layout %q accepted", bad)
		}
	}

	a, b := dealProofKey(t, 1, 1).pk, dealProofKey(t, 1, 1).pk
	keys, err := parseProofKeys("# from the staking module\n" + a.String() + "\n\n" + strings.ToUpper(b.String()[2:]) + "  \n")
	if err != nil || len(keys) != 2 || keys[0] != a || keys[1] != b {
		t.Fatalf("%v, %v", keys, err)
	}
	for _, bad := range []string{"", "0x1234\n", a.String() + "\n" + a.String() + "\n", a.String() + " " + b.String() + "\n", "0x" + strings.Repeat("zz", 48)} {
		if _, err := parseProofKeys(bad); err == nil {
			t.Errorf("keys %q accepted", bad)
		}
	}
}

// A failure that is about the key, not about one signer, counts the key
// once, however many signers hold a share of it.
func TestCheckKeysCountsAKeyOnce(t *testing.T) {
	good, bad := dealProofKey(t, 2, 3), dealProofKey(t, 2, 3)
	c := newKeysCase("2-of-3", good, bad)
	c.facts.commitments[bad.pk] = append(append([]cloud.Pubkey{}, bad.comm...), identityPoint)
	for i := 1; i <= 3; i++ {
		c.holder(i, 1, modeTh, i, good, bad)
	}
	_, l := c.run()
	wantLines(t, l, "the commitments of a key are refused", "1 of the 2 keys")
	for _, line := range l {
		if strings.Contains(line.Detail, "are refused") && !strings.Contains(line.Detail, ": 1 key, first ") {
			t.Fatalf("one refused key held by 3 signers, the line counts otherwise: %s", line.Detail)
		}
	}
}
