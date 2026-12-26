package main

import (
	"bytes"
	"testing"

	"github.com/lidofinance/tee-signer/governance/importorder"
	"github.com/lidofinance/tee-signer/governance/setupwire"
	cloud "github.com/lidofinance/tee-signer/signer-protocol"
)

// A dv_share signer lists share keys, an order names validators. The
// orders that go into its proof are the ones whose every validator has
// commitments in a split file that give a share key the signer holds, at
// the order's share index. An order of the folder for the same setup that
// names other validators stays out, also when the numbers of keys match.
func TestUsableOrdersDVShare(t *testing.T) {
	pc := newProofCluster(t)
	c, err := loadCluster(pc.cluster, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Signer 3 alone, in dv_share mode, with its share of each key.
	m := c.members[2]
	m.setup.SigningMode = setupwire.SigningModeDVShare
	s := provedSigner{m: m}
	for _, d := range pc.dealt {
		s.keys = append(s.keys, cloud.ValidatorKey{Pubkey: d.shares[2], SharePubkey: d.shares[2]})
	}
	// Three keys the signer has no share of, in a split file of their own.
	var others []proofKey
	var validators []map[string]any
	for range 3 {
		k := dealProofKey(t, 2, 3)
		others = append(others, k)
		validators = append(validators, map[string]any{"pubkey": k.pk, "commitments": k.comm})
	}
	otherSplit := writeJSONFile(t, pc.path("other-split.json"), map[string]any{"t": 2, "n": 3, "shares": map[string]int{"s1": 1, "s2": 2, "s3": 3}, "validators": validators})

	order := func(name string, idx uint8, keys []proofKey, edit func(*importorder.Body)) orderFile {
		o := &importorder.Order{Body: importorder.Body{ClusterID: m.setup.ClusterID, ChainHash: m.setup.Chain.Hash(), Target: m.setupHash, T: 2, N: 3, ShareIndex: idx}}
		for _, k := range keys {
			o.Body.Validators = append(o.Body.Validators, importorder.Entry{Pubkey: k.pk, CommitmentsHash: importorder.CommitmentsHash(k.comm)})
		}
		if edit != nil {
			edit(&o.Body)
		}
		// The file's bytes are not read here; the name stands in.
		return orderFile{name, []byte(name), o}
	}
	held := order("held.signed", 3, pc.dealt, nil)
	orders := []orderFile{
		held,
		order("unused.signed", 3, others, nil),
		order("mixed.signed", 3, []proofKey{pc.dealt[0], others[0]}, nil),
		order("other-index.signed", 2, pc.dealt, nil),
		order("other-hash.signed", 3, pc.dealt[:1], func(b *importorder.Body) { b.Validators[0].CommitmentsHash[0] ^= 1 }),
	}
	splits := func(paths ...string) []splitKey {
		keys, err := readSplitKeys(paths)
		if err != nil {
			t.Fatal(err)
		}
		return keys
	}

	var out bytes.Buffer
	keep := usableOrders(&out, orders, []provedSigner{s}, nil, splits(pc.split, otherSplit))
	if len(keep) != 1 || !bytes.Equal(keep[0], held.raw) {
		t.Fatalf("%d orders kept, want the one of the held shares\n%s", len(keep), out.String())
	}
	wantIn(t, out.String(), "unused.signed: names 3 validators", "mixed.signed: names 1 validator", "other-index.signed: names 3 validators", "other-hash.signed: names 1 validator", "left out")

	// The same number of keys as the signer holds, and only the held keys'
	// split file: the unused order still stays out.
	out.Reset()
	if keep := usableOrders(&out, orders[1:2], []provedSigner{s}, nil, splits(pc.split)); len(keep) != 0 {
		t.Fatalf("an order for validators the signer has no share of is kept\n%s", out.String())
	}
	wantIn(t, out.String(), "unused.signed: names 3 validators")
	// Without a split file no order can be matched to a share.
	if keep := usableOrders(&bytes.Buffer{}, orders[:1], []provedSigner{s}, nil, nil); len(keep) != 0 {
		t.Fatal("an order is kept without the commitments of its validators")
	}
}

// attest-proof tells the operator what the README's list says of an AWS
// signer's documents, and stays silent for the other platforms.
func TestAttestProofDisclosureNote(t *testing.T) {
	if note := disclosureNote([]proofSigner{{Platform: "azure"}, {Platform: "gcp"}, {Platform: "dev"}}); note != "" {
		t.Errorf("a note without an AWS signer: %s", note)
	}
	note := disclosureNote([]proofSigner{{Platform: "azure"}, {Platform: "nitro"}})
	wantIn(t, note, "PCR3", "AWS account ID")
	readme := string(mustRead(t, "../../README.md"))
	wantIn(t, readme, "It also carries PCR3", "Its audience (`aud`) is the setup's `attest_audience`", "an AWS account and instance")
}
