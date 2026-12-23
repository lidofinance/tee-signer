package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lidofinance/tee-signer/attestation-verify/proofdoc"
	"github.com/lidofinance/tee-signer/governance/setupwire"
	cloud "github.com/lidofinance/tee-signer/signer-protocol"
)

// rv-qens.18: the walk over the signed updates of the updates folder.
func TestChainBodies(t *testing.T) {
	pc := newProofCluster(t)
	e := newProofEnv(t, pc)
	noop := func(*setupwire.Locked) {}
	bodies, hashes := e.lockedChain(t, noop, noop, noop)
	stray, _ := e.lockedChain(t, noop) // a version 1 that no signer took
	c, err := loadCluster(pc.cluster, nil)
	if err != nil {
		t.Fatal(err)
	}
	up := c.updates
	signed := func(name string, body []byte) {
		t.Helper()
		b, err := setupwire.DecodeUpdateBody(body)
		if err != nil {
			t.Fatal(err)
		}
		enc, err := (&setupwire.Update{Body: *b, Approvals: []setupwire.Approval{{Position: 0}}}).Encode()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(up, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(up, name), enc, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	at := func(platform string, v uint64, h [32]byte, pending cloud.PendingUpdate) []provedSigner {
		var out []provedSigner
		for _, m := range c.members {
			out = append(out, provedSigner{m: m, platform: platform, state: cloud.SetupState{Locked: cloud.ConfigGroup{Version: v, Hash: h, Pending: pending}}})
		}
		return out
	}
	run := func(s []provedSigner) (int, string, string) {
		t.Helper()
		var out bytes.Buffer
		got, _, missing, err := chainBodies(&out, c, s)
		if err != nil {
			t.Fatal(err)
		}
		return len(got), strings.Join(missing, "\n"), out.String()
	}
	os.RemoveAll(up)
	signed("v2.signed", bodies[1])
	signed("v3.signed", bodies[2])
	signed("stray.signed", stray[0])

	// A gap: version 1 is not there. A failure on AWS, a note elsewhere.
	n, missing, notes := run(at(proofdoc.Nitro, 3, hashes[2], cloud.PendingUpdate{}))
	if n != 2 || strings.Count(missing, "no signed update for the locked version before 2") != 3 || !strings.Contains(missing, "AWS") {
		t.Errorf("AWS gap: %d bodies, missing %q", n, missing)
	}
	wantIn(t, notes, "stray.signed: not on the locked chain of a signer, left out")
	n, missing, notes = run(at(proofdoc.GCP, 3, hashes[2], cloud.PendingUpdate{}))
	if n != 2 || missing != "" || !strings.Contains(notes, "no signed update for the locked version before 2") || !strings.Contains(notes, "a warning in proof-verify's image history") {
		t.Errorf("GCP gap: %d bodies, missing %q, notes %q", n, missing, notes)
	}
	// The whole chain, walked past the newest body.
	signed("v1.signed", bodies[0])
	if n, missing, _ = run(at(proofdoc.Nitro, 3, hashes[2], cloud.PendingUpdate{})); n != 3 || missing != "" {
		t.Errorf("full chain: %d bodies, missing %q", n, missing)
	}
	// The version in force is not there.
	if _, missing, _ = run(at(proofdoc.GCP, 3, [32]byte{9}, cloud.PendingUpdate{})); strings.Count(missing, "runs locked version 3") != 3 {
		t.Errorf("version in force missing: %q", missing)
	}
	// A pending update: its body goes in.
	pending := cloud.PendingUpdate{Version: 3, Hash: hashes[2], EffectiveAt: 1}
	if n, missing, _ = run(at(proofdoc.Nitro, 2, hashes[1], pending)); n != 3 || missing != "" {
		t.Errorf("pending with its body: %d bodies, missing %q", n, missing)
	}
	// Without its body: a note off prod, a failure on a prod chain.
	os.Remove(filepath.Join(up, "v3.signed"))
	if n, missing, notes = run(at(proofdoc.Nitro, 2, hashes[1], pending)); n != 2 || missing != "" || !strings.Contains(notes, "pending locked version 3; proof-verify will warn") {
		t.Errorf("pending without its body, test chain: %d bodies, missing %q, notes %q", n, missing, notes)
	}
	for _, m := range c.members {
		m.setup.Chain.GenesisForkVersion = cloud.Version{} // mainnet's
	}
	if !c.members[0].setup.Chain.Prod() {
		t.Fatal("the setup is not on a prod chain")
	}
	if _, missing, _ = run(at(proofdoc.Nitro, 2, hashes[1], pending)); strings.Count(missing, "pending locked update, version 3") != 3 || !strings.Contains(missing, "prod chain") {
		t.Errorf("pending without its body, prod chain: missing %q", missing)
	}
}

// rv-qens.18: an open update and an update of another cluster are named
// and left out.
func TestChainBodiesLeavesOutOtherUpdates(t *testing.T) {
	pc, other := newProofCluster(t), newProofCluster(t)
	pushFees(t, pc)
	otherSigned := pushFees(t, other)
	_, open := pc.update(t, "forks", "open", openText(5000), "0s", 0, 1)
	mustTool(t, "push", "-cluster", pc.cluster, open)
	copyFile(t, otherSigned, pc.path("updates/other-fees.signed"))
	text, p := written2(t, pc)
	wantIn(t, text, "an open update, which the proof does not carry, left out", "other-fees.signed: an update of another cluster, left out", "1 updates")
	if len(p.Updates) != 1 {
		t.Fatalf("%d updates", len(p.Updates))
	}
}

// written2 is written for a cluster whose proof fails the fee recipient
// rule of the tests (two fee recipients after pushFees): it only writes.
func written2(t *testing.T, pc *proofCluster) (string, proofFile) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "proof.json")
	text := mustTool(t, attestArgs(pc, newChallenge(t, pc), out)...)
	return text, readProof(t, out)
}

// rv-qens.18: the commitments of a dv_share signer's keys are found by
// the share key, a value of the commitments.
func TestHeldCommitmentsDVShare(t *testing.T) {
	pc, other := newProofCluster(t), newProofCluster(t)
	c, err := loadCluster(pc.cluster, nil)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := readSplitKeys([]string{pc.split, other.split})
	if err != nil {
		t.Fatal(err)
	}
	// Signer 3 alone, in dv_share mode: it lists its share of each key
	// under the share's own key.
	m := c.members[2]
	m.setup.SigningMode = setupwire.SigningModeDVShare
	s := provedSigner{m: m}
	for _, d := range pc.dealt {
		s.keys = append(s.keys, cloud.ValidatorKey{Pubkey: d.shares[2], SharePubkey: d.shares[2]})
	}
	var out bytes.Buffer
	held, err := heldCommitments(&out, keys, []provedSigner{s})
	if err != nil || len(held) != 3 {
		t.Fatalf("%d commitment lists, %v", len(held), err)
	}
	for i, h := range held {
		if h[0] != pc.pks[i] {
			t.Errorf("commitments %d are of %s", i, h[0])
		}
	}
	wantIn(t, out.String(), "3 keys that no signer of cluster.json holds, left out")
	// A threshold signer with the same list holds none of them: its
	// listed keys are share keys, no validator's.
	m.setup.SigningMode = setupwire.SigningModeThreshold
	if held, _ := heldCommitments(&bytes.Buffer{}, keys, []provedSigner{s}); len(held) != 0 {
		t.Errorf("%d commitment lists for share keys listed as validator keys", len(held))
	}
}
