package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lidofinance/tee-signer/governance/importorder"
	"github.com/lidofinance/tee-signer/governance/setuppublic"
	"github.com/lidofinance/tee-signer/governance/setupwire"
	cloud "github.com/lidofinance/tee-signer/signer-protocol"
	"github.com/lidofinance/tee-signer/signer-protocol/wire"
	wireadmin "github.com/lidofinance/tee-signer/signer-protocol/wire/admin"
)

func readChallenge(t *testing.T, path string) challengeFile {
	t.Helper()
	var c challengeFile
	if err := json.Unmarshal(mustRead(t, path), &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestProofChallenge(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 12, 21, 18, 0, 0, 0, time.UTC)
	now = func() time.Time { return at }
	t.Cleanup(func() { now = time.Now })

	a := filepath.Join(dir, "a.json")
	wantIn(t, mustTool(t, "proof-challenge", "-out", a), "wrote "+a, "2026-12-22T18:00:00Z")
	c := readChallenge(t, a)
	nonce, err := hex.DecodeString(c.Nonce)
	if err != nil || len(nonce) != 32 || c.Version != 1 || !c.Created.Equal(at) || !c.Expires.Equal(at.Add(24*time.Hour)) {
		t.Fatalf("challenge %+v", c)
	}
	b := filepath.Join(dir, "b.json")
	mustTool(t, "proof-challenge", "-expiry", "90m", "-out", b)
	if c2 := readChallenge(t, b); c2.Nonce == c.Nonce || !c2.Expires.Equal(at.Add(90*time.Minute)) {
		t.Fatalf("second challenge %+v", c2)
	}
	// A challenge already sent is not replaced by another nonce.
	wantIn(t, failTool(t, "proof-challenge", "-out", a), "exists")
	wantIn(t, failTool(t, "proof-challenge", "-expiry", "0s", "-out", filepath.Join(dir, "c.json")), "-expiry")
	wantIn(t, failTool(t, "proof-challenge"), "-out is required")
}

// approverKey reads the Ed25519 key of a test approver.
func approverKey(t *testing.T, a approver) ed25519.PrivateKey {
	t.Helper()
	seed, err := hex.DecodeString(strings.TrimSpace(string(mustRead(t, a.file))))
	if err != nil {
		t.Fatal(err)
	}
	return ed25519.NewKeyFromSeed(seed)
}

// testPubkey is a validator key of the tests: 48 bytes, not a curve point,
// which neither an order nor the fake runner checks.
func testPubkey(i int) cloud.Pubkey {
	var pk cloud.Pubkey
	pk[0], pk[1], pk[47] = 0xa1, byte(i), byte(i)
	return pk
}

// signedOrder is an import order of pks for the signer with setup raw, at
// share index idx of a 2 of 3 split, signed by the approvers at signers.
func signedOrder(t *testing.T, raw []byte, idx uint8, pks []cloud.Pubkey, keys []approver, signers ...int) []byte {
	t.Helper()
	s, err := setupwire.DecodeSetup(raw)
	if err != nil {
		t.Fatal(err)
	}
	h, err := s.Hash()
	if err != nil {
		t.Fatal(err)
	}
	o := &importorder.Order{Body: importorder.Body{
		ClusterID: s.ClusterID, ChainHash: s.Chain.Hash(), Target: h,
		NotAfter: uint64(time.Now().Add(time.Hour).Unix()), T: 2, N: 3, ShareIndex: idx,
	}}
	for _, pk := range pks {
		o.Body.Validators = append(o.Body.Validators, importorder.Entry{Pubkey: pk, CommitmentsHash: [32]byte{0xc0, pk[1]}})
	}
	body, err := o.Body.Encode()
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range signers {
		o.Approvals = append(o.Approvals, setupwire.Approval{Position: uint8(i), Signature: importorder.SignBody(approverKey(t, keys[i]), body)})
	}
	enc, err := o.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return enc
}

// proofCluster is a fake cluster whose runners hold the shares of three
// validator keys, each split 2 of 3, with the orders in a folder and the
// files of the verifier: the keys, the declared layout.
type proofCluster struct {
	*fakeCluster
	orders string
	pks    []cloud.Pubkey
	dealt  []proofKey
	// split is the split file of the keys; keysFile and layoutFile are
	// what the verifier knows on its own.
	split, keysFile, layoutFile string
}

func newProofCluster(t *testing.T) *proofCluster {
	t.Helper()
	pc := &proofCluster{fakeCluster: newFakeCluster(t)}
	var validators []map[string]any
	var keyLines string
	for range 3 {
		k := dealProofKey(t, 2, 3)
		pc.dealt, pc.pks = append(pc.dealt, k), append(pc.pks, k.pk)
		validators = append(validators, map[string]any{"pubkey": k.pk, "commitments": k.comm})
		keyLines += k.pk.String() + "\n"
	}
	pc.split = writeJSONFile(t, pc.path("split.json"), map[string]any{"t": 2, "n": 3, "shares": map[string]int{"s1": 1, "s2": 2, "s3": 3}, "validators": validators})
	pc.keysFile = writeFile(t, pc.path("keys.txt"), "# the operator's keys in the staking module\n"+keyLines)
	pc.layoutFile = writeFile(t, pc.path("layout.txt"), "cluster 2-of-3\n")
	pc.orders = pc.path("orders")
	for i, n := range names {
		raw := mustRead(t, pc.path("setups/"+n+".setup"))
		for j, pks := range [][]cloud.Pubkey{pc.pks[:2], pc.pks[2:]} {
			p := filepath.Join(pc.orders, fmt.Sprintf("%s-%d.signed", n, j))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, signedOrder(t, raw, uint8(i+1), pks, pc.keys, 0, 1), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		var keys []cloud.ValidatorKey
		for k, d := range pc.dealt {
			keys = append(keys, cloud.ValidatorKey{Pubkey: d.pk, SharePubkey: d.shares[i], Index: uint64(k)})
		}
		pc.runners[n].SetKeys(keys)
	}
	writeFile(t, filepath.Join(pc.orders, "notes.txt"), "not an order\n")
	return pc
}

// noKeys is a fake cluster whose signers hold no keys, with the files of a
// verifier that expects none of it.
func noKeys(t *testing.T, fc *fakeCluster) *proofCluster {
	t.Helper()
	return &proofCluster{fakeCluster: fc}
}

func readProof(t *testing.T, path string) proofFile {
	t.Helper()
	var p proofFile
	if err := json.Unmarshal(mustRead(t, path), &p); err != nil {
		t.Fatal(err)
	}
	return p
}

// attest-proof against three fake runners: the file holds, per signer, the
// raw IDENTITY and ATTEST answers for the challenge nonce and the key
// list, then the orders and the setups, and no address or certificate.
func TestAttestProof(t *testing.T) {
	pc := newProofCluster(t)
	ch := pc.path("challenge.json")
	mustTool(t, "proof-challenge", "-out", ch)
	nonce, _ := hex.DecodeString(readChallenge(t, ch).Nonce)
	out := pc.path("proof.json")
	wantIn(t, mustTool(t, "attest-proof", "-cluster", pc.cluster, "-challenge", ch, "-orders", pc.orders, "-setups", pc.path("setups"), "-split", pc.split, "-out", out),
		"s1 ", "s2 ", "s3 ", "6 orders", "3 setups", "commitments of 3 keys", "wrote "+out)

	raw := mustRead(t, out)
	// No address, no certificate, and no name the operator gave a signer.
	for _, leak := range []string{"127.0.0.1", "CERTIFICATE", "client.pem", "client_key", "address", `"name"`, `"s1"`, `"s2"`, `"s3"`} {
		if bytes.Contains(raw, []byte(leak)) {
			t.Errorf("the proof file holds %q", leak)
		}
	}
	p := readProof(t, out)
	if p.Version != 1 || p.Challenge.Nonce != hex.EncodeToString(nonce) || len(p.Signers) != 3 || len(p.Orders) != 6 || len(p.Setups) != 3 {
		t.Fatalf("proof: version %d, %d signers, %d orders, %d setups", p.Version, len(p.Signers), len(p.Orders), len(p.Setups))
	}
	for i, s := range p.Signers {
		if s.Platform != "dev" || s.Verifier != "dev" || time.Since(s.Time) > time.Minute {
			t.Fatalf("signer %d: %s %s %s", i, s.Platform, s.Verifier, s.Time)
		}
		id, err := wire.DecodeIdentity(s.Identity)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(id.Attestation.UserData, cloud.IdentityUserData(nonce, id)) {
			t.Errorf("%s: the identity is not for the challenge nonce", names[i])
		}
		if hex.EncodeToString(id.State.SetupHash[:]) != pc.hashes[names[i]] || id.State.KeyOrigin.Imported != 3 {
			t.Errorf("%s: setup %x, %d keys", names[i], id.State.SetupHash[:4], id.State.KeyOrigin.Imported)
		}
		keys, err := wire.DecodeKeys(s.Keys)
		if err != nil || len(keys) != 3 {
			t.Fatalf("%s: %d keys, %v", names[i], len(keys), err)
		}
		st, a, err := wire.DecodeAttestResponse(s.Attest)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(a.UserData, cloud.AttestUserData(nonce, st, cloud.KeysHash(keys))) {
			t.Errorf("%s: the key attestation is not for the challenge nonce and these keys", names[i])
		}
		// Only what an attest-only certificate may send.
		r := pc.runners[names[i]]
		for _, mt := range []wire.MsgType{wire.TypeHealth, wire.TypeSign, wireadmin.TypeConfigUpdate, wireadmin.TypeImportSealed, wireadmin.TypeImportBatch} {
			if n := r.Seen(mt); n != 0 {
				t.Errorf("%s got %d requests of type %#x", names[i], n, uint8(mt))
			}
		}
		if r.Seen(wire.TypeAttest) != 1 || r.Seen(wire.TypePublicKeys) != 1 || r.Seen(wire.TypeIdentity) > 3 {
			t.Errorf("%s: %d ATTEST, %d PUBLIC_KEYS, %d IDENTITY", names[i], r.Seen(wire.TypeAttest), r.Seen(wire.TypePublicKeys), r.Seen(wire.TypeIdentity))
		}
	}

	// The split file gives the commitments of each key, and nothing else:
	// its signer names stay out (the leak check above).
	if len(p.Commitments) != 3 {
		t.Fatalf("%d commitment lists in the proof", len(p.Commitments))
	}
	for i, c := range p.Commitments {
		if len(c) != 2 || c[0] != pc.pks[i] {
			t.Errorf("commitments %d: %d points, first %s", i, len(c), c[0])
		}
	}

	// The setups go in their public form: the same setup_hash, and nothing
	// of the private part (client CA, store folders, signer name).
	for i, pub := range p.Setups {
		if _, err := setupwire.DecodeSetup(pub); err == nil {
			t.Fatalf("setup %d of the proof is a full setup", i)
		}
		ps, err := setuppublic.Decode(pub)
		if err != nil {
			t.Fatal(err)
		}
		h, err := ps.Hash()
		if err != nil {
			t.Fatal(err)
		}
		full, err := setupwire.DecodeSetup(mustRead(t, pc.path("setups/"+names[i]+".setup")))
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(h[:]) != pc.hashes[names[i]] {
			t.Errorf("public setup %d hashes to %x, want %s", i, h, pc.hashes[names[i]])
		}
		private, err := full.PrivateBytes()
		if err != nil {
			t.Fatal(err)
		}
		for what, v := range map[string][]byte{"the client CA": full.Platform.AllowedClientCA[0], "the private part": private, "the platform salt": full.PlatformSalt[:],
			"the mark store folder": []byte(full.Platform.SlashingLogStore.Dir), "the test folder": []byte(pc.dir)} {
			if len(v) == 0 || !bytes.Contains(mustRead(t, pc.path("setups/"+names[i]+".setup")), v) {
				t.Fatalf("the setup file does not hold %s", what)
			}
			if bytes.Contains(pub, v) {
				t.Errorf("public setup %d holds %s", i, what)
			}
		}
	}
	if bytes.Contains(raw, []byte(pc.dir)) {
		t.Error("the proof file names the test folder")
	}

	// Without -orders and -setups the file holds the signers only.
	bare := pc.path("bare.json")
	mustTool(t, "attest-proof", "-cluster", pc.cluster, "-challenge", ch, "-out", bare)
	if p := readProof(t, bare); len(p.Signers) != 3 || len(p.Orders) != 0 || len(p.Setups) != 0 || len(p.Updates) != 0 {
		t.Fatalf("bare proof: %d signers, %d orders, %d setups, %d updates", len(p.Signers), len(p.Orders), len(p.Setups), len(p.Updates))
	}
	wantIn(t, failTool(t, "attest-proof", "-cluster", pc.cluster, "-challenge", ch, "-out", out), "exists")
}

func TestAttestProofRefuses(t *testing.T) {
	pc := newProofCluster(t)
	ch := pc.path("challenge.json")
	mustTool(t, "proof-challenge", "-expiry", "1h", "-out", ch)
	args := func(challenge string) []string {
		return []string{"attest-proof", "-cluster", pc.cluster, "-challenge", challenge, "-out", pc.path("proof.json")}
	}

	// An expired challenge, before any connection.
	now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	wantIn(t, failTool(t, args(ch)...), "expired")
	now = time.Now
	t.Cleanup(func() { now = time.Now })
	if n := pc.runners["s1"].Seen(wire.TypeIdentity); n != 0 {
		t.Fatalf("%d IDENTITY requests for an expired challenge", n)
	}

	c := readChallenge(t, ch)
	edit := func(name string, f func(*challengeFile)) string {
		e := c
		f(&e)
		return writeJSONFile(t, pc.path(name), e)
	}
	wantIn(t, failTool(t, args(edit("short.json", func(c *challengeFile) { c.Nonce = c.Nonce[:32] }))...), "nonce")
	wantIn(t, failTool(t, args(edit("v2.json", func(c *challengeFile) { c.Version = 2 }))...), "version 2")
	wantIn(t, failTool(t, args(edit("future.json", func(c *challengeFile) { c.Created = time.Now().Add(time.Hour); c.Expires = c.Created.Add(time.Hour) }))...), "not valid yet")

	// A runner that fails the connection checks gives no proof file.
	other := newFakeCluster(t)
	conn := mustRead(t, other.path("s1/cloud.json"))
	if err := os.WriteFile(pc.path("s2/cloud.json"), conn, 0o644); err != nil {
		t.Fatal(err)
	}
	wantIn(t, failTool(t, args(ch)...), "s2")
	if _, err := os.Stat(pc.path("proof.json")); err == nil {
		t.Fatal("a proof file was written though a signer failed")
	}
	wantIn(t, failTool(t, append(args(ch), "-orders", pc.path("setups"))...), "no import order")
}

// A cluster whose locked group a pushed update replaced: attest-proof adds
// the update's body (no signatures), and proof-verify reads the values in
// force from it.
func TestAttestProofPushedUpdate(t *testing.T) {
	pc := newProofCluster(t)
	mustTool(t, "pin", "-cluster", pc.cluster)
	_, signed := pc.update(t, "fees", "locked", lockedText(pc.keys[:3], 2, 0, fee1, fee2), "0s", 0, 2)
	wantIn(t, mustTool(t, "push", "-cluster", pc.cluster, signed), "locked v1")
	ch, out := pc.path("challenge.json"), pc.path("proof.json")
	mustTool(t, "proof-challenge", "-out", ch)
	wantIn(t, mustTool(t, "attest-proof", "-cluster", pc.cluster, "-challenge", ch, "-orders", pc.orders, "-setups", pc.path("setups"), "-split", pc.split, "-out", out), "1 updates")
	p := readProof(t, out)
	if len(p.Updates) != 1 {
		t.Fatalf("%d updates in the proof", len(p.Updates))
	}
	if _, err := setupwire.DecodeUpdate(p.Updates[0]); err == nil {
		t.Fatal("the proof holds the signed update, want its body")
	}
	body, err := setupwire.DecodeUpdateBody(p.Updates[0])
	if err != nil || body.Version != 1 || len(body.Locked.AllowedFeeRecipients) != 2 {
		t.Fatalf("update body: %v", err)
	}
	list := writeFile(t, pc.path("published.txt"), "## ci-test, prod images\nallowed_image_measurements = azure 0x"+strings.Repeat("aa", 32)+"\n")
	rep := failTool(t, "proof-verify", "-challenge", ch, "-proof", out, "-measurements", list, "-chain", "ci-test",
		"-keys", pc.keysFile, "-layout", pc.layoutFile,
		"-fee-recipient", fee1, "-withdrawal-address", "0x4242424242424242424242424242424242424242", "-allow-dev")
	wantIn(t, rep, "OK    locked config: version 1", "FAIL  fee recipients: allowed_fee_recipients is ["+fee1+" "+fee2+"]", "(3 checks failed)")
}
