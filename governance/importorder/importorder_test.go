package importorder

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lidofinance/tee-signer/governance/setupwire"
	"github.com/lidofinance/tee-signer/signer-protocol"
)

var update = flag.Bool("update", false, "rewrite testdata/vector.txt")

func approver(id byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{id}, 32))
}

// sample is the order of the test vector: two validators, a 3-of-4 split,
// share index 2, signed by approvers 1 and 2 (seeds 0x01.., 0x02..).
func sample(t *testing.T) (*Order, []byte) {
	t.Helper()
	v1 := backend.Pubkey{0xa1}
	v2 := backend.Pubkey{0xa2}
	b := Body{ClusterID: [32]byte{0xc1}, ChainHash: [32]byte{0xc2}, Target: [32]byte{0x7a}, NotAfter: 1_800_000_000,
		T: 3, N: 4, ShareIndex: 2, Validators: []Entry{
			{Pubkey: v1, CommitmentsHash: CommitmentsHash([]backend.Pubkey{v1, {0xb1}, {0xb2}})},
			{Pubkey: v2, CommitmentsHash: CommitmentsHash([]backend.Pubkey{v2, {0xb3}, {0xb4}})}}}
	body, err := b.Encode()
	if err != nil {
		t.Fatal(err)
	}
	o := &Order{Body: b}
	for _, id := range []byte{1, 2} {
		o.Approvals = append(o.Approvals, setupwire.Approval{Position: id - 1, Signature: SignBody(approver(id), body)})
	}
	return o, body
}

// The vector in testdata (for other implementations of the order): body, order
// hash, signed order. The decoder reads the order back and it verifies
// under approvers 1 and 2 with k = 2.
func TestVector(t *testing.T) {
	o, body := sample(t)
	raw, err := o.Encode()
	if err != nil {
		t.Fatal(err)
	}
	h := Hash(body)
	got := "body " + hex.EncodeToString(body) + "\nhash " + hex.EncodeToString(h[:]) + "\norder " + hex.EncodeToString(raw) + "\n"
	path := filepath.Join("testdata", "vector.txt")
	if *update {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with -update)", err)
	}
	if string(want) != got {
		t.Fatal("testdata/vector.txt differs from what the code makes")
	}
	back, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	set := setupwire.ApproverSet{ApprovalsNeeded: 2}
	for _, id := range []byte{1, 2, 3} {
		set.Keys = append(set.Keys, [32]byte(approver(id).Public().(ed25519.PublicKey)))
	}
	if err := back.Verify(&set); err != nil {
		t.Fatal(err)
	}
	set.ApprovalsNeeded = 3
	if err := back.Verify(&set); err == nil {
		t.Fatal("two signatures passed with approvals_needed 3")
	}
}

func TestStrict(t *testing.T) {
	o, body := sample(t)
	raw, _ := o.Encode()
	for name, b := range map[string]func(*Body){
		"2t = n":       func(b *Body) { b.T, b.N = 2, 4 },
		"t > n":        func(b *Body) { b.T = 5 },
		"index 0":      func(b *Body) { b.ShareIndex = 0 },
		"no validator": func(b *Body) { b.Validators = nil },
		"twice":        func(b *Body) { b.Validators[1].Pubkey = b.Validators[0].Pubkey },
		"no cluster":   func(b *Body) { b.ClusterID = [32]byte{} },
		"no target":    func(b *Body) { b.Target = [32]byte{} },
		"no expiry":    func(b *Body) { b.NotAfter = 0 },
	} {
		c := o.Body
		c.Validators = append([]Entry(nil), o.Body.Validators...)
		b(&c)
		if _, err := c.Encode(); err == nil {
			t.Errorf("%s: encoded", name)
		}
	}
	for name, r := range map[string][]byte{
		"trailing":  append(append([]byte{}, raw...), 0),
		"truncated": raw[:len(raw)-1],
		"body kind": append([]byte{kindBody}, raw[1:]...),
	} {
		if _, err := Decode(r); err == nil {
			t.Errorf("%s: decoded", name)
		}
	}
	if _, err := DecodeBody(append(append([]byte{}, body...), 0)); err == nil || !strings.Contains(err.Error(), "validators") {
		t.Errorf("body with a trailing byte: %v", err)
	}
}

// A share index above n, an SSV operator ID, makes a body of version 2
// with share_index:u64; every other body stays version 1, as the vector.
// The decoder refuses either version with the other's index.
func TestOperatorIDIndex(t *testing.T) {
	o, body := sample(t)
	if body[1] != Version {
		t.Fatalf("index 2 of 4: version %d", body[1])
	}
	for _, idx := range []uint64{5, 255, 501, 1 << 40} {
		o.Body.ShareIndex = idx
		b2, err := o.Body.Encode()
		if err != nil {
			t.Fatalf("index %d: %v", idx, err)
		}
		if b2[1] != VersionOperatorID || len(b2) != len(body)+7 {
			t.Fatalf("index %d: version %d, %d bytes", idx, b2[1], len(b2))
		}
		raw, err := o.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if raw[1] != Version {
			t.Fatalf("index %d: order version %d, the order's own layout is unchanged", idx, raw[1])
		}
		back, err := Decode(raw)
		if err != nil || back.Body.ShareIndex != idx || back.Body.N != 4 {
			t.Fatalf("index %d: %v", idx, err)
		}
	}
	// Version 1 with an index above n, version 2 with one up to n.
	v1 := append([]byte{}, body...)
	v1[2+106] = 5
	v2 := append([]byte{}, body[:2+106]...)
	v2[1] = VersionOperatorID
	v2 = append(append(v2, 0, 0, 0, 0, 0, 0, 0, 2), body[2+107:]...)
	for name, b := range map[string][]byte{"version 1, index 5 of 4": v1, "version 2, index 2 of 4": v2, "version 3": append([]byte{kindBody, 3}, body[2:]...)} {
		if _, err := DecodeBody(b); err == nil {
			t.Errorf("%s: decoded", name)
		}
	}
}

// A hash-then-sign signature counts like a direct one; one made under
// another kind's hashed context does not. An approver signs 32 bytes,
// whatever the order's size.
func TestHashedSignature(t *testing.T) {
	o, body := sample(t)
	set := setupwire.ApproverSet{ApprovalsNeeded: 2}
	for _, id := range []byte{1, 2, 3} {
		set.Keys = append(set.Keys, [32]byte(approver(id).Public().(ed25519.PublicKey)))
	}
	o.Approvals[1].Signature = SignBodyHashed(approver(2), body)
	if err := o.Verify(&set); err != nil {
		t.Fatalf("direct and hashed: %v", err)
	}
	if m := setupwire.ApprovalMessage(setupwire.CtxImportOrder, true, body); len(m) != 32 {
		t.Fatalf("hashed message of %d bytes", len(m))
	}
	o.Approvals[1].Signature = setupwire.SignApproval(approver(2), setupwire.CtxHandoverOrder, true, body)
	if err := o.Verify(&set); err == nil {
		t.Fatal("a signature under the handover order's hashed context verified")
	}
}

// Matches takes an order until not_after, and not_after is at most
// MaxValidity past now: a far not_after would be a standing permission to
// import until the approvers rotate.
func TestMatchesValidity(t *testing.T) {
	o, _ := sample(t)
	s := &setupwire.Setup{ClusterID: o.Body.ClusterID}
	s.Chain.GenesisForkVersion = setupwire.MainnetForkVersion
	b := o.Body
	b.ChainHash = s.Chain.Hash()
	pk := b.Validators[0].Pubkey
	const now = uint64(1_790_000_000)
	for _, c := range []struct {
		name     string
		notAfter uint64
		want     string // "" for an accepted order
	}{
		{"an hour", now + 3600, ""},
		{"at the cap", now + MaxValidity, ""},
		{"past the cap", now + MaxValidity + 1, "more than"},
		{"the largest value", 1<<64 - 1, "more than"},
		{"expired", now, "expired"},
	} {
		b.NotAfter = c.notAfter
		e, err := b.Matches(s, b.Target, now, pk)
		if c.want == "" {
			if err != nil || e == nil || e.Pubkey != pk {
				t.Errorf("%s: %v, want the validator's entry", c.name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want a refusal with %q", c.name, err, c.want)
		}
	}
}
