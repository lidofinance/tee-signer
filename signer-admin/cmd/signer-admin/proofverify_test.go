package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lidofinance/tee-signer/attestation-verify/proofdoc"
	"github.com/lidofinance/tee-signer/governance/importorder"
	"github.com/lidofinance/tee-signer/governance/setuppublic"
	"github.com/lidofinance/tee-signer/governance/setupwire"
	cloud "github.com/lidofinance/tee-signer/signer-protocol"
	"github.com/lidofinance/tee-signer/signer-protocol/wire"
)

// The proof-verify tests start from the proof attest-proof makes against
// three fake runners, which answer with the dev platform's unsigned
// document. The checks of the cloud documents themselves (Nitro, MAA,
// Confidential Space) are tested in attestation-verify/proofdoc with
// synthetic documents; here asCloud stands in for them, so the tests can
// say which platform and image a document proves.

const (
	wcAddr      = "0x4242424242424242424242424242424242424242" // lockedText's withdrawal credentials
	testAzureIm = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

var testImage = proofdoc.Image{Label: "test release", Platform: proofdoc.Nitro, Measurement: bytes.Repeat([]byte{0xa0}, 144)}

// asCloud checks the dev document's binding, then reports it as a document
// of platform that proves image (nil: an image not published) at time at
// (zero: no time of its own, as the dev document).
func asCloud(platform string, image *proofdoc.Image, at time.Time) docVerifier {
	return asCloudTimes(platform, image, at, at)
}

// asCloudTimes is asCloud with a time of its own for the key attestation.
// A signer's identity document is checked first, then its key attestation.
func asCloudTimes(platform string, image *proofdoc.Image, identityAt, keysAt time.Time) docVerifier {
	calls := 0
	return func(ctx context.Context, nonce, ud []byte, a *cloud.Attestation) (*proofdoc.Result, error) {
		r, err := proofdoc.Verify(ctx, nonce, ud, a, proofdoc.Options{AllowDev: true})
		if err != nil {
			return nil, err
		}
		r.Platform, r.Image, r.Time = platform, image, identityAt
		if calls++; calls%2 == 0 {
			r.Time = keysAt
		}
		if platform != proofdoc.Dev {
			r.Measurement = bytes.Repeat([]byte{0xa0}, 144)
		}
		return r, nil
	}
}

// proofEnv is a proof from attest-proof, its challenge, and options under
// which it passes as a proof of three Nitro signers.
type proofEnv struct {
	pc    *proofCluster
	ch    challengeFile
	nonce []byte
	raw   []byte // the proof file
}

func newProofEnv(t *testing.T, pc *proofCluster) *proofEnv {
	t.Helper()
	chPath, out := pc.path("challenge.json"), pc.path("proof.json")
	mustTool(t, "proof-challenge", "-out", chPath)
	args := []string{"attest-proof", "-cluster", pc.cluster, "-challenge", chPath, "-orders", pc.orders, "-setups", pc.path("setups"), "-out", out}
	if pc.split != "" {
		args = append(args, "-split", pc.split)
	}
	mustTool(t, args...)
	e := &proofEnv{pc: pc, ch: readChallenge(t, chPath), raw: mustRead(t, out)}
	e.nonce, _ = hex.DecodeString(e.ch.Nonce)
	return e
}

// proof is a fresh copy of the proof, as three Nitro signers with a
// locked key would give it: every identity has a key_release_hash.
func (e *proofEnv) proof(t *testing.T) *proofFile {
	t.Helper()
	var p proofFile
	if err := json.Unmarshal(e.raw, &p); err != nil {
		t.Fatal(err)
	}
	for i := range p.Signers {
		e.reseal(t, &p.Signers[i], func(id *cloud.Identity) { id.State.KeyReleaseHash = cloud.Root{0x6b, byte(i)} })
	}
	return &p
}

func (e *proofEnv) options(t *testing.T) *verifyOptions {
	t.Helper()
	o := &verifyOptions{chain: "ci-test", now: time.Now(), published: []proofdoc.Image{testImage},
		verifyDoc: asCloud(proofdoc.Nitro, &testImage, time.Now())}
	if err := o.feeRecipient.UnmarshalText([]byte(fee1)); err != nil {
		t.Fatal(err)
	}
	if err := o.withdrawal.UnmarshalText([]byte(wcAddr)); err != nil {
		t.Fatal(err)
	}
	// What the verifier knows on its own: the keys, and one 2 of 3 cluster.
	if len(e.pc.pks) > 0 {
		o.keys, o.layout = e.pc.pks, []layoutEntry{{kindThreshold, 2, 3}}
	}
	return o
}

func devDoc(t *testing.T, nonce, ud []byte) *cloud.Attestation {
	t.Helper()
	doc, err := json.Marshal(map[string]any{"nonce": nonce, "user_data": ud})
	if err != nil {
		t.Fatal(err)
	}
	return &cloud.Attestation{Platform: "dev", Format: "dev-json", UserData: ud, Document: doc}
}

// reseal changes s's identity with edit and makes new documents for the
// identity and the key attestation, as a runner in that state would: the
// dev document is unsigned, so a test can.
func (e *proofEnv) reseal(t *testing.T, s *proofSigner, edit func(id *cloud.Identity)) {
	t.Helper()
	id, err := wire.DecodeIdentity(s.Identity)
	if err != nil {
		t.Fatal(err)
	}
	edit(id)
	id.Attestation = devDoc(t, e.nonce, cloud.IdentityUserData(e.nonce, id))
	if s.Identity, err = wire.EncodeIdentity(id); err != nil {
		t.Fatal(err)
	}
	keys, err := wire.DecodeKeys(s.Keys)
	if err != nil {
		t.Fatal(err)
	}
	if s.Attest, err = wire.EncodeAttestResponse(&id.State, devDoc(t, e.nonce, cloud.AttestUserData(e.nonce, &id.State, cloud.KeysHash(keys)))); err != nil {
		t.Fatal(err)
	}
}

// publicSetup is the public form of the setup file raw.
func publicSetup(t *testing.T, raw []byte) []byte {
	t.Helper()
	s, err := setupwire.DecodeSetup(raw)
	if err != nil {
		t.Fatal(err)
	}
	p, err := setuppublic.Of(s)
	if err != nil {
		t.Fatal(err)
	}
	b, err := p.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// sid is how the report names the signer the test cluster calls name: by
// its place in the proof, never by the operator's name for it.
func sid(name string) string {
	for i, n := range names {
		if n == name {
			return fmt.Sprintf("signer %d", i+1)
		}
	}
	return name
}

// line is the line of check for signer name ("" for the file's own
// checks); it fails the test when the report has none.
func line(t *testing.T, r *proofReport, name, check string) checkLine {
	t.Helper()
	lines := r.Checks
	for _, s := range r.Signers {
		if s.Name == sid(name) {
			lines = s.Checks
		}
	}
	for _, l := range lines {
		if l.Check == check {
			return l
		}
	}
	t.Fatalf("no %q line for %q in:\n%s", check, name, reportText(r))
	return checkLine{}
}

func reportText(r *proofReport) string {
	var b bytes.Buffer
	r.print(&b)
	return b.String()
}

// wantFail checks that the report fails, that signer name has a FAIL line
// for check with detail in it, and that nothing else fails but the key
// check of the whole file, which a failed signer breaks.
func wantFail(t *testing.T, r *proofReport, name, check, detail string) {
	t.Helper()
	l := line(t, r, name, check)
	if l.Status != statusFail || !strings.Contains(l.Detail, detail) || r.OK {
		t.Fatalf("%s %s: %s %q, want FAIL with %q\n%s", name, check, l.Status, l.Detail, detail, reportText(r))
	}
	for _, s := range append([]signerReport{{Checks: r.Checks}}, r.Signers...) {
		for _, c := range s.Checks {
			// A signer whose attestation, keys or setup fail shows no
			// share, so the key check of the whole file fails as well.
			if c.Status == statusFail && !(s.Name == sid(name) && c.Check == check) && !(s.Name == "" && (c.Check == "keys" || c.Check == "layout")) {
				t.Errorf("%q %s also fails: %s", s.Name, c.Check, c.Detail)
			}
		}
	}
}

func check(e *proofEnv, p *proofFile, o *verifyOptions) *proofReport {
	return verifyProof(context.Background(), &e.ch, p, o)
}

func TestProofVerifyGood(t *testing.T) {
	e := newProofEnv(t, newProofCluster(t))
	r := check(e, e.proof(t), e.options(t))
	if !r.OK {
		t.Fatalf("a good proof fails:\n%s", reportText(r))
	}
	text := reportText(r)
	wantIn(t, text, "RESULT: OK", "Limits", "signer 1 (nitro, share index 1)", "signer 3 (nitro, share index 3)", "test release", e.pc.pks[0].String(), "2 of 3")
	for _, n := range names {
		for _, c := range []string{"attestation", "fresh", "image", "key lock", "keys", "setup", "chain", "approvers", "fee recipients",
			"allowed images", "withdrawal credentials", "unverified signing", "orders", "order keys"} {
			if l := line(t, r, n, c); l.Status != statusOK {
				t.Errorf("%s %s: %s %s", n, c, l.Status, l.Detail)
			}
		}
		for _, c := range []string{"signing mode", "slashing log lock"} {
			if l := line(t, r, n, c); l.Status != statusInfo {
				t.Errorf("%s %s: %s %s", n, c, l.Status, l.Detail)
			}
		}
	}
	if l := line(t, r, "", "layout"); l.Status != statusOK || !strings.Contains(l.Detail, "cluster 1 (2-of-3): 3 signers, threshold 2") {
		t.Errorf("layout: %s %s", l.Status, l.Detail)
	}
	if l := line(t, r, "", "keys"); l.Status != statusOK || !strings.Contains(l.Detail, "all 3 keys") {
		t.Errorf("keys: %s %s", l.Status, l.Detail)
	}
	if len(r.Keys.Proven) != 3 || len(r.Keys.Clusters) != 1 || r.Keys.Clusters[0].Layout != "2-of-3" {
		t.Errorf("key result %+v", r.Keys)
	}
	wantIn(t, text, "cluster 1 (2-of-3)", "signer 2 at share index 2", "keys proven held as declared: 3 of 3")
	for i, s := range r.Signers {
		if s.Name != fmt.Sprintf("signer %d", i+1) || len(s.ShareIndices) != 1 || s.ShareIndices[0] != i+1 {
			t.Errorf("signer %d is reported as %q with share indices %v", i+1, s.Name, s.ShareIndices)
		}
	}
	if len(r.Signers[0].Pubkeys) != 3 || r.Signers[0].Pubkeys[0] != e.pc.pks[0].String() {
		t.Fatalf("pubkeys %v", r.Signers[0].Pubkeys)
	}
	if l := line(t, r, "s1", "approvers"); !strings.Contains(l.Detail, "2 of 3") || strings.Contains(l.Detail, e.pc.keys[0].pub[2:]) {
		t.Errorf("approvers line %q: want the count, not the keys", l.Detail)
	}
	// GCP has no key rule to lock: said, not failed.
	o := e.options(t)
	gcp := proofdoc.Image{Label: "gcp image", Platform: proofdoc.GCP}
	o.verifyDoc = asCloud(proofdoc.GCP, &gcp, time.Now())
	p := e.proof(t)
	for i := range p.Signers {
		e.reseal(t, &p.Signers[i], func(id *cloud.Identity) { id.State.KeyReleaseHash = cloud.Root{} })
	}
	r = check(e, p, o)
	if l := line(t, r, "s2", "key lock"); !r.OK || l.Status != statusInfo || !strings.Contains(l.Detail, "no lock possible (GCP)") {
		t.Fatalf("gcp key lock: %s %s\n%s", l.Status, l.Detail, reportText(r))
	}
}

func TestProofVerifyAttestation(t *testing.T) {
	e := newProofEnv(t, newProofCluster(t))

	t.Run("edited identity field", func(t *testing.T) {
		// The operator sets a key_release_hash in the stored identity and
		// leaves the document as it is.
		p := e.proof(t)
		id, err := wire.DecodeIdentity(p.Signers[1].Identity)
		if err != nil {
			t.Fatal(err)
		}
		id.State.KeyReleaseHash = cloud.Root{0xff}
		if p.Signers[1].Identity, err = wire.EncodeIdentity(id); err != nil {
			t.Fatal(err)
		}
		wantFail(t, check(e, p, e.options(t)), "s2", "attestation", "user data")
	})
	t.Run("edited key list", func(t *testing.T) {
		p := e.proof(t)
		keys, _ := wire.DecodeKeys(p.Signers[0].Keys)
		keys[0].Pubkey = testPubkey(9)
		p.Signers[0].Keys = wire.EncodeKeys(keys)
		wantFail(t, check(e, p, e.options(t)), "s1", "keys", "user data")
	})
	t.Run("wrong nonce", func(t *testing.T) {
		// A proof made for an older challenge, shown for a new one.
		other := *e
		other.ch.Nonce = strings.Repeat("5a", 32)
		r := check(&other, e.proof(t), e.options(t))
		if l := line(t, r, "", "challenge"); r.OK || l.Status != statusFail {
			t.Fatalf("challenge: %s\n%s", l.Status, reportText(r))
		}
		for _, n := range names {
			if l := line(t, r, n, "attestation"); l.Status != statusFail {
				t.Errorf("%s attestation: %s %s", n, l.Status, l.Detail)
			}
		}
	})
	t.Run("expired challenge", func(t *testing.T) {
		// The document's own time is after the window.
		o := e.options(t)
		o.verifyDoc = asCloud(proofdoc.Nitro, &testImage, e.ch.Expires.Add(time.Hour))
		o.now = e.ch.Expires.Add(2 * time.Hour)
		r := check(e, e.proof(t), o)
		for _, n := range names {
			if l := line(t, r, n, "fresh"); r.OK || l.Status != statusFail || !strings.Contains(l.Detail, "after the challenge expired") {
				t.Errorf("%s fresh: %s %s", n, l.Status, l.Detail)
			}
		}
		// A document older than the challenge cannot hold its nonce; the
		// file's time does not count when the document has one.
		o.verifyDoc = asCloud(proofdoc.Nitro, &testImage, e.ch.Created.Add(-time.Hour))
		if l := line(t, check(e, e.proof(t), o), "s1", "fresh"); l.Status != statusFail {
			t.Errorf("document before the challenge: %s %s", l.Status, l.Detail)
		}
		// rv-hhse.9: the key attestation is a document of its own, with a
		// time of its own. One made after the window fails though the
		// identity is inside it.
		o.now = e.ch.Expires.Add(2 * time.Hour)
		o.verifyDoc = asCloudTimes(proofdoc.Nitro, &testImage, e.ch.Created.Add(time.Minute), e.ch.Expires.Add(time.Hour))
		r = check(e, e.proof(t), o)
		for _, n := range names {
			if l := line(t, r, n, "fresh"); l.Status != statusOK {
				t.Errorf("%s fresh: %s %s", n, l.Status, l.Detail)
			}
			if l := line(t, r, n, "keys fresh"); r.OK || l.Status != statusFail || !strings.Contains(l.Detail, "after the challenge expired") {
				t.Errorf("%s keys fresh: %s %s", n, l.Status, l.Detail)
			}
		}
		// The file's time counts for nothing when the document has one.
		o = e.options(t)
		p0 := e.proof(t)
		p0.Signers[0].Time = e.ch.Expires.Add(240 * time.Hour)
		if r := check(e, p0, o); !r.OK {
			t.Errorf("a file time outside the window failed a proof whose documents are inside it:\n%s", reportText(r))
		}
		// The dev document has no time: the file's own counts.
		o = e.options(t)
		o.verifyDoc = asCloud(proofdoc.Dev, nil, time.Time{})
		p := e.proof(t)
		p.Signers[2].Time = e.ch.Expires.Add(time.Minute)
		if l := line(t, check(e, p, o), "s3", "fresh"); l.Status != statusFail {
			t.Errorf("file time after the window: %s %s", l.Status, l.Detail)
		}
	})
	t.Run("zero key_release_hash", func(t *testing.T) {
		p := e.proof(t)
		e.reseal(t, &p.Signers[0], func(id *cloud.Identity) { id.State.KeyReleaseHash = cloud.Root{} })
		// Zero also on a rule the runner read and found not locked (non-prod chain).
		wantFail(t, check(e, p, e.options(t)), "s1", "key lock", "key_release_hash is zero: the runner could not read the key rule at start, or the rule is not locked")
	})
	t.Run("image not published", func(t *testing.T) {
		o := e.options(t)
		o.verifyDoc = asCloud(proofdoc.Nitro, nil, time.Now())
		r := check(e, e.proof(t), o)
		for _, n := range names {
			if l := line(t, r, n, "image"); r.OK || l.Status != statusFail || !strings.Contains(l.Detail, "a0a0a0a0") {
				t.Errorf("%s image: %s %s", n, l.Status, l.Detail)
			}
		}
	})
	t.Run("an MAA provider accepted by name", func(t *testing.T) {
		// rv-hhse.4: the report says so, in a WARN line; it does not fail.
		o := e.options(t)
		inner := o.verifyDoc
		o.verifyDoc = func(ctx context.Context, nonce, ud []byte, a *cloud.Attestation) (*proofdoc.Result, error) {
			r, err := inner(ctx, nonce, ud, a)
			if r != nil {
				r.Platform, r.Warn = proofdoc.Azure, "the MAA provider mine.weu.attest.azure.net is not one of Microsoft's shared providers"
			}
			return r, err
		}
		r := check(e, e.proof(t), o)
		if l := line(t, r, "s1", "maa provider"); !r.OK || l.Status != statusWarn || !strings.Contains(l.Detail, "mine.weu.attest.azure.net") {
			t.Fatalf("%s %s\n%s", l.Status, l.Detail, reportText(r))
		}
		wantIn(t, reportText(r), "WARN  maa provider", "RESULT: OK (3 warnings)")
	})
	t.Run("one runner under two names", func(t *testing.T) {
		p := e.proof(t)
		p.Signers[2].Identity, p.Signers[2].Attest, p.Signers[2].Keys = p.Signers[0].Identity, p.Signers[0].Attest, p.Signers[0].Keys
		wantFail(t, check(e, p, e.options(t)), "s3", "runner", "the same runner as signer 1")
	})
	t.Run("a dev document without the test flag", func(t *testing.T) {
		o := e.options(t)
		o.verifyDoc = nil
		o.docs = proofdoc.Options{Published: o.published}
		r := check(e, e.proof(t), o)
		if l := line(t, r, "s1", "attestation"); r.OK || l.Status != statusFail || !strings.Contains(l.Detail, "proves nothing") {
			t.Fatalf("%s %s", l.Status, l.Detail)
		}
	})
}

func TestProofVerifySetup(t *testing.T) {
	e := newProofEnv(t, newProofCluster(t))

	t.Run("setup not matching setup_hash", func(t *testing.T) {
		// The setups of another cluster: the same values, other salts.
		other := newFakeCluster(t)
		p := e.proof(t)
		p.Setups = nil
		for _, n := range names {
			p.Setups = append(p.Setups, publicSetup(t, mustRead(t, other.path("setups/"+n+".setup"))))
		}
		r := check(e, p, e.options(t))
		for _, n := range names {
			if l := line(t, r, n, "setup"); r.OK || l.Status != statusFail || !strings.Contains(l.Detail, e.pc.hashes[n][:8]) {
				t.Errorf("%s setup: %s %s", n, l.Status, l.Detail)
			}
		}
		p.Setups = nil
		if l := line(t, check(e, p, e.options(t)), "s1", "setup"); l.Status != statusFail {
			t.Errorf("no setups: %s %s", l.Status, l.Detail)
		}
	})
	t.Run("public form edited", func(t *testing.T) {
		// A changed value (max_keys) gives another setup_hash.
		p := e.proof(t)
		ps, err := setuppublic.Decode(p.Setups[0])
		if err != nil {
			t.Fatal(err)
		}
		ps.MaxKeys++
		if p.Setups[0], err = ps.Encode(); err != nil {
			t.Fatal(err)
		}
		wantFail(t, check(e, p, e.options(t)), "s1", "setup", e.pc.hashes["s1"][:8])
	})
	t.Run("a full setup file", func(t *testing.T) {
		// The proof carries public forms only; a file with a private part
		// is not read.
		p := e.proof(t)
		p.Setups = append(p.Setups, mustRead(t, e.pc.path("setups/s1.setup")))
		wantFail(t, check(e, p, e.options(t)), "", "setups", "does not decode")
	})
	t.Run("wrong fee recipient", func(t *testing.T) {
		o := e.options(t)
		if err := o.feeRecipient.UnmarshalText([]byte(fee2)); err != nil {
			t.Fatal(err)
		}
		r := check(e, e.proof(t), o)
		for _, n := range names {
			if l := line(t, r, n, "fee recipients"); r.OK || l.Status != statusFail || !strings.Contains(l.Detail, fee1) {
				t.Errorf("%s fee recipients: %s %s", n, l.Status, l.Detail)
			}
		}
	})
	t.Run("wrong withdrawal credentials", func(t *testing.T) {
		o := e.options(t)
		o.withdrawal[3] ^= 1
		if l := line(t, check(e, e.proof(t), o), "s1", "withdrawal credentials"); l.Status != statusFail || !strings.Contains(l.Detail, "4242") {
			t.Fatalf("%s %s", l.Status, l.Detail)
		}
	})
	t.Run("another chain", func(t *testing.T) {
		o := e.options(t)
		o.chain = "mainnet"
		if l := line(t, check(e, e.proof(t), o), "s1", "chain"); l.Status != statusFail || !strings.Contains(l.Detail, "ci-test") {
			t.Fatalf("%s %s", l.Status, l.Detail)
		}
	})
	t.Run("approver set", func(t *testing.T) {
		p := e.proof(t)
		e.reseal(t, &p.Signers[1], func(id *cloud.Identity) { id.State.ApproverSetHash[0] ^= 1 })
		wantFail(t, check(e, p, e.options(t)), "s2", "approvers", "approver_set_hash")
	})
}

// A signer whose locked group a config update replaced: the values come
// from the signed update with the attested hash, and without that update
// in the file they cannot be shown.
func TestProofVerifyLockedUpdate(t *testing.T) {
	e := newProofEnv(t, newProofCluster(t))
	s, err := setupwire.DecodeSetup(mustRead(t, e.pc.path("setups/s1.setup")))
	if err != nil {
		t.Fatal(err)
	}
	prev, err := s.GroupHash(setupwire.GroupLocked)
	if err != nil {
		t.Fatal(err)
	}
	locked := s.Locked
	var f2 cloud.Address
	if err := f2.UnmarshalText([]byte(fee2)); err != nil {
		t.Fatal(err)
	}
	locked.AllowedFeeRecipients = []cloud.Address{f2}
	body := setupwire.UpdateBody{ClusterID: s.ClusterID, ChainHash: s.Chain.Hash(), Group: setupwire.GroupLocked, Version: 1,
		PrevHash: prev, ActivateAt: uint64(time.Now().Unix()), Locked: &locked}
	if err := body.DrawSalts(rand.Reader); err != nil {
		t.Fatal(err)
	}
	h, err := body.Hash()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := body.Encode()
	if err != nil {
		t.Fatal(err)
	}

	p := e.proof(t)
	for i := range p.Signers {
		e.reseal(t, &p.Signers[i], func(id *cloud.Identity) { id.State.Locked = cloud.ConfigGroup{Version: 1, Hash: h} })
	}
	r := check(e, p, e.options(t))
	if l := line(t, r, "s1", "locked config"); r.OK || l.Status != statusFail || !strings.Contains(l.Detail, "version 1") {
		t.Fatalf("without the update: %s %s", l.Status, l.Detail)
	}
	p.Updates = [][]byte{raw}
	// The update's fee recipient is the one in force, not the setup's.
	r = check(e, p, e.options(t))
	if l := line(t, r, "s1", "fee recipients"); l.Status != statusFail || !strings.Contains(l.Detail, fee2) {
		t.Fatalf("fee recipients under the update: %s %s", l.Status, l.Detail)
	}
	o := e.options(t)
	o.feeRecipient = f2
	if r = check(e, p, o); !r.OK {
		t.Fatalf("with the update:\n%s", reportText(r))
	}
	wantIn(t, line(t, r, "s3", "locked config").Detail, "version 1")
}

func TestProofVerifyOrders(t *testing.T) {
	pc := newProofCluster(t)
	e := newProofEnv(t, pc)
	s1 := mustRead(t, pc.path("setups/s1.setup"))
	// orders replaces the orders of s1 in a fresh proof.
	orders := func(t *testing.T, mine ...[]byte) *proofFile {
		p := e.proof(t)
		h, _ := hex.DecodeString(pc.hashes["s1"])
		keep := mine
		for _, raw := range p.Orders {
			if !bytes.Contains(raw, h) {
				keep = append(keep, raw)
			}
		}
		p.Orders = keep
		return p
	}
	good := signedOrder(t, s1, 1, pc.pks, pc.keys, 0, 1)
	if r := check(e, orders(t, good), e.options(t)); !r.OK {
		t.Fatalf("one order for all keys:\n%s", reportText(r))
	}

	t.Run("no order", func(t *testing.T) {
		wantFail(t, check(e, orders(t), e.options(t)), "s1", "orders", "no import order")
	})
	t.Run("order of another signer", func(t *testing.T) {
		// Its target is another setup_hash, so it is not s1's order.
		s2 := mustRead(t, pc.path("setups/s2.setup"))
		wantFail(t, check(e, orders(t, signedOrder(t, s2, 1, pc.pks, pc.keys, 0, 1)), e.options(t)), "s1", "orders", "no import order")
	})
	t.Run("key count mismatch", func(t *testing.T) {
		// The orders name two of the three keys the signer holds.
		wantFail(t, check(e, orders(t, signedOrder(t, s1, 1, pc.pks[:2], pc.keys, 0, 1)), e.options(t)), "s1", "order keys", "1 of the 3 keys")
		// The orders name a key the signer does not hold.
		four := append(append([]cloud.Pubkey(nil), pc.pks...), testPubkey(4))
		wantFail(t, check(e, orders(t, signedOrder(t, s1, 1, four, pc.keys, 0, 1)), e.options(t)), "s1", "order keys", "name 4 keys")
		// imported_keys of the identity against the attested key list.
		p := e.proof(t)
		e.reseal(t, &p.Signers[0], func(id *cloud.Identity) { id.State.KeyOrigin.Imported = 5 })
		wantFail(t, check(e, p, e.options(t)), "s1", "keys", "imported_keys is 5")
	})
	t.Run("too few signatures", func(t *testing.T) {
		wantFail(t, check(e, orders(t, signedOrder(t, s1, 1, pc.pks, pc.keys, 1)), e.options(t)), "s1", "orders", "approvals_needed is 2")
	})
	t.Run("wrongly signed", func(t *testing.T) {
		// The fourth key is no approver of the setup; it signs as approver 0.
		swapped := []approver{pc.keys[3], pc.keys[1]}
		wantFail(t, check(e, orders(t, signedOrder(t, s1, 1, pc.pks, swapped, 0, 1)), e.options(t)), "s1", "orders", "does not verify")
	})
	t.Run("not an order", func(t *testing.T) {
		p := e.proof(t)
		p.Orders = append(p.Orders, []byte("J\x01 not an order"))
		wantFail(t, check(e, p, e.options(t)), "", "orders", "does not decode")
	})
}

// The setup's allowed_image_measurements must all be published images.
func TestProofVerifyAllowedImages(t *testing.T) {
	fc := newFakeClusterWith(t, "mainnet", 0, "## ci-test, prod images\nallowed_image_measurements = azure 0x"+testAzureIm+"\n")
	e := newProofEnv(t, noKeys(t, fc))
	o := e.options(t)
	r := check(e, e.proof(t), o)
	for _, n := range names {
		if l := line(t, r, n, "allowed images"); r.OK || l.Status != statusFail || !strings.Contains(l.Detail, testAzureIm[:16]) {
			t.Errorf("%s allowed images: %s %s", n, l.Status, l.Detail)
		}
		// These signers hold no keys and the proof has no orders.
		if l := line(t, r, n, "orders"); l.Status != statusInfo {
			t.Errorf("%s orders: %s %s", n, l.Status, l.Detail)
		}
	}
	m, _ := hex.DecodeString(testAzureIm)
	o.published = append(o.published, proofdoc.Image{Label: "azure test", Platform: proofdoc.Azure, Measurement: m})
	if r = check(e, e.proof(t), o); !r.OK || !strings.Contains(line(t, r, "s1", "allowed images").Detail, "azure test") {
		t.Fatalf("with the image published:\n%s", reportText(r))
	}
}

// The command: files in, report out, exit status by the result.
func TestProofVerifyCommand(t *testing.T) {
	pc := newProofCluster(t)
	e := newProofEnv(t, pc)
	ch, proof := pc.path("challenge.json"), pc.path("proof.json")
	list := writeFile(t, pc.path("published.txt"), "## ci-test, prod images\nallowed_image_measurements = azure 0x"+testAzureIm+"\n")
	args := []string{"proof-verify", "-challenge", ch, "-proof", proof, "-measurements", list, "-chain", "ci-test",
		"-keys", pc.keysFile, "-layout", pc.layoutFile,
		"-fee-recipient", fee1, "-withdrawal-address", wcAddr, "-allow-dev"}
	out := mustTool(t, args...)
	wantIn(t, out, "RESULT: OK", "signer 2 (dev, share index 2)", "dev platform", pc.pks[2].String(), "Limits",
		"cluster 1 (2-of-3)", "keys proven held as declared: 3 of 3")
	if count(out, `^\s+FAIL `) != 0 {
		t.Fatalf("FAIL lines in a passing report:\n%s", out)
	}

	var rep proofReport
	if err := json.Unmarshal([]byte(mustTool(t, append(args, "-json")...)), &rep); err != nil {
		t.Fatal(err)
	}
	if !rep.OK || len(rep.Signers) != 3 || len(rep.Signers[1].Pubkeys) != 3 || len(rep.Limits) == 0 || rep.Signers[1].Name != "signer 2" ||
		len(rep.Keys.Proven) != 3 || len(rep.Keys.Clusters) != 1 || rep.Keys.Clusters[0].Signers[2].ShareIndex != 3 {
		t.Fatalf("json report %+v", rep)
	}

	// Without -allow-dev a dev document fails, and the command with it.
	out = failTool(t, args[:len(args)-1]...)
	wantIn(t, out, "RESULT: FAIL", "proves nothing")
	// The default fee recipient is Lido's mainnet vault, not the test's.
	out = failTool(t, "proof-verify", "-challenge", ch, "-proof", proof, "-measurements", list, "-chain", "ci-test", "-keys", pc.keysFile, "-layout", pc.layoutFile, "-withdrawal-address", wcAddr, "-allow-dev")
	wantIn(t, out, "FAIL  fee recipients", strings.ToLower("0x388C818CA8B9251b393131C08a736A67ccB19297"))
	// -now before the proof was made: a time in the future is refused.
	out = failTool(t, append(args, "-now", e.ch.Created.Add(-time.Hour).Format(time.RFC3339))...)
	wantIn(t, out, "FAIL  fresh")

	wantIn(t, failTool(t, "proof-verify", "-challenge", ch, "-proof", proof, "-keys", pc.keysFile, "-layout", pc.layoutFile), "-release or -measurements")
	wantIn(t, failTool(t, "proof-verify", "-proof", proof, "-measurements", list), "-challenge and -proof are required")
	// The verifier's own facts are required: without them the proof would
	// decide what it has to show.
	wantIn(t, failTool(t, "proof-verify", "-challenge", ch, "-proof", proof, "-measurements", list, "-layout", pc.layoutFile), "-keys and -layout are required")
	wantIn(t, failTool(t, "proof-verify", "-challenge", ch, "-proof", proof, "-measurements", list, "-keys", pc.keysFile), "-keys and -layout are required")
	wantIn(t, failTool(t, append(args, "-layout", writeFile(t, pc.path("bad-layout.txt"), "2-of-4\n"))...), "layout, line 1")
	wantIn(t, failTool(t, append(args, "-keys", writeFile(t, pc.path("bad-keys.txt"), "0x1234\n"))...), "keys, line 1")

	// A key of the staking module that the proof does not show fails the
	// command; -allow-unproven turns it into a warning.
	other := dealProofKey(t, 2, 3).pk
	more := writeFile(t, pc.path("more-keys.txt"), string(mustRead(t, pc.keysFile))+other.String()+"\n")
	out = failTool(t, append(args, "-keys", more)...)
	wantIn(t, out, "FAIL  keys: 1 of the 4 keys of the key list are not proven: "+other.String(), "keys missing or failed: 1", "RESULT: FAIL")
	out = mustTool(t, append(args, "-keys", more, "-allow-unproven")...)
	wantIn(t, out, "WARN  keys: 1 of the 4 keys", "keys proven held as declared: 3 of 4", "RESULT: OK (1 warning): 3 of 4 keys proven, 0 shown but not proven, 1 missing or failed")
	// The declared layout is the verifier's: another one fails.
	out = failTool(t, append(args, "-layout", writeFile(t, pc.path("layout-34.txt"), "3-of-4\n"))...)
	wantIn(t, out, "FAIL  layout: declared 3-of-4: no cluster of the proof matches it", "no declared cluster is left")

	// rv-hhse.6: -allow-dev exists in a test build only. Without the test
	// hook the command does not know the flag, and no file of the released
	// program names it.
	hook := proofTestFlags
	proofTestFlags = nil
	wantIn(t, failTool(t, args...), "flag provided but not defined: -allow-dev")
	wantIn(t, failTool(t, args[:len(args)-1]...), "RESULT: FAIL", "proves nothing")
	proofTestFlags = hook
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) < 10 {
		t.Fatal(err)
	}
	for _, f := range files {
		if !strings.HasSuffix(f, "_test.go") && bytes.Contains(mustRead(t, f), []byte("allow-dev")) {
			t.Errorf("%s, a file of the released program, names allow-dev", f)
		}
	}
	wantIn(t, failTool(t, append(args, "-fee-recipient", "0x1234")...), "-fee-recipient")
	wantIn(t, failTool(t, append(args, "-chain", "nonet")...), "-chain")
}

// -release reads the measurements from the release's notes on GitHub. It
// can be given more than once and with -measurements: the list is the union.
func TestProofVerifyRelease(t *testing.T) {
	const (
		cce   = "82e1d062c06fb52c9a174c796ae225679a8d5d0717c995a34686fab0b8fde7e4" // v0.1.0 mainnet prod, Azure
		rc3   = "3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"
		local = "f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1"
	)
	bodies := map[string]string{
		"v0.1.0":      string(mustRead(t, "../../../attestation-verify/proofdoc/testdata/release-v0.1.0.md")),
		"v0.1.0-rc.3": "## Measurements\n\n### mainnet, prod images\n\n```\nallowed_image_measurements = azure 0x" + rc3 + "\n```\n",
	}
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Path)
		tag, ok := strings.CutPrefix(r.URL.Path, "/repos/lidofinance/tee-signer/releases/tags/")
		if body, known := bodies[tag]; ok && known {
			json.NewEncoder(w).Encode(map[string]any{"tag_name": tag, "body": body})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	old := releaseAPI
	releaseAPI = srv.URL
	t.Cleanup(func() { releaseAPI = old })

	images, err := releaseImages(context.Background(), "v0.1.0", "mainnet")
	if err != nil || len(images) != 6 || images[0].Platform != proofdoc.Nitro || images[0].Label != "v0.1.0 mainnet, prod images" {
		t.Fatalf("%d images, %v; asked %v", len(images), err, asked)
	}
	if _, err := releaseImages(context.Background(), "v9.9.9", "mainnet"); err == nil {
		t.Fatal("a release that does not exist gave a list")
	}
	if _, err := releaseImages(context.Background(), "../../v0.1.0", "mainnet"); err == nil || len(asked) != 2 {
		t.Fatalf("a tag with a path: %v; asked %v", err, asked)
	}

	// A proof whose setup allows one image of each of two releases and one
	// of a local list. Its test chain is not mainnet, so the command fails
	// on the chain lines only.
	var extra string
	for _, m := range []string{cce, rc3, local} {
		extra += "allowed_image_measurements = azure 0x" + m + "\n"
	}
	fc := newFakeClusterWith(t, "mainnet", 0, extra)
	newProofEnv(t, noKeys(t, fc))
	someKey := writeFile(t, fc.path("keys.txt"), dealProofKey(t, 2, 3).pk.String()+"\n")
	layout := writeFile(t, fc.path("layout.txt"), "2-of-3\n")
	list := writeFile(t, fc.path("published.txt"), "## mainnet, prod images\nallowed_image_measurements = azure 0x"+local+"\n")
	run := func(sources ...string) *proofReport {
		t.Helper()
		out, err := tool(t, append([]string{"proof-verify", "-challenge", fc.path("challenge.json"), "-proof", fc.path("proof.json"),
			"-keys", someKey, "-layout", layout, "-fee-recipient", fee1, "-withdrawal-address", wcAddr, "-allow-dev", "-json"}, sources...)...)
		if err == nil {
			t.Fatalf("a ci-test setup passed as mainnet:\n%s", out)
		}
		var rep proofReport
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return &rep
	}
	rep := run("-release", "v0.1.0", "-release", "v0.1.0-rc.3", "-measurements", list)
	for _, n := range names {
		if l := line(t, rep, n, "chain"); l.Status != statusFail || !strings.Contains(l.Detail, "ci-test") {
			t.Errorf("%s chain: %s %s", n, l.Status, l.Detail)
		}
		l := line(t, rep, n, "allowed images")
		if l.Status != statusOK {
			t.Fatalf("%s allowed images: %s %s", n, l.Status, l.Detail)
		}
		for _, label := range []string{"v0.1.0 mainnet, prod images", "v0.1.0-rc.3 mainnet, prod images", list + " mainnet, prod images"} {
			if !strings.Contains(l.Detail, label) {
				t.Errorf("%s allowed images: no %q in %q", n, label, l.Detail)
			}
		}
	}
	// One source less: its image is not published.
	for missing, sources := range map[string][]string{
		rc3:   {"-release", "v0.1.0", "-measurements", list},
		cce:   {"-release", "v0.1.0-rc.3", "-measurements", list},
		local: {"-release", "v0.1.0-rc.3", "-release", "v0.1.0"},
	} {
		if l := line(t, run(sources...), "s1", "allowed images"); l.Status != statusFail || !strings.Contains(l.Detail, "1 of 3") || !strings.Contains(l.Detail, missing[:16]) {
			t.Errorf("without the source of %s: %s %s", missing[:8], l.Status, l.Detail)
		}
	}
	// A release that does not exist stops the command.
	wantIn(t, failTool(t, "proof-verify", "-challenge", fc.path("challenge.json"), "-proof", fc.path("proof.json"), "-keys", someKey, "-layout", layout, "-release", "v0.1.0", "-release", "v9.9.9"), "v9.9.9")
}

// reviewOrder is an import order with a split of the caller's choice,
// signed by the operator's approvers: the operator can make any such order.
func reviewOrder(t *testing.T, raw []byte, tt, n, idx uint8, pks []cloud.Pubkey, keys []approver) []byte {
	t.Helper()
	s, err := setupwire.DecodeSetup(raw)
	if err != nil {
		t.Fatal(err)
	}
	h, _ := s.Hash()
	o := &importorder.Order{Body: importorder.Body{ClusterID: s.ClusterID, ChainHash: s.Chain.Hash(), Target: h,
		NotAfter: uint64(time.Now().Add(time.Hour).Unix()), T: tt, N: n, ShareIndex: idx}}
	for _, pk := range pks {
		o.Body.Validators = append(o.Body.Validators, importorder.Entry{Pubkey: pk, CommitmentsHash: [32]byte{0xc0, pk[1]}})
	}
	body, err := o.Body.Encode()
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range []int{0, 1} {
		o.Approvals = append(o.Approvals, setupwire.Approval{Position: uint8(i), Signature: importorder.SignBody(approverKey(t, keys[i]), body)})
	}
	enc, err := o.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return enc
}

// A signer cannot be left out: n is the verifier's (the declared layout),
// the threshold comes from the commitments, and a share index is the place
// of an attested share key on the committed polynomial. The orders of the
// proof, which the operator's approvers sign, decide none of it.
func TestProofVerifyDroppedSigner(t *testing.T) {
	e := newProofEnv(t, newProofCluster(t))
	keysFail := func(t *testing.T, r *proofReport, detail string) {
		t.Helper()
		if r.OK {
			t.Fatalf("the proof passed:\n%s", reportText(r))
		}
		for _, c := range r.Checks {
			if c.Check == "keys" && c.Status == statusFail && strings.Contains(c.Detail, detail) {
				return
			}
		}
		t.Fatalf("no keys FAIL with %q in:\n%s", detail, reportText(r))
	}

	t.Run("signer left out", func(t *testing.T) {
		p := e.proof(t)
		p.Signers = p.Signers[:2]
		r := check(e, p, e.options(t))
		keysFail(t, r, "cluster 1 (2-of-3): share index 3 is shown by no signer that passed: 3 keys")
		keysFail(t, r, "3 of the 3 keys of the key list are not proven")
		p = e.proof(t)
		p.Signers = p.Signers[1:]
		keysFail(t, check(e, p, e.options(t)), "share index 1 is shown by no signer")
	})
	// rv-hhse.1: signer 3 left out; signer 2 shows an extra order at index
	// 3, signed now by the operator's approvers.
	t.Run("extra order for the missing index", func(t *testing.T) {
		p := e.proof(t)
		p.Signers = p.Signers[:2]
		p.Orders = append(p.Orders, reviewOrder(t, mustRead(t, e.pc.path("setups/s2.setup")), 2, 3, 3, e.pc.pks[:1], e.pc.keys))
		keysFail(t, check(e, p, e.options(t)), "share index 3 is shown by no signer")
	})
	// rv-hhse.2: signer 3 left out; the orders of signers 1 and 2 are
	// replaced by re-signed 2 of 2 orders.
	t.Run("orders re-signed for a smaller n", func(t *testing.T) {
		p := e.proof(t)
		p.Signers = p.Signers[:2]
		p.Orders = [][]byte{
			reviewOrder(t, mustRead(t, e.pc.path("setups/s1.setup")), 2, 2, 1, e.pc.pks, e.pc.keys),
			reviewOrder(t, mustRead(t, e.pc.path("setups/s2.setup")), 2, 2, 2, e.pc.pks, e.pc.keys),
		}
		keysFail(t, check(e, p, e.options(t)), "share index 3 is shown by no signer")
	})
	// rv-hhse.5: all three signers shown, but no validator has all its
	// shares in the proof: signer 2 lacks the first key, signer 3 the last.
	t.Run("keys spread unevenly", func(t *testing.T) {
		p := e.proof(t)
		for i, drop := range map[int]int{1: 0, 2: 2} {
			keys, _ := wire.DecodeKeys(p.Signers[i].Keys)
			p.Signers[i].Keys = wire.EncodeKeys(slices.Delete(keys, drop, drop+1))
			e.reseal(t, &p.Signers[i], func(id *cloud.Identity) { id.State.KeyOrigin.Imported = 2 })
		}
		r := check(e, p, e.options(t))
		keysFail(t, r, "share index 2 is shown by no signer that passed: 1 key, first "+e.pc.pks[0].String())
		keysFail(t, r, "share index 3 is shown by no signer that passed: 1 key, first "+e.pc.pks[2].String())
		keysFail(t, r, "2 of the 3 keys of the key list are not proven")
		if len(r.Keys.Proven) != 1 || r.Keys.Proven[0] != e.pc.pks[1].String() {
			t.Fatalf("proven %v", r.Keys.Proven)
		}
	})
	t.Run("signer that fails does not count", func(t *testing.T) {
		// Signer 2 is in the file, but its identity is edited.
		p := e.proof(t)
		id, _ := wire.DecodeIdentity(p.Signers[1].Identity)
		id.State.KeyReleaseHash = cloud.Root{0xff}
		p.Signers[1].Identity, _ = wire.EncodeIdentity(id)
		keysFail(t, check(e, p, e.options(t)), "share index 2 is shown by no signer")
	})
	t.Run("a setting that fails does not hide the keys", func(t *testing.T) {
		// A wrong fee recipient fails the signers; their keys are still
		// shown, so the report does not call every key unproven too.
		o := e.options(t)
		o.feeRecipient[0] ^= 1
		r := check(e, e.proof(t), o)
		if l := line(t, r, "", "keys"); r.OK || l.Status != statusOK {
			t.Fatalf("keys: %s %s", l.Status, l.Detail)
		}
	})
	t.Run("no commitments in the proof", func(t *testing.T) {
		p := e.proof(t)
		p.Commitments = nil
		keysFail(t, check(e, p, e.options(t)), "no commitments in the proof")
	})
	t.Run("commitments of a higher threshold", func(t *testing.T) {
		// The operator pads the commitments to pass a 3 of 3 declaration.
		p := e.proof(t)
		for i := range p.Commitments {
			p.Commitments[i] = append(p.Commitments[i], cloud.Pubkey{0xc0})
		}
		keysFail(t, check(e, p, e.options(t)), "identity")
	})
	t.Run("another layout declared", func(t *testing.T) {
		o := e.options(t)
		o.layout = []layoutEntry{{kindThreshold, 3, 4}}
		r := check(e, e.proof(t), o)
		if l := line(t, r, "", "layout"); r.OK || l.Status != statusFail {
			t.Fatalf("layout: %s %s", l.Status, l.Detail)
		}
	})
	t.Run("prod chain rule", func(t *testing.T) {
		// 2 of 3 is fine on a test chain and refused on mainnet.
		o := e.options(t)
		o.chain = "mainnet"
		r := check(e, e.proof(t), o)
		found := false
		for _, c := range r.Checks {
			found = found || c.Check == "layout" && c.Status == statusFail && strings.Contains(c.Detail, "declared 2-of-3") && strings.Contains(c.Detail, "prod chain")
		}
		if !found {
			t.Fatalf("no prod chain FAIL:\n%s", reportText(r))
		}
	})
}

// rv-hhse.8: an order signed before the approvers were rotated stays
// valid: it is held to the approver set in force when it was signed, found
// by walking the attested chain of locked updates back to the setup.
func TestProofVerifyOrdersAfterRotation(t *testing.T) {
	e := newProofEnv(t, newProofCluster(t))
	s, err := setupwire.DecodeSetup(mustRead(t, e.pc.path("setups/s1.setup")))
	if err != nil {
		t.Fatal(err)
	}
	// Two locked updates: version 1 rotates the approvers to keys 2, 3 and
	// 4 of the test; version 2 changes nothing more.
	prev, err := s.GroupHash(setupwire.GroupLocked)
	if err != nil {
		t.Fatal(err)
	}
	locked := s.Locked
	locked.Approvers = setupwire.ApproverSet{ApprovalsNeeded: 2}
	for _, a := range e.pc.keys[1:4] {
		locked.Approvers.Keys = append(locked.Approvers.Keys, [32]byte(approverKey(t, a).Public().(ed25519.PublicKey)))
	}
	var bodies [][]byte
	var last [32]byte
	for v := uint64(1); v <= 2; v++ {
		l := locked
		body := setupwire.UpdateBody{ClusterID: s.ClusterID, ChainHash: s.Chain.Hash(), Group: setupwire.GroupLocked, Version: v,
			PrevHash: prev, ActivateAt: uint64(time.Now().Unix()), Locked: &l}
		if err := body.DrawSalts(rand.Reader); err != nil {
			t.Fatal(err)
		}
		raw, err := body.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if prev, err = body.Hash(); err != nil {
			t.Fatal(err)
		}
		bodies, last = append(bodies, raw), prev
	}
	rotated := func(t *testing.T) *proofFile {
		p := e.proof(t)
		for i := range p.Signers {
			e.reseal(t, &p.Signers[i], func(id *cloud.Identity) {
				id.State.Locked = cloud.ConfigGroup{Version: 2, Hash: last}
				id.State.ApproverSetHash = locked.Approvers.Hash()
			})
		}
		p.Updates = bodies
		return p
	}
	// The orders of the proof carry signatures of the setup's approvers 0
	// and 1, the set before the rotation.
	r := check(e, rotated(t), e.options(t))
	if !r.OK {
		t.Fatalf("orders signed before the rotation fail:\n%s", reportText(r))
	}
	wantIn(t, line(t, r, "s1", "orders").Detail, "an earlier approver set")
	// Without the body of version 1 the chain does not reach the setup:
	// the older sets are not known, and the orders fail.
	p := rotated(t)
	p.Updates = bodies[1:]
	r = check(e, p, e.options(t))
	if l := line(t, r, "s1", "orders"); r.OK || l.Status != statusFail || !strings.Contains(l.Detail, "version 1") {
		t.Fatalf("%s %s", l.Status, l.Detail)
	}
	// A key that was never an approver signs nothing valid.
	p = rotated(t)
	outsider := approvers(t, t.TempDir(), 2)
	p.Orders = append(p.Orders, signedOrder(t, mustRead(t, e.pc.path("setups/s1.setup")), 1, e.pc.pks, outsider, 0, 1))
	if l := line(t, check(e, p, e.options(t)), "s1", "orders"); l.Status != statusFail || !strings.Contains(l.Detail, "does not verify") {
		t.Fatalf("%s %s", l.Status, l.Detail)
	}
}

// rv-d11u.3: a dv_share runner lists each share under the share's own key
// (tee-signer/server, importKey), so the keys of its attested list are
// share keys. The report must not call them validator keys, in the text
// or in the JSON.
func TestProofVerifyDVShareSignerListsShareKeys(t *testing.T) {
	e := newProofEnv(t, newProofCluster(t))
	p := e.proof(t)
	// Signer 3 is a dv_share signer: its setup says so, and its identity
	// names that setup.
	ps, err := setuppublic.Decode(p.Setups[2])
	if err != nil {
		t.Fatal(err)
	}
	ps.SigningMode = setupwire.SigningModeDVShare
	if p.Setups[2], err = ps.Encode(); err != nil {
		t.Fatal(err)
	}
	h, err := ps.Hash()
	if err != nil {
		t.Fatal(err)
	}
	e.reseal(t, &p.Signers[2], func(id *cloud.Identity) { id.State.SetupHash = h })
	keys, _ := wire.DecodeKeys(p.Signers[2].Keys)

	r := check(e, p, e.options(t))
	dv, th := r.Signers[2], r.Signers[0]
	if len(dv.Pubkeys) != 0 || len(dv.SharePubkeys) != 3 || dv.SharePubkeys[0] != keys[0].Pubkey.String() {
		t.Errorf("dv_share signer: validator_pubkeys %v, share_pubkeys %v", dv.Pubkeys, dv.SharePubkeys)
	}
	// A threshold signer is as before.
	if len(th.Pubkeys) != 3 || len(th.SharePubkeys) != 0 || th.Pubkeys[0] != e.pc.pks[0].String() {
		t.Errorf("threshold signer: validator_pubkeys %v, share_pubkeys %v", th.Pubkeys, th.SharePubkeys)
	}

	text := reportText(r)
	blocks := strings.Split(text, "\nsigner ")
	if len(blocks) != 4 {
		t.Fatalf("%d signer blocks", len(blocks)-1)
	}
	third := strings.Split(blocks[3], "\nClusters and keys")[0]
	if strings.Contains(third, "validator keys proven") || !strings.Contains(third, "share keys attested loaded (dv_share; not validator keys): 3\n    "+keys[0].Pubkey.String()) {
		t.Errorf("the dv_share signer's block:\n%s", third)
	}
	if !strings.Contains(blocks[1], "  validator keys proven loaded: 3\n    "+e.pc.pks[0].String()) || strings.Contains(blocks[1], "share keys attested") {
		t.Errorf("a threshold signer's block changed:\n%s", blocks[1])
	}

	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var back struct {
		Signers []struct {
			Signer    string   `json:"signer"`
			Validator []string `json:"validator_pubkeys"`
			Share     []string `json:"share_pubkeys"`
			Unknown   []string `json:"unclassified_pubkeys"`
		} `json:"signers"`
	}
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if s := back.Signers[2]; s.Validator == nil || len(s.Validator) != 0 || len(s.Share) != 3 || s.Unknown == nil || len(s.Unknown) != 0 {
		t.Errorf("JSON of the dv_share signer: %+v", s)
	}
	if s := back.Signers[0]; len(s.Validator) != 3 || s.Share == nil || len(s.Share) != 0 {
		t.Errorf("JSON of a threshold signer: %+v", s)
	}

	// Without the signer's setup the proof does not say which kind its
	// keys are: they are in neither list.
	p = e.proof(t)
	p.Setups = p.Setups[:2]
	r = check(e, p, e.options(t))
	if s := r.Signers[2]; len(s.Pubkeys) != 0 || len(s.SharePubkeys) != 0 || len(s.UnclassifiedPubkeys) != 3 {
		t.Errorf("no setup: %v, %v, %v", s.Pubkeys, s.SharePubkeys, s.UnclassifiedPubkeys)
	}
	wantIn(t, reportText(r), "keys attested loaded, validator or share keys not known without the setup: 3")
}

// signerBlock is the part of the text report for the signer at place n.
func signerBlock(t *testing.T, r *proofReport, n int) string {
	t.Helper()
	blocks := strings.Split(reportText(r), "\nsigner ")
	if n >= len(blocks) {
		t.Fatalf("no block for signer %d", n)
	}
	return strings.Split(blocks[n], "\nClusters and keys")[0]
}

// asDVShare makes the signer at index i of p a dv_share signer: its setup
// says so, and its identity names that setup.
func (e *proofEnv) asDVShare(t *testing.T, p *proofFile, i int) {
	t.Helper()
	ps, err := setuppublic.Decode(p.Setups[i])
	if err != nil {
		t.Fatal(err)
	}
	ps.SigningMode = setupwire.SigningModeDVShare
	if p.Setups[i], err = ps.Encode(); err != nil {
		t.Fatal(err)
	}
	h, err := ps.Hash()
	if err != nil {
		t.Fatal(err)
	}
	e.reseal(t, &p.Signers[i], func(id *cloud.Identity) { id.State.SetupHash = h })
}

// rv-d11u.3: the label of a signer's key list comes from its signing mode,
// not from which list holds keys. A dv_share signer without keys, or whose
// key attestation failed, has no "validator keys" line; a signer without
// its setup in the proof is "not known" even with no keys.
func TestProofVerifyKeyLabelFollowsTheSigningMode(t *testing.T) {
	e := newProofEnv(t, newProofCluster(t))
	const share, validator, unknown = "share keys attested loaded (dv_share; not validator keys): ", "validator keys proven loaded: ", "keys attested loaded, validator or share keys not known without the setup: "
	want := func(t *testing.T, block, label string, n int) {
		t.Helper()
		for _, l := range []string{share, validator, unknown} {
			if has := strings.Contains(block, "  "+l); has != (l == label) {
				t.Errorf("label %q present %v, want only %q:\n%s", l, has, label, block)
			}
		}
		if !strings.Contains(block, fmt.Sprintf("  %s%d", label, n)) {
			t.Errorf("want %q with %d keys:\n%s", label, n, block)
		}
	}

	t.Run("dv_share signer without keys", func(t *testing.T) {
		p := e.proof(t)
		e.asDVShare(t, p, 2)
		p.Signers[2].Keys = wire.EncodeKeys(nil)
		e.reseal(t, &p.Signers[2], func(id *cloud.Identity) { id.State.KeyOrigin.Imported = 0 })
		r := check(e, p, e.options(t))
		if l := line(t, r, "s3", "keys"); l.Status != statusOK {
			t.Fatalf("keys: %s %s", l.Status, l.Detail)
		}
		want(t, signerBlock(t, r, 3), share, 0)
		want(t, signerBlock(t, r, 1), validator, 3)
	})
	t.Run("dv_share signer whose key attestation failed", func(t *testing.T) {
		p := e.proof(t)
		e.asDVShare(t, p, 2)
		keys, _ := wire.DecodeKeys(p.Signers[2].Keys)
		p.Signers[2].Keys = wire.EncodeKeys(keys[:2]) // the document binds three
		r := check(e, p, e.options(t))
		if l := line(t, r, "s3", "keys"); l.Status != statusFail {
			t.Fatalf("keys: %s %s", l.Status, l.Detail)
		}
		want(t, signerBlock(t, r, 3), share, 0)
	})
	t.Run("threshold signer whose key attestation failed", func(t *testing.T) {
		p := e.proof(t)
		keys, _ := wire.DecodeKeys(p.Signers[0].Keys)
		p.Signers[0].Keys = wire.EncodeKeys(keys[:2])
		want(t, signerBlock(t, check(e, p, e.options(t)), 1), validator, 0)
	})
	t.Run("no setup, no keys", func(t *testing.T) {
		p := e.proof(t)
		p.Setups = p.Setups[:2]
		p.Signers[2].Keys = wire.EncodeKeys(nil)
		e.reseal(t, &p.Signers[2], func(id *cloud.Identity) { id.State.KeyOrigin.Imported = 0 })
		want(t, signerBlock(t, check(e, p, e.options(t)), 3), unknown, 0)
	})
	t.Run("attestation failed", func(t *testing.T) {
		// Nothing of the signer is proven, its setup included.
		p := e.proof(t)
		id, _ := wire.DecodeIdentity(p.Signers[1].Identity)
		id.State.KeyReleaseHash = cloud.Root{0xff}
		p.Signers[1].Identity, _ = wire.EncodeIdentity(id)
		want(t, signerBlock(t, check(e, p, e.options(t)), 2), unknown, 0)
	})
}

// rv-d11u.4: a signing mode this tool does not know is not threshold. The
// public form refuses it; behind that, such a signer's keys are in no
// validator list and count for nothing.
func TestProofVerifyUnknownSigningMode(t *testing.T) {
	e := newProofEnv(t, newProofCluster(t))

	t.Run("a setup with a bad mode byte is refused", func(t *testing.T) {
		p := e.proof(t)
		// signing_mode is the last of the public leaves, the byte before
		// the salts: 1 kind byte and 146 bytes of the leaves before it.
		const at = 147
		raw := bytes.Clone(p.Setups[0])
		if raw[at] != byte(setupwire.SigningModeThreshold) {
			t.Fatalf("byte %d of the public setup is %d, not the signing mode", at, raw[at])
		}
		for _, mode := range []byte{0, 4, 9, 0xff} {
			raw[at] = mode
			if _, err := setuppublic.Decode(raw); err == nil {
				t.Errorf("mode byte %d: the public setup decodes", mode)
			}
			p.Setups[0] = bytes.Clone(raw)
			r := check(e, p, e.options(t))
			if l := line(t, r, "", "setups"); r.OK || l.Status != statusFail || !strings.Contains(l.Detail, "does not decode") {
				t.Errorf("mode byte %d: setups %s %s", mode, l.Status, l.Detail)
			}
			if l := line(t, r, "s1", "setup"); l.Status != statusFail {
				t.Errorf("mode byte %d: signer 1 setup %s %s", mode, l.Status, l.Detail)
			}
			if s := r.Signers[0]; len(s.Pubkeys) != 0 || len(s.UnclassifiedPubkeys) != 3 {
				t.Errorf("mode byte %d: validator_pubkeys %v", mode, s.Pubkeys)
			}
		}
	})
	t.Run("kind", func(t *testing.T) {
		for mode, want := range map[setupwire.SigningMode]string{setupwire.SigningModeThreshold: kindThreshold, setupwire.SigningModeSingle: kindSingle,
			setupwire.SigningModeDVShare: kindDVShare, 0: kindUnknown, 4: kindUnknown, 9: kindUnknown} {
			if got := kindOf(mode); got != want {
				t.Errorf("kindOf(%d) = %q, want %q", mode, got, want)
			}
		}
		if _, err := parseProofLayout(kindUnknown + " 3-of-4"); err == nil {
			t.Error("a layout line can name the unknown kind")
		}
	})
	t.Run("key check", func(t *testing.T) {
		// Four signers with all shares of a key, as a 3-of-4 cluster
		// would show it, but their mode is not one this tool knows.
		a := dealProofKey(t, 3, 4)
		kc := newKeysCase("3-of-4", a)
		for n := 1; n <= 4; n++ {
			kc.holder(n, 1, setupwire.SigningMode(9), n, a)
		}
		res, l := kc.run()
		wantLines(t, l, "signing_mode this tool does not know", "declared 3-of-4: no cluster of the proof matches it", "1 of the 1 keys of the key list are not proven")
		if len(res.Proven) != 0 || len(res.Shown) != 0 || len(res.Unproven) != 1 {
			t.Fatalf("proven %v, shown %v, unproven %v", res.Proven, res.Shown, res.Unproven)
		}
		// Next to a good cluster it takes nothing away and adds nothing.
		kc = newKeysCase("3-of-4", a)
		for n := 1; n <= 4; n++ {
			kc.holder(n, 1, modeTh, n, a)
			kc.holder(n+4, 2, setupwire.SigningMode(9), n, a)
		}
		res, l = kc.run()
		wantLines(t, l, "signing_mode this tool does not know")
		if len(res.Proven) != 1 {
			t.Fatalf("proven %v", res.Proven)
		}
	})
	t.Run("signer report", func(t *testing.T) {
		// Past the decoder: a setup value with mode 9 handed to the
		// signer check directly.
		p := e.proof(t)
		ps, err := setuppublic.Decode(p.Setups[0])
		if err != nil {
			t.Fatal(err)
		}
		ps.SigningMode = 9
		id, _ := wire.DecodeIdentity(p.Signers[0].Identity)
		m := &materials{setups: map[[32]byte]*setuppublic.Setup{[32]byte(id.State.SetupHash): ps}}
		nonce, _ := e.ch.nonceBytes()
		rep, shows := e.options(t).verifySigner(context.Background(), &e.ch, nonce, 1, &p.Signers[0], m, map[string]string{})
		if len(rep.Pubkeys) != 0 || len(rep.SharePubkeys) != 0 || len(rep.UnclassifiedPubkeys) != 3 {
			t.Errorf("validator %v, share %v, unclassified %v", rep.Pubkeys, rep.SharePubkeys, rep.UnclassifiedPubkeys)
		}
		if shows != nil && kindOf(shows.mode) != kindUnknown {
			t.Errorf("the signer goes to the key check as %s", kindOf(shows.mode))
		}
		text := reportText(&proofReport{Signers: []signerReport{rep}})
		if strings.Contains(text, "validator keys proven") || !strings.Contains(text, "keys attested loaded, signing mode not known to this tool: 3") {
			t.Errorf("report:\n%s", text)
		}
	})
}
