package setuppublic

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/lidofinance/tee-signer/devkit/fuzzcheck"
	"github.com/lidofinance/tee-signer/governance/setupwire"
)

// samples are the golden setups of package setupwire (its testdata): one
// or two per platform.
func samples(t testing.TB) map[string]*setupwire.Setup {
	t.Helper()
	files, err := filepath.Glob("../setupwire/testdata/setup-*.bin")
	if err != nil || len(files) < 4 {
		t.Fatalf("%d golden setups, %v", len(files), err)
	}
	out := map[string]*setupwire.Setup{}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		s, err := setupwire.DecodeSetup(raw)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		out[strings.TrimSuffix(filepath.Base(f), ".bin")] = s
	}
	return out
}

func must1[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// privateParts are the values of s's private part, each as the bytes a
// setup carries: the names, every string of the stores and the key
// release, the client CA certificates, the platform salt, and the private
// part as a whole.
func privateParts(t *testing.T, s *setupwire.Setup) map[string][]byte {
	t.Helper()
	p := &s.Platform
	out := map[string][]byte{"signer_name": []byte(s.SignerName), "platform_salt": s.PlatformSalt[:], "private part": must1(s.PrivateBytes())}
	for i, ca := range p.AllowedClientCA {
		out["allowed_client_ca "+string(rune('0'+i))] = ca
	}
	stores := map[string]*setupwire.Store{"slashing_log_store": &p.SlashingLogStore, "encrypted_state_store": p.EncryptedStateStore}
	for name, st := range stores {
		if st == nil {
			continue
		}
		for k, v := range map[string]string{"bucket": st.Bucket, "region": st.Region, "account": st.Account, "container": st.Container,
			"subscription": st.Subscription, "resource_group": st.ResourceGroup, "dir": st.Dir} {
			out[name+"."+k] = []byte(v)
		}
	}
	k := &p.SealingKeyRelease
	for name, v := range map[string]string{"region": k.Region, "kms_key_id": k.KMSKeyID, "maa_endpoint": k.MAAEndpoint, "akv_endpoint": k.AKVEndpoint,
		"kid": k.KID, "wif_provider": k.WIFProvider, "kms_key": k.KMSKey, "attest_audience": k.AttestAudience} {
		out["sealing_key_release."+name] = []byte(v)
	}
	for name, v := range out {
		if len(v) == 0 {
			delete(out, name)
		}
	}
	return out
}

// The public form of every sample setup (nitro, azure, gcp and dev) gives
// the setup_hash of the full setup, and so do its bytes read back.
func TestPublicSetupSameHash(t *testing.T) {
	platforms := map[setupwire.Platform]bool{}
	for name, s := range samples(t) {
		want := must1(s.Hash())
		pub := must1(Of(s))
		enc := must1(pub.Encode())
		got, err := Decode(enc)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for what, p := range map[string]*Setup{"made": pub, "read back": got} {
			if h := must1(p.Hash()); h != want {
				t.Errorf("%s, %s: setup_hash %x, the full setup's is %x", name, what, h, want)
			}
			if must1(p.PolicyRoot()) != must1(s.PolicyRoot()) || p.PlatformCommitment != must1(s.PlatformCommitment()) {
				t.Errorf("%s, %s: policy_root or platform_commitment differs", name, what)
			}
			for _, g := range []setupwire.Group{setupwire.GroupLocked, setupwire.GroupOpen} {
				if must1(p.GroupHash(g)) != must1(s.GroupHash(g)) {
					t.Errorf("%s, %s: %s hash differs", name, what, g)
				}
			}
		}
		if !bytes.Equal(must1(got.Encode()), enc) {
			t.Errorf("%s: the public form does not encode back to the same bytes", name)
		}
		if got.ClusterID != s.ClusterID || got.Chain != s.Chain || got.SigningMode != s.SigningMode || got.MaxKeys != s.MaxKeys ||
			got.SlashingLogMinLockDays != s.SlashingLogMinLockDays || !got.Locked.Approvers.Equal(&s.Locked.Approvers) ||
			!slices.Equal(got.Locked.AllowedFeeRecipients, s.Locked.AllowedFeeRecipients) {
			t.Errorf("%s: public values differ after the round trip", name)
		}
		// The leaves of the public part are setupwire's own, in its order.
		if !slices.EqualFunc(must1(got.publicLeaves()), must1(s.PublicLeaves()), func(a, b setupwire.Leaf) bool {
			return a.Name == b.Name && bytes.Equal(a.Value, b.Value) && a.Salt == b.Salt
		}) {
			t.Errorf("%s: the public leaves differ from the setup's", name)
		}
		platforms[s.Platform.Platform] = true
	}
	for _, p := range []setupwire.Platform{setupwire.PlatformNitro, setupwire.PlatformAzure, setupwire.PlatformGCP, setupwire.PlatformDev} {
		if !platforms[p] {
			t.Errorf("no sample setup on %s", p)
		}
	}
}

// The public form holds no value of the private part.
func TestPublicSetupHoldsNoPrivateValue(t *testing.T) {
	for name, s := range samples(t) {
		enc := must1(must1(Of(s)).Encode())
		full := must1(s.Encode())
		parts := privateParts(t, s)
		if len(parts) < 5 {
			t.Fatalf("%s: only %d private values to look for", name, len(parts))
		}
		for what, v := range parts {
			// The full setup holds each one, so the search can find them.
			if !bytes.Contains(full, v) {
				t.Fatalf("%s: the full setup does not hold %s", name, what)
			}
			// A value as short as "x" can sit in a salt by chance.
			if len(v) >= 4 && bytes.Contains(enc, v) {
				t.Errorf("%s: the public form holds %s (%q)", name, what, v)
			}
		}
	}
	s := samples(t)["setup-nitro"]
	enc := must1(must1(Of(s)).Encode())
	for _, v := range []string{"arn:aws:kms", "signer-marks", "eu-west-1", "signer test client CA"} {
		if bytes.Contains(enc, []byte(v)) {
			t.Errorf("the nitro public form holds %q", v)
		}
	}
}

func TestDecodeStrict(t *testing.T) {
	s := samples(t)["setup-azure"]
	pub := must1(Of(s))
	enc := must1(pub.Encode())
	want := must1(s.Hash())

	// A changed value or salt gives another setup_hash, or does not decode.
	for _, i := range []int{2, 40, len(enc) / 2, len(enc) - 40, len(enc) - 1} {
		b := bytes.Clone(enc)
		b[i] ^= 1
		if p, err := Decode(b); err == nil && must1(p.Hash()) == want {
			t.Errorf("byte %d changed, same setup_hash", i)
		}
	}
	for what, b := range map[string][]byte{
		"empty":            nil,
		"trailing byte":    append(bytes.Clone(enc), 0),
		"cut":              enc[:len(enc)-1],
		"a full setup":     must1(s.Encode()),
		"a setup's kind":   append([]byte{'S'}, enc[1:]...),
		"another format":   append([]byte{enc[0], setupwire.FormatVersion + 1}, enc[2:]...),
		"zero commitment":  append(bytes.Clone(enc[:len(enc)-32]), make([]byte, 32)...),
		"above the size":   append(bytes.Clone(enc), make([]byte, setupwire.MaxSetup)...),
		"an update's kind": append([]byte{'U'}, enc[1:]...),
	} {
		if _, err := Decode(b); err == nil {
			t.Errorf("%s: accepted", what)
		}
	}
	// The full decoder does not take the public form for a setup.
	if _, err := setupwire.DecodeSetup(enc); err == nil || !strings.Contains(err.Error(), "not a setup") {
		t.Errorf("DecodeSetup on a public form: %v", err)
	}

	// Encode applies the value rules and wants salts and a commitment.
	bad := *pub
	bad.PlatformCommitment = [32]byte{}
	if _, err := bad.Encode(); err == nil {
		t.Error("zero platform_commitment encoded")
	}
	bad = *pub
	bad.PolicySalts.Locked = nil
	if _, err := bad.Encode(); err == nil {
		t.Error("a public form without locked salts encoded")
	}
	bad = *pub
	bad.MaxKeys = 0
	if _, err := bad.Encode(); err == nil {
		t.Error("max_keys 0 encoded")
	}
	// A setup that fails its own checks has no public form.
	broken := *s
	broken.PlatformSalt = [32]byte{}
	if _, err := Of(&broken); err == nil {
		t.Error("a setup without a platform salt gave a public form")
	}
}

func FuzzDecode(f *testing.F) {
	for _, s := range samples(f) {
		f.Add(must1(must1(Of(s)).Encode()))
		f.Add(must1(s.Encode()))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		fuzzcheck.Watch(t)
		var p *Setup
		var err error
		// Four times the bound of a plain decode: Decode encodes the setup
		// again to compare the bytes, and the race detector adds to it.
		limit := uint64(4 * (fuzzcheck.PerByte*len(b) + fuzzcheck.Slack))
		fuzzcheck.BoundedBy(t, limit, func() { p, err = Decode(b) })
		if err != nil {
			return
		}
		again, err := p.Encode()
		if err != nil || !bytes.Equal(again, b) {
			t.Fatalf("decoded, but encodes to other bytes (%v)", err)
		}
		if _, err := p.Hash(); err != nil {
			t.Fatal(err)
		}
	})
}
