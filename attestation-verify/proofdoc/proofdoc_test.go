package proofdoc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lidofinance/tee-signer/attestation-verify"
	"github.com/lidofinance/tee-signer/attestation-verify/internal/testgen"
	"github.com/lidofinance/tee-signer/signer-protocol"
)

// Every document here is synthetic (internal/testgen): a test CA in place
// of the AWS root, test RSA keys in place of the MAA and Google key sets.
// The binding of each platform is the runner's (attestation-verify/identity).

// at is the time of every document: long past by the clock of a test run,
// so a token here has expired and a Nitro certificate too. They verify
// because a document is checked at its own time.
var at = time.Date(2026, 10, 13, 12, 0, 0, 0, time.UTC)

const (
	maaIssuer = "https://sharedweu.weu.attest.azure.net"
	cce       = "82e1d062c06fb52c9a174c796ae225679a8d5d0717c995a34686fab0b8fde7e4"
	gcpDigest = "bf92b785408f5fd8a20025c1d673672c1c3ebd6e7cec27a0b9e3aef4a9cf9095"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// published is a list with one image per platform and one more Nitro image.
func published(t *testing.T) []Image {
	return []Image{
		{Label: "other", Platform: Nitro, Measurement: bytes.Repeat([]byte{0x11}, 144)},
		{Label: "test nitro", Platform: Nitro, Measurement: slices.Concat(testgen.PCRValue(0xa0), testgen.PCRValue(0xa1), testgen.PCRValue(0xa2))},
		{Label: "test azure", Platform: Azure, Measurement: unhex(t, cce)},
		{Label: "test gcp", Platform: GCP, Measurement: unhex(t, gcpDigest)},
	}
}

func identity() *backend.Identity {
	return &backend.Identity{
		State:     backend.SetupState{SetupHash: backend.Root{1, 2, 3}, KeyReleaseHash: backend.Root{7}},
		ImportKEM: 0x647a, ImportKDF: 1, ImportAEAD: 2,
		ImportKey: []byte("hpke public key"), TLSKeyHash: make([]byte, 32),
	}
}

// keys returns Options.Keys serving ks for issuer only.
func keys(issuer string, ks *attest.KeySet) func(context.Context, string) (*attest.KeySet, error) {
	return func(_ context.Context, iss string) (*attest.KeySet, error) {
		if iss != issuer {
			return nil, errors.New("no keys for " + iss)
		}
		return ks, nil
	}
}

func nitroCase(t *testing.T, nonce []byte) (*backend.Attestation, []byte, Options) {
	ca := testgen.NewCA(t, at)
	ud := backend.IdentityUserData(nonce, identity())
	doc := ca.NitroDoc(t, testgen.NitroSpec{TS: at, Nonce: nonce, UserData: ud})
	return &backend.Attestation{Platform: "nitro", Format: "aws-nitro-cose-sign1", UserData: ud, Document: doc}, ud,
		Options{Published: published(t), NitroRoots: []*x509.Certificate{ca.Root}}
}

func azureCase(t *testing.T, nonce []byte, issuer, hostdata string) (*backend.Attestation, []byte, Options) {
	key := testgen.RSAKey(1)
	ks, err := attest.ParseJWKS(testgen.JWKS(t, "maa", key, true))
	if err != nil {
		t.Fatal(err)
	}
	ud := backend.IdentityUserData(nonce, identity())
	sum := sha256.Sum256(backend.MAARuntimeData(ud))
	tok := testgen.SignJWT(t, key, "maa", map[string]any{
		"iss": issuer, "iat": at.Unix(), "exp": at.Add(time.Hour).Unix(),
		"x-ms-attestation-type": "sevsnpvm", "x-ms-compliance-status": attest.ComplianceACI,
		"x-ms-sevsnpvm-hostdata": hostdata, "x-ms-sevsnpvm-is-debuggable": false, "x-ms-sevsnpvm-vmpl": 0,
		"x-ms-sevsnpvm-reportdata": hex.EncodeToString(sum[:]) + strings.Repeat("00", 32),
	}, nil)
	return &backend.Attestation{Platform: "azure", Format: "azure-maa-jwt", UserData: ud, Document: []byte(tok)}, ud,
		Options{Published: published(t), Keys: keys(issuer, ks)}
}

func gcpCase(t *testing.T, nonce []byte, hwmodel, digest string) (*backend.Attestation, []byte, Options) {
	key := testgen.RSAKey(0)
	ks, err := attest.ParseJWKS(testgen.JWKS(t, "k1", key, false))
	if err != nil {
		t.Fatal(err)
	}
	ud := backend.IdentityUserData(nonce, identity())
	tok := testgen.SignJWT(t, key, "k1", map[string]any{
		"iss": attest.ConfidentialSpaceIssuer, "aud": DefaultGCPAudience,
		"iat": at.Unix(), "exp": at.Add(time.Hour).Unix(),
		"eat_nonce": hex.EncodeToString(ud), "secboot": true,
		"swname": "CONFIDENTIAL_SPACE", "dbgstat": "disabled-since-boot", "hwmodel": hwmodel,
		"submods": map[string]any{
			"confidential_space": map[string]any{"support_attributes": []string{"STABLE"}},
			"container":          map[string]any{"image_digest": "sha256:" + digest},
		},
	}, nil)
	return &backend.Attestation{Platform: "gcp", Format: "gcp-confidential-space-jwt", UserData: ud, Document: []byte(tok)}, ud,
		Options{Published: published(t), Keys: keys(attest.ConfidentialSpaceIssuer, ks)}
}

func TestNitro(t *testing.T) {
	nonce := []byte("challenge nonce 0123456789abcdef")
	a, ud, o := nitroCase(t, nonce)
	r, err := Verify(context.Background(), nonce, ud, a, o)
	if err != nil {
		t.Fatal(err)
	}
	if r.Image == nil || r.Image.Label != "test nitro" || !r.Time.Equal(at) || r.Platform != Nitro {
		t.Fatalf("result %+v", r)
	}

	t.Run("wrong nonce", func(t *testing.T) {
		if _, err := Verify(context.Background(), []byte("another nonce"), ud, a, o); !errors.Is(err, attest.ErrNonce) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("edited identity field", func(t *testing.T) {
		id := identity()
		id.State.KeyReleaseHash = backend.Root{}
		if _, err := Verify(context.Background(), nonce, backend.IdentityUserData(nonce, id), a, o); !errors.Is(err, attest.ErrUserData) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("image not published", func(t *testing.T) {
		o2 := o
		o2.Published = published(t)[:1]
		r, err := Verify(context.Background(), nonce, ud, a, o2)
		if err != nil || r.Image != nil || !bytes.Equal(r.Measurement[:48], testgen.PCRValue(0xa0)) {
			t.Fatalf("result %+v, err %v", r, err)
		}
	})
	t.Run("another root", func(t *testing.T) {
		o2 := o
		o2.NitroRoots = nil // the pinned AWS root
		if _, err := Verify(context.Background(), nonce, ud, a, o2); !errors.Is(err, attest.ErrChain) {
			t.Fatalf("got %v", err)
		}
	})
	// The document is checked at its own time, not at the present and not
	// at a time the file names: one whose timestamp its certificates do
	// not cover is refused.
	t.Run("timestamp outside the certificates", func(t *testing.T) {
		ca := testgen.NewCA(t, at)
		for _, ts := range []time.Time{at.Add(-48 * time.Hour), at.Add(30 * 24 * time.Hour)} {
			doc := ca.NitroDoc(t, testgen.NitroSpec{TS: ts, Nonce: nonce, UserData: ud})
			b := &backend.Attestation{Platform: "nitro", Format: "aws-nitro-cose-sign1", UserData: ud, Document: doc}
			if _, err := Verify(context.Background(), nonce, ud, b, Options{Published: published(t), NitroRoots: []*x509.Certificate{ca.Root}}); !errors.Is(err, attest.ErrChain) {
				t.Errorf("timestamp %s: %v", ts, err)
			}
		}
	})
	t.Run("not a document", func(t *testing.T) {
		b := *a
		b.Document = []byte("not cbor")
		if _, err := Verify(context.Background(), nonce, ud, &b, o); err == nil {
			t.Fatal("accepted")
		}
	})
}

func TestAzure(t *testing.T) {
	nonce := []byte("challenge nonce azure")
	a, ud, o := azureCase(t, nonce, maaIssuer, cce)
	r, err := Verify(context.Background(), nonce, ud, a, o)
	if err != nil {
		t.Fatal(err)
	}
	if r.Image == nil || r.Image.Label != "test azure" || !r.Time.Equal(at) || !strings.Contains(r.Detail, "sharedweu.weu.attest.azure.net") {
		t.Fatalf("result %+v", r)
	}
	t.Run("wrong nonce", func(t *testing.T) {
		// The file's user data swapped too: the token still binds the old one.
		other := backend.IdentityUserData([]byte("another"), identity())
		b := *a
		b.UserData = other
		if _, err := Verify(context.Background(), []byte("another"), other, &b, o); !errors.Is(err, attest.ErrNonce) {
			t.Fatalf("got %v", err)
		}
		if _, err := Verify(context.Background(), []byte("another"), other, a, o); !errors.Is(err, attest.ErrUserData) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("image not published", func(t *testing.T) {
		a, ud, o := azureCase(t, nonce, maaIssuer, strings.Repeat("cd", 32))
		r, err := Verify(context.Background(), nonce, ud, a, o)
		if err != nil || r.Image != nil || hex.EncodeToString(r.Measurement) != strings.Repeat("cd", 32) {
			t.Fatalf("result %+v, err %v", r, err)
		}
	})
	// A provider of the operator's own runs the policy that operator
	// wrote, so only Microsoft's shared providers pass, by exact name,
	// unless the caller names another host. Then the result says so.
	t.Run("provider of the operator", func(t *testing.T) {
		for _, own := range []string{
			"https://mine.weu.attest.azure.net",
			"https://sharedmine.weu.attest.azure.net", // a provider can be named shared...
			"https://sharedweu.neu.attest.azure.net",
			"https://sharedweu.weu.attest.azure.net.example.org",
			"http://sharedweu.weu.attest.azure.net",
		} {
			a, ud, o := azureCase(t, nonce, own, cce)
			if _, err := Verify(context.Background(), nonce, ud, a, o); !errors.Is(err, attest.ErrIssuer) {
				t.Errorf("%s: %v", own, err)
			}
		}
		a, ud, o := azureCase(t, nonce, "https://sharedmine.weu.attest.azure.net", cce)
		o.MAAHosts = []string{"sharedmine.weu.attest.azure.net"}
		r, err := Verify(context.Background(), nonce, ud, a, o)
		if err != nil || !strings.Contains(r.Warn, "sharedmine.weu.attest.azure.net") {
			t.Fatalf("named host: %+v, %v", r, err)
		}
	})
	t.Run("shared providers", func(t *testing.T) {
		if r.Warn != "" {
			t.Errorf("a shared provider gives the warning %q", r.Warn)
		}
		for _, h := range []string{"sharedweu.weu.attest.azure.net", "sharedneu.neu.attest.azure.net", "sharedeus.eus.attest.azure.net"} {
			if !slices.Contains(SharedMAAHosts(), h) {
				t.Errorf("%s is not on the list", h)
			}
		}
		if n := len(SharedMAAHosts()); n != 19 {
			t.Errorf("%d shared providers, the documented list has 19", n)
		}
	})
}

func TestGCP(t *testing.T) {
	nonce := []byte("challenge nonce gcp")
	a, ud, o := gcpCase(t, nonce, "GCP_INTEL_TDX", gcpDigest)
	r, err := Verify(context.Background(), nonce, ud, a, o)
	if err != nil {
		t.Fatal(err)
	}
	if r.Image == nil || r.Image.Label != "test gcp" || !r.Time.Equal(at) || !strings.Contains(r.Detail, "GCP_INTEL_TDX") {
		t.Fatalf("result %+v", r)
	}
	t.Run("wrong nonce", func(t *testing.T) {
		// The file's user data swapped too: the token still binds the old one.
		other := backend.IdentityUserData([]byte("another"), identity())
		b := *a
		b.UserData = other
		if _, err := Verify(context.Background(), []byte("another"), other, &b, o); !errors.Is(err, attest.ErrNonce) {
			t.Fatalf("got %v", err)
		}
		if _, err := Verify(context.Background(), []byte("another"), other, a, o); !errors.Is(err, attest.ErrUserData) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("image not published", func(t *testing.T) {
		a, ud, o := gcpCase(t, nonce, "GCP_INTEL_TDX", strings.Repeat("ee", 32))
		r, err := Verify(context.Background(), nonce, ud, a, o)
		if err != nil || r.Image != nil {
			t.Fatalf("result %+v, err %v", r, err)
		}
	})
	t.Run("hwmodel", func(t *testing.T) {
		a, ud, o := gcpCase(t, nonce, "GCP_AMD_SEV", gcpDigest)
		if _, err := Verify(context.Background(), nonce, ud, a, o); !errors.Is(err, attest.ErrClaim) {
			t.Fatalf("got %v", err)
		}
		o.GCPHWModels = []string{"GCP_AMD_SEV"}
		if _, err := Verify(context.Background(), nonce, ud, a, o); err != nil {
			t.Fatal(err)
		}
	})
}

// The dev platform's document is unsigned: refused unless the caller asks.
func TestDev(t *testing.T) {
	nonce := []byte("challenge nonce dev")
	ud := backend.IdentityUserData(nonce, identity())
	doc, _ := json.Marshal(map[string]any{"nonce": nonce, "user_data": ud})
	a := &backend.Attestation{Platform: "dev", Format: "dev-json", UserData: ud, Document: doc}
	if _, err := Verify(context.Background(), nonce, ud, a, Options{}); err == nil {
		t.Fatal("dev document accepted")
	}
	r, err := Verify(context.Background(), nonce, ud, a, Options{AllowDev: true})
	if err != nil || r.Platform != Dev || r.Image != nil || !r.Time.IsZero() {
		t.Fatalf("result %+v, err %v", r, err)
	}
	if _, err := Verify(context.Background(), []byte("another"), ud, a, Options{AllowDev: true}); err == nil {
		t.Fatal("another nonce accepted")
	}
	a.UserData = []byte("other")
	if _, err := Verify(context.Background(), nonce, ud, a, Options{AllowDev: true}); err == nil {
		t.Fatal("other user data accepted")
	}
}
