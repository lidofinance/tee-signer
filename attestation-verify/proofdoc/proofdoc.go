// Package proofdoc checks the platform document of a stored IDENTITY or
// ATTEST answer against a list of published image measurements. signer-admin
// proof-verify uses it on the documents of a proof file, which the signer's
// operator made and sent, so nothing here trusts the file: the document must
// be signed by the cloud (the pinned AWS Nitro root, a shared Microsoft MAA
// provider, Google's Confidential Space key set) and must bind the nonce and
// the user data the caller recomputed.
//
// It differs from the verifiers of package runnerclient in two ways. It has
// no image pin: it reads the measurement from the verified document and
// looks it up in the list, so the caller can report an image that is valid
// but not published. And it checks the document at the document's own time
// (the NSM timestamp, the token's iat), not at the present: a Nitro
// certificate lives a few hours and a token about one, and a proof is read
// later. That time is under the cloud's signature once the check passes.
// The nonce gives the freshness; the caller holds the time (Result.Time)
// to the window of its challenge. No time the proof file states is used.
package proofdoc

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/lidofinance/tee-signer/attestation-verify"
	"github.com/lidofinance/tee-signer/signer-protocol"
)

// The platforms, as the setup's allowed_image_measurements names them.
const (
	Nitro = "nitro"
	Azure = "azure"
	GCP   = "gcp"
	Dev   = "dev"
)

// DefaultGCPAudience is the audience of a runner's identity token unless
// its setup names another (attest_audience).
const DefaultGCPAudience = "signer-runner-identity"

// Image is one published measurement: PCR0, PCR1 and PCR2 (144 bytes) for
// nitro, the SHA-256 of the CCE policy for azure, the image digest for gcp.
type Image struct {
	Label       string
	Platform    string
	Measurement []byte
}

// Options say what Verify accepts.
type Options struct {
	// Published is the list of release images.
	Published []Image
	// NitroRoots replaces the pinned AWS root. Tests only.
	NitroRoots []*x509.Certificate
	// Keys returns the key set of a token issuer (attest.DiscoverJWKS, or a
	// pinned set). Required for azure and gcp documents.
	Keys func(ctx context.Context, issuer string) (*attest.KeySet, error)
	// MAAHosts are the attestation providers accepted besides Microsoft's
	// shared ones (SharedMAAHosts). A provider an operator owns runs the
	// policy that operator wrote, so a document under one carries a
	// warning (Result.Warn).
	MAAHosts []string
	// GCPAudience is the token audience; empty means DefaultGCPAudience.
	GCPAudience string
	// GCPHWModels are the accepted hwmodel claims; empty means
	// GCP_INTEL_TDX, the mainnet rule.
	GCPHWModels []string
	// AllowDev accepts the dev platform's unsigned document, which proves
	// nothing. Tests only.
	AllowDev bool
}

// Result is what a valid document proves.
type Result struct {
	Platform string
	// Measurement is the image measurement the document carries, in the
	// form of Image.Measurement. Image is its entry of the published list,
	// nil when it is not on it. Both empty for the dev platform.
	Measurement []byte
	Image       *Image
	// Time is the document's own time: the NSM timestamp, or the token's
	// iat. Zero for the dev platform, whose document has none.
	Time time.Time
	// Detail names what else the document says: the MAA provider, the GCP
	// hardware model.
	Detail string
	// Warn, if not empty, says what the caller accepted beyond the default:
	// an MAA provider it named itself.
	Warn string
}

// sharedMAAHosts are Microsoft's shared attestation providers, one per
// region, which run Microsoft's default policy. Any Azure customer can
// make a provider of its own under REGION.attest.azure.net, with any free
// name and a policy of its own, so only these exact hosts count.
//
// Source: Microsoft Learn, "Azure Attestation basic concepts", section
// "Regional shared provider",
// https://learn.microsoft.com/en-us/azure/attestation/basic-concepts, in
// its version of 2022-11-14 (ms.date), read from the Internet Archive copy
// of 2023-01-05
// (https://web.archive.org/web/20230105122015/https://learn.microsoft.com/en-us/azure/attestation/basic-concepts)
// on 2026-12-21. Later versions of the article have no table, and no other
// Microsoft page lists the hosts; Get-AzAttestationDefaultProvider and
// az attestation list-default return the current ones. A shared provider
// of a newer region is not here: name it with Options.MAAHosts after
// checking it against that command's answer. The table's two US
// Government hosts (attest.azure.us) are left out.
var sharedMAAHosts = []string{
	"sharedcac.cac.attest.azure.net",     // Canada Central
	"sharedcae.cae.attest.azure.net",     // Canada East
	"sharedcus.cus.attest.azure.net",     // Central US
	"sharedcuse.cuse.attest.azure.net",   // Central US EUAP
	"sharedeau.eau.attest.azure.net",     // Australia East
	"sharedeus.eus.attest.azure.net",     // East US
	"sharedeus2.eus2.attest.azure.net",   // East US 2
	"sharedeus2e.eus2e.attest.azure.net", // East US 2 EUAP
	"sharedjpe.jpe.attest.azure.net",     // Japan East
	"sharedncus.ncus.attest.azure.net",   // North Central US
	"sharedneu.neu.attest.azure.net",     // North Europe
	"sharedsasia.sasia.attest.azure.net", // Southeast Asia
	"sharedsau.sau.attest.azure.net",     // Australia Southeast
	"sharedscus.scus.attest.azure.net",   // South Central US
	"sharedswn.swn.attest.azure.net",     // Switzerland North
	"shareduks.uks.attest.azure.net",     // UK South
	"sharedukw.ukw.attest.azure.net",     // UK West
	"sharedweu.weu.attest.azure.net",     // West Europe
	"sharedwus.wus.attest.azure.net",     // West US
}

// SharedMAAHosts are the hosts of Microsoft's shared attestation providers
// that Verify accepts without Options.MAAHosts.
func SharedMAAHosts() []string { return slices.Clone(sharedMAAHosts) }

// Verify checks that a is a document of its platform, signed by that cloud,
// for nonce and userData. userData is what the caller recomputed from the
// answer's fields: backend.IdentityUserData or backend.AttestUserData.
// An error means the document proves nothing. A measurement that is not
// published is no error: Result.Image is nil.
func Verify(ctx context.Context, nonce, userData []byte, a *backend.Attestation, o Options) (*Result, error) {
	if a == nil {
		return nil, errors.New("proofdoc: no attestation")
	}
	if !bytes.Equal(a.UserData, userData) {
		return nil, fmt.Errorf("%w: the answer's user data is not the one its fields and the nonce give", attest.ErrUserData)
	}
	switch {
	case a.Platform == "nitro" && a.Format == "aws-nitro-cose-sign1":
		at, err := nitroTime(a.Document)
		if err != nil {
			return nil, err
		}
		d, err := attest.VerifyNitro(a.Document, attest.NitroOptions{
			Roots: o.NitroRoots, Now: at, AcceptAnyPCRs: true, Nonce: nonce, UserData: userData,
		})
		if err != nil {
			return nil, err
		}
		m := slices.Concat(d.PCR(0), d.PCR(1), d.PCR(2))
		return o.result(Nitro, m, d.Timestamp, ""), nil
	case a.Platform == "azure" && a.Format == "azure-maa-jwt":
		iss, at, err := tokenIssuerAndTime(a.Document)
		if err != nil {
			return nil, err
		}
		host, ok := strings.CutPrefix(strings.TrimSuffix(iss, "/"), "https://")
		shared := ok && slices.Contains(sharedMAAHosts, host)
		if !shared && !(ok && slices.Contains(o.MAAHosts, host)) {
			return nil, fmt.Errorf("%w: the token comes from %q, which is not one of Microsoft's shared MAA providers and not a host named to accept", attest.ErrIssuer, iss)
		}
		ks, err := o.keys(ctx, "https://"+host)
		if err != nil {
			return nil, err
		}
		t, err := attest.VerifyMAA(string(a.Document), attest.MAAOptions{
			Issuer: "https://" + host, Keys: ks, Now: at, ComplianceStatus: attest.ComplianceACI,
			AcceptAnyWorkload: true, RuntimeData: backend.MAARuntimeData(userData),
		})
		if err != nil {
			return nil, err
		}
		m, err := hex.DecodeString(t.HostData)
		if err != nil || len(m) != 32 {
			return nil, fmt.Errorf("%w: host data %q is not a SHA-256", attest.ErrFormat, t.HostData)
		}
		r := o.result(Azure, m, t.Times.IssuedAt, "MAA provider "+host)
		if !shared {
			r.Warn = "the MAA provider " + host + " is not one of Microsoft's shared providers; it was accepted by name, and its owner sets its attestation policy"
		}
		return r, nil
	case a.Platform == "gcp" && a.Format == "gcp-confidential-space-jwt":
		_, at, err := tokenIssuerAndTime(a.Document)
		if err != nil {
			return nil, err
		}
		ks, err := o.keys(ctx, attest.ConfidentialSpaceIssuer)
		if err != nil {
			return nil, err
		}
		aud := o.GCPAudience
		if aud == "" {
			aud = DefaultGCPAudience
		}
		hw := o.GCPHWModels
		if len(hw) == 0 {
			hw = []string{"GCP_INTEL_TDX"}
		}
		t, err := attest.VerifyConfidentialSpace(string(a.Document), attest.ConfidentialSpaceOptions{
			Keys: ks, Audience: aud, Now: at, AcceptAnyImage: true, HWModels: hw,
			Nonces: []string{hex.EncodeToString(userData)},
		})
		if err != nil {
			return nil, err
		}
		m, err := hex.DecodeString(strings.TrimPrefix(t.ImageDigest, "sha256:"))
		if err != nil || len(m) != 32 {
			return nil, fmt.Errorf("%w: image digest %q is not a SHA-256", attest.ErrFormat, t.ImageDigest)
		}
		return o.result(GCP, m, t.Times.IssuedAt, "hwmodel "+t.HWModel), nil
	case a.Platform == "dev" && a.Format == "dev-json":
		if !o.AllowDev {
			return nil, errors.New("proofdoc: a dev platform document is unsigned and proves nothing")
		}
		var doc struct {
			Nonce    []byte `json:"nonce"`
			UserData []byte `json:"user_data"`
		}
		if err := json.Unmarshal(a.Document, &doc); err != nil {
			return nil, fmt.Errorf("%w: %v", attest.ErrFormat, err)
		}
		if !bytes.Equal(doc.Nonce, nonce) {
			return nil, fmt.Errorf("%w: the dev document carries another nonce", attest.ErrNonce)
		}
		if !bytes.Equal(doc.UserData, userData) {
			return nil, fmt.Errorf("%w: the dev document carries other user data", attest.ErrUserData)
		}
		return &Result{Platform: Dev}, nil
	}
	return nil, fmt.Errorf("proofdoc: platform %q format %q not supported", a.Platform, a.Format)
}

func (o *Options) keys(ctx context.Context, issuer string) (*attest.KeySet, error) {
	if o.Keys == nil {
		return nil, fmt.Errorf("%w: no key source for %s", attest.ErrConfig, issuer)
	}
	ks, err := o.Keys(ctx, issuer)
	if err != nil {
		return nil, fmt.Errorf("key set of %s: %w", issuer, err)
	}
	return ks, nil
}

func (o *Options) result(platform string, m []byte, at time.Time, detail string) *Result {
	r := &Result{Platform: platform, Measurement: m, Time: at, Detail: detail}
	for i := range o.Published {
		if p := &o.Published[i]; p.Platform == platform && bytes.Equal(p.Measurement, m) {
			r.Image = p
			break
		}
	}
	return r
}

// tokenIssuerAndTime reads the iss and iat claims of a token before its
// signature is checked: iss to find the key set, iat as the time to check
// the token at. The verifier checks both again under the signature.
func tokenIssuerAndTime(token []byte) (string, time.Time, error) {
	parts := strings.Split(string(token), ".")
	if len(parts) != 3 {
		return "", time.Time{}, fmt.Errorf("%w: not a JWT", attest.ErrFormat)
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", time.Time{}, fmt.Errorf("%w: JWT payload: %v", attest.ErrFormat, err)
	}
	var c struct {
		Iss string `json:"iss"`
		Iat *int64 `json:"iat"`
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return "", time.Time{}, fmt.Errorf("%w: JWT payload: %v", attest.ErrFormat, err)
	}
	if c.Iat == nil || *c.Iat <= 0 {
		return "", time.Time{}, fmt.Errorf("%w: the token has no iat", attest.ErrFormat)
	}
	return c.Iss, time.Unix(*c.Iat, 0).UTC(), nil
}

// nitroTime reads the timestamp of an NSM document before its signature is
// checked, as the time to check its certificates at. VerifyNitro reads it
// again from the signed payload.
func nitroTime(doc []byte) (time.Time, error) {
	if len(doc) > 0 && doc[0] == 0xd2 { // tag 18, COSE_Sign1
		doc = doc[1:]
	}
	var sign1 []cbor.RawMessage
	if err := cbor.Unmarshal(doc, &sign1); err != nil || len(sign1) != 4 {
		return time.Time{}, fmt.Errorf("%w: not a COSE_Sign1 document", attest.ErrFormat)
	}
	var payload []byte
	if err := cbor.Unmarshal(sign1[2], &payload); err != nil {
		return time.Time{}, fmt.Errorf("%w: COSE payload: %v", attest.ErrFormat, err)
	}
	var p struct {
		Timestamp uint64 `cbor:"timestamp"`
	}
	if err := cbor.Unmarshal(payload, &p); err != nil {
		return time.Time{}, fmt.Errorf("%w: NSM payload: %v", attest.ErrFormat, err)
	}
	if p.Timestamp == 0 || p.Timestamp > math.MaxInt64 {
		return time.Time{}, fmt.Errorf("%w: NSM timestamp %d", attest.ErrFormat, p.Timestamp)
	}
	return time.UnixMilli(int64(p.Timestamp)).UTC(), nil
}

// sizes of a measurement per platform.
var sizes = map[string]int{Nitro: 144, Azure: 32, GCP: 32}

// sectionsOf are the headings of chain's sections, in lower case. A prod
// chain has prod images only; a test chain also has test images, whose
// logs the operator can read, and a section for its dvt images of both.
func sectionsOf(chain string) []string {
	c := strings.ToLower(chain)
	out := []string{c + ", prod images", c + ", prod, dvt images"}
	if c != "mainnet" {
		out = append(out, c+", test images", c+", dvt images")
	}
	return out
}

// ParsePublished reads the published measurements of chain from text: the
// body of a GitHub release, or a file of the same form. A measurement is a
// line of the setup's form,
//
//	allowed_image_measurements = nitro 0xPCR0 0xPCR1 0xPCR2
//	allowed_image_measurements = azure 0xCCE_POLICY_SHA256
//	allowed_image_measurements = gcp 0xIMAGE_DIGEST
//
// and counts only in a section of the chain: after a Markdown heading
// whose text is exactly "CHAIN, prod images" or "CHAIN, prod, dvt images"
// (for a chain other than mainnet also "CHAIN, test images" and "CHAIN,
// dvt images"), up to the next heading of any level. Nothing before the
// first heading counts. A heading is a line of one to six # and a space,
// outside a fenced code block, where # starts a comment. Each image is
// labelled name and its heading. A line that starts like a measurement and
// does not read as one is an error wherever it stands, and so is a text
// without any measurement for chain.
func ParsePublished(text, chain, name string) ([]Image, error) {
	var out []Image
	sections := sectionsOf(chain)
	label, in, fenced := name, false, false
	for n, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "```") || strings.HasPrefix(line, "~~~") {
			fenced = !fenced
			continue
		}
		if h := strings.TrimLeft(line, "#"); !fenced && len(h) < len(line) && len(line)-len(h) <= 6 && (h == "" || h[0] == ' ' || h[0] == '\t') {
			h = strings.Join(strings.Fields(h), " ")
			label, in = name+" "+h, slices.Contains(sections, strings.ToLower(h))
			continue
		}
		rest, ok := strings.CutPrefix(line, "allowed_image_measurements")
		if !ok {
			continue
		}
		bad := func(why string) error {
			return fmt.Errorf("published measurements, line %d: %s", n+1, why)
		}
		rest, ok = strings.CutPrefix(strings.TrimSpace(rest), "=")
		f := strings.Fields(rest)
		if !ok || len(f) < 2 {
			return nil, bad("want allowed_image_measurements = PLATFORM 0xHEX...")
		}
		size, known := sizes[f[0]]
		if !known {
			return nil, bad(fmt.Sprintf("platform %q, want nitro, azure or gcp", f[0]))
		}
		var m []byte
		for _, h := range f[1:] {
			digits, ok := strings.CutPrefix(h, "0x")
			b, err := hex.DecodeString(digits)
			if !ok || err != nil {
				return nil, bad(fmt.Sprintf("%q is not 0x and hex digits", h))
			}
			m = append(m, b...)
		}
		if len(m) != size {
			return nil, bad(fmt.Sprintf("a %s measurement of %d bytes, want %d", f[0], len(m), size))
		}
		if in {
			out = append(out, Image{Label: label, Platform: f[0], Measurement: m})
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("published measurements: no allowed_image_measurements line for %s in %s", chain, name)
	}
	return out, nil
}
