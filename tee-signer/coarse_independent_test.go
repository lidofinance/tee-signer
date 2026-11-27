//go:build nts

package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/lidofinance/tee-signer/trusted-time/clock"
)

// rootCert reads one PEM certificate.
func rootCert(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(b)
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// A coarse source counts as independent of the image cloud when another
// party runs the host and every chain its answer verified to ends at a
// root outside that cloud pinned set: the cloud could neither answer for
// the host nor issue it a certificate. On GCP, www.cloudflare.com counts
// under an ISRG chain and not under a Google Trust Services one, as Google
// runs that CA. Off the clouds (dev) every source counts.
func TestCoarseIndependence(t *testing.T) {
	isrg := rootCert(t, filepath.Join("..", "trusted-time", "nts", "roots", "isrg-root-x1.pem"))
	gts := rootCert(t, filepath.Join("..", "platform", "cloudroots", "roots", "gts-root-r4.pem"))
	amazon := rootCert(t, filepath.Join("..", "platform", "cloudroots", "roots", "amazon-root-ca-1.pem"))
	digicert := rootCert(t, filepath.Join("..", "platform", "cloudroots", "roots", "digicert-global-root-g2.pem"))
	leaf := &x509.Certificate{}
	chains := func(roots ...*x509.Certificate) *tls.ConnectionState {
		cs := &tls.ConnectionState{}
		for _, r := range roots {
			cs.VerifiedChains = append(cs.VerifiedChains, []*x509.Certificate{leaf, r})
		}
		return cs
	}
	for _, c := range []struct {
		cloud, id string
		cs        *tls.ConnectionState
		want      bool
	}{
		{"google", "cloudflare-www", chains(isrg), true},
		{"google", "cloudflare-www", chains(gts), false},
		{"google", "cloudflare-www", chains(isrg, gts), false},
		{"google", "cloudflare-www", chains(), false},
		{"google", "gcp-kms", chains(isrg), false},
		{"google", "gcp-sts", chains(gts), false},
		{"aws", "cloudflare-www", chains(isrg), true},
		{"aws", "cloudflare-www", chains(gts), true},
		{"aws", "aws-kms", chains(amazon), false},
		{"aws", "aws-sts", chains(isrg), false},
		{"azure", "cloudflare-www", chains(isrg), true},
		{"azure", "azure-login", chains(digicert), false},
		{"azure", "azure-management", chains(isrg), false},
		{"", "aws-kms", chains(amazon), true},
	} {
		f := coarseIndependent(c.cloud, catalogURL(t, c.id))
		if got := f != nil && f(c.cs); got != c.want {
			t.Errorf("cloud %q, %s, %d chains: independent %v, want %v", c.cloud, c.id, len(c.cs.VerifiedChains), got, c.want)
		}
	}
	// A test URL outside the catalog counts on dev only.
	test := coarseURL{named: "https://127.0.0.1:1/", url: "https://127.0.0.1:1/"}
	if f := coarseIndependent("aws", test); f != nil && f(chains(isrg)) {
		t.Error("a URL outside the catalog counts as independent on a cloud")
	}
	if f := coarseIndependent("", test); f == nil || !f(chains(isrg)) {
		t.Error("a test URL does not count on dev")
	}
}

// The image cloud of each platform, as the catalog names owners.
func TestCloudOf(t *testing.T) {
	for p, want := range map[string]string{"nitro": "aws", "gcp": "google", "azure": "azure", "dev": ""} {
		if got := cloudOf(p); got != want {
			t.Errorf("cloudOf(%s) = %q, want %q", p, got, want)
		}
	}
}

// The NTS clock of an image gives each coarse source the Independent of
// its cloud: on Nitro the AWS hosts get none, www.cloudflare.com one.
func TestNTSClockCoarseIndependence(t *testing.T) {
	t.Setenv("RUNNER_NTS_COARSE_URLS", "https://kms.{region}.amazonaws.com/,https://sts.{region}.amazonaws.com/,https://www.cloudflare.com/")
	s, err := ntsFlagSettings(clock.ProtocolNTS)
	if err != nil {
		t.Fatal(err)
	}
	s.cloud = "aws"
	_, coarse, err := newNTSClockWith(nil, nil, "eu-central-1", s, nil)
	if err != nil {
		t.Fatal(err)
	}
	isrg := rootCert(t, filepath.Join("..", "trusted-time", "nts", "roots", "isrg-root-x1.pem"))
	cs := &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{}, isrg}}}
	for _, src := range coarse.Src.(*clock.Quorum).Sources {
		h := src.(*clock.HTTPSDate)
		got := h.Independent != nil && h.Independent(cs)
		if want := h.URL == "https://www.cloudflare.com/"; got != want {
			t.Errorf("%s: independent %v, want %v", h.URL, got, want)
		}
	}
}
