package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const day = 24 * time.Hour

// caUntil is a CA certificate named cn that expires at notAfter.
func caUntil(t *testing.T, cn string, notAfter time.Time) []byte {
	t.Helper()
	return caFromTo(t, cn, time.Now().Add(-1000*day), notAfter)
}

// caFromTo is a CA certificate named cn, valid from notBefore to notAfter.
func caFromTo(t *testing.T, cn string, notBefore, notAfter time.Time) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: notBefore, NotAfter: notAfter,
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// setupWithRoots runs setup on a three-signer file that pins roots, with
// the extra flags, and returns its output.
func setupWithRoots(t *testing.T, flags []string, roots ...[]byte) string {
	t.Helper()
	dir := t.TempDir()
	text := setupText(dir, roots[0], genesisTime(), lockedText(approvers(t, dir, 3), 2, 0, fee1), names...)
	for _, r := range roots[1:] {
		text = strings.Replace(text, "max_keys = ", "allowed_client_ca = "+base64.StdEncoding.EncodeToString(r)+"\nmax_keys = ", 1)
	}
	conf := writeFile(t, filepath.Join(dir, "setup.conf"), text)
	return mustTool(t, append(append([]string{"setup"}, flags...), "-out", filepath.Join(dir, "setups"), conf)...)
}

// setup prints the dates of every pinned client root and warns when the
// roots do not cover -client-ca-days (730 by default) without a gap, or
// when none is valid yet: without a valid root the runner takes no client,
// and no update changes the roots of a setup. The warning never fails the
// command.
func TestSetupClientRootExpiry(t *testing.T) {
	t0 := time.Now()
	short, long := caUntil(t, "short root", t0.Add(400*day)), caUntil(t, "long root", t0.Add(3000*day))
	const warn = "WARNING signer s1: the last allowed_client_ca root expires on "
	for _, tc := range []struct {
		name  string
		flags []string
		roots [][]byte
		warns bool
		want  []string
	}{
		{"one short root", nil, [][]byte{short}, true, []string{`s1 client_ca "CN=short root" sha256 `, " not_after " + t0.Add(400*day).UTC().Format("2006-01-02"),
			"in 399 days", "less than the 730 days", "no update changes the roots"}},
		{"one long root", nil, [][]byte{long}, false, []string{`s2 client_ca "CN=long root" sha256 `}},
		{"a long root next to a short one", nil, [][]byte{short, long}, false, []string{`s3 client_ca "CN=short root"`, `s3 client_ca "CN=long root"`}},
		{"a shorter planned life", []string{"-client-ca-days", "300"}, [][]byte{short}, false, nil},
		{"a longer planned life", []string{"-client-ca-days", "3650"}, [][]byte{long}, true, []string{"less than the 3650 days"}},
		{"the warning turned off", []string{"-client-ca-days", "0"}, [][]byte{short}, false, []string{`s1 client_ca "CN=short root"`}},
		{"a period past 292 years", []string{"-client-ca-days", "200000"}, [][]byte{short}, true, []string{"less than the 200000 days", "this machine's clock"}},
		{"a root that is not valid yet", nil, [][]byte{caFromTo(t, "future root", t0.Add(900*day), t0.Add(3000*day))}, false,
			[]string{"WARNING signer s1: no allowed_client_ca root is valid at ", "the first is valid from " + t0.Add(900*day).UTC().Format("2006-01-02"),
				`client_ca "CN=future root" sha256 `, " not_before " + t0.Add(900*day).UTC().Format("2006-01-02")}},
		{"a gap before the long root", nil, [][]byte{caUntil(t, "ending root", t0.Add(30*day)), caFromTo(t, "later root", t0.Add(60*day), t0.Add(3000*day))}, false,
			[]string{"WARNING signer s1: an allowed_client_ca root expires on ", "the next root is valid only from "}},
		{"an expired root", nil, [][]byte{caUntil(t, "old root", t0.Add(-day))}, false,
			[]string{"WARNING signer s1: every allowed_client_ca root has expired, the last on ", "takes no client"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := setupWithRoots(t, tc.flags, tc.roots...)
			wantIn(t, out, tc.want...)
			if got := strings.Contains(out, warn); got != tc.warns {
				t.Fatalf("expiry warning printed: %t, want %t:\n%s", got, tc.warns, out)
			}
			if len(setupHashes(out)) != 3 {
				t.Fatalf("setup did not write three setups:\n%s", out)
			}
		})
	}
}

// status warns on stderr when a member's client roots cover less than 180
// days, and passes as before.
func TestStatusClientRootExpiry(t *testing.T) {
	fc := newFakeCluster(t) // its root lives a day
	mustTool(t, "pin", "-cluster", fc.cluster)
	f, err := os.Create(fc.path("stderr"))
	if err != nil {
		t.Fatal(err)
	}
	stderr := os.Stderr
	os.Stderr = f
	out, err := tool(t, "status", "-cluster", fc.cluster)
	os.Stderr = stderr
	f.Close()
	if err != nil {
		t.Fatalf("status: %v\n%s", err, out)
	}
	if strings.Contains(out, "WARNING") {
		t.Fatalf("the warning is in the status lines:\n%s", out)
	}
	wantIn(t, string(mustRead(t, f.Name())), "warning: s1: the last allowed_client_ca root expires on ", "less than the 180 days", "warning: s3: ")
}

// A negative -client-ca-days is refused with its reason, before any setup
// is written.
func TestSetupClientRootDaysNegative(t *testing.T) {
	dir := t.TempDir()
	conf := writeFile(t, filepath.Join(dir, "setup.conf"), setupText(dir, caDER(t), genesisTime(), lockedText(approvers(t, dir, 3), 2, 0, fee1), names...))
	out := failTool(t, "setup", "-client-ca-days", "-1", "-out", filepath.Join(dir, "setups"), conf)
	wantIn(t, out, "-client-ca-days -1: want 0 (no warning) or a number of days")
	if _, err := os.Stat(filepath.Join(dir, "setups")); !os.IsNotExist(err) {
		t.Fatalf("setup wrote its folder (stat: %v)", err)
	}
}
