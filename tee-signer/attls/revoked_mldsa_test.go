//go:build go1.27

package attls

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"
	"time"
)

// Go 1.27 takes ML-DSA certificates in crypto/x509. This release does not:
// a client certificate that an ML-DSA CA signed is refused, also by an
// empty revoked set (EncodingHashes).
func TestRevokedRefusesMLDSA(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: nextSerial(), Subject: pkix.Name{CommonName: "root ml-dsa"},
		NotBefore: now0.Add(-time.Hour), NotAfter: now0.Add(day(1)),
		IsCA: true, KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	leafKey := encKey(t, "ecdsa-p256")
	leafTmpl := &x509.Certificate{SerialNumber: nextSerial(), Subject: pkix.Name{CommonName: "client ml-dsa"},
		NotBefore: now0.Add(-time.Hour), NotAfter: now0.Add(day(1)),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, BasicConstraintsValid: true}
	der, err = x509.CreateCertificate(rand.Reader, leafTmpl, root, leafKey.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, ok := takes(der, root)
	if !ok {
		t.Fatal("crypto/x509 does not take the ML-DSA leaf")
	}
	wantContains(t, "leaf", (&Revoked{}).Check([][]*x509.Certificate{{leaf}}), "does not know signature algorithm ML-DSA-44")
}
