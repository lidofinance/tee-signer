package attls

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"
)

// A certificate has more than one DER that crypto/x509 parses as the same
// certificate with the issuer's signature valid. A revocation by
// certificate hash must hold against each of them. These tests take a
// certificate as issued, write it again in each way the DER can change
// without the issuer's key, and check what crypto/x509 does with it:
// either it refuses that DER, or the revoked set that lists the hash of
// the certificate as issued refuses it.

// ---- DER editing ----

// derTLV reads the DER element at the start of b: its tag, the length of
// its header and the length of its contents.
func derTLV(b []byte) (tag byte, hdr, n int, ok bool) {
	if len(b) < 2 {
		return 0, 0, 0, false
	}
	l := int(b[1])
	if l < 0x80 {
		hdr, n = 2, l
	} else {
		k := l & 0x7f
		if k == 0 || k > 3 || len(b) < 2+k {
			return 0, 0, 0, false
		}
		for _, x := range b[2 : 2+k] {
			n = n<<8 | int(x)
		}
		hdr = 2 + k
	}
	if hdr+n > len(b) {
		return 0, 0, 0, false
	}
	return b[0], hdr, n, true
}

// derLen is the minimal DER length of n.
func derLen(n int) []byte {
	switch {
	case n < 0x80:
		return []byte{byte(n)}
	case n < 0x100:
		return []byte{0x81, byte(n)}
	case n < 0x10000:
		return []byte{0x82, byte(n >> 8), byte(n)}
	}
	return []byte{0x83, byte(n >> 16), byte(n >> 8), byte(n)}
}

func derElem(tag byte, content []byte) []byte {
	return append(append([]byte{tag}, derLen(len(content))...), content...)
}

// certDER is a certificate DER in parts: the TBSCertificate element, the
// outer AlgorithmIdentifier element, the contents of the signature BIT
// STRING (the unused-bits byte first) and what follows that BIT STRING
// inside the outer SEQUENCE.
type certDER struct {
	tbs, alg, bits, rest []byte
}

func splitCert(t *testing.T, der []byte) certDER {
	t.Helper()
	tag, hdr, n, ok := derTLV(der)
	if !ok || tag != 0x30 || hdr+n != len(der) {
		t.Fatal("certificate: no outer SEQUENCE")
	}
	in := der[hdr:]
	var p certDER
	for i, want := range []byte{0x30, 0x30, 0x03} {
		tag, h, m, ok := derTLV(in)
		if !ok || tag != want {
			t.Fatalf("certificate: element %d", i)
		}
		switch i {
		case 0:
			p.tbs = in[:h+m]
		case 1:
			p.alg = in[:h+m]
		case 2:
			p.bits = append([]byte(nil), in[h:h+m]...)
		}
		in = in[h+m:]
	}
	p.rest = in
	return p
}

func (p certDER) join() []byte {
	b := append(append(append([]byte(nil), p.tbs...), p.alg...), derElem(0x03, p.bits)...)
	return derElem(0x30, append(b, p.rest...))
}

// ecdsaSig is an ECDSA signature: SEQUENCE { r INTEGER, s INTEGER }.
type ecdsaSig struct{ R, S *big.Int }

func (p certDER) ecdsa(t *testing.T) ecdsaSig {
	t.Helper()
	var s ecdsaSig
	if rest, err := asn1.Unmarshal(p.bits[1:], &s); err != nil || len(rest) > 0 {
		t.Fatalf("ECDSA signature: %v", err)
	}
	return s
}

func (p certDER) withECDSA(t *testing.T, s ecdsaSig) certDER {
	t.Helper()
	b, err := asn1.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	p.bits = append([]byte{0}, b...)
	return p
}

// withPad is p with its signature BIT STRING given k unused bits: the
// signature shifted left by k bits, the bits it shifts out dropped.
// crypto/x509 keeps the BIT STRING right-aligned, which shifts it back.
func (p certDER) withPad(k uint) certDER {
	sig := p.bits[1:]
	out := make([]byte, len(sig))
	for i := range sig {
		out[i] = sig[i] << k
		if i+1 < len(sig) {
			out[i] |= sig[i+1] >> (8 - k)
		}
	}
	p.bits = append([]byte{byte(k)}, out...)
	return p
}

// ---- issuers of each signature algorithm ----

type encCert struct {
	cert *x509.Certificate
	key  crypto.Signer
	alg  string
}

func encKey(t *testing.T, alg string) crypto.Signer {
	t.Helper()
	var k crypto.Signer
	var err error
	switch alg {
	case "ecdsa-p256":
		k, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ecdsa-p384":
		k, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "ecdsa-p521":
		k, err = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case "ecdsa-p224":
		k, err = ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	case "rsa-pkcs1", "rsa-pss":
		k, err = rsa.GenerateKey(rand.Reader, 2048)
	case "ed25519":
		_, k, err = ed25519.GenerateKey(rand.Reader)
	default:
		t.Fatalf("algorithm %s", alg)
	}
	if err != nil {
		t.Fatal(err)
	}
	return k
}

var encSigAlg = map[string]x509.SignatureAlgorithm{
	"ecdsa-p256": x509.ECDSAWithSHA256, "ecdsa-p384": x509.ECDSAWithSHA384,
	"ecdsa-p521": x509.ECDSAWithSHA512, "ecdsa-p224": x509.ECDSAWithSHA256,
	"rsa-pkcs1": x509.SHA256WithRSA, "rsa-pss": x509.SHA256WithRSAPSS, "ed25519": x509.PureEd25519,
}

// encIssue issues a certificate for a new key of alg under parent (nil:
// self-signed). An RSA or Ed25519 signature is issued again until its
// first byte is zero, so that every count of unused bits applies to it; an
// ECDSA signature starts with 0x30, the SEQUENCE tag.
func encIssue(t *testing.T, parent *encCert, alg, name string, isCA bool) *encCert {
	t.Helper()
	key := encKey(t, alg)
	for range 4096 {
		tmpl := &x509.Certificate{SerialNumber: nextSerial(), Subject: pkix.Name{CommonName: name},
			NotBefore: now0.Add(-time.Hour), NotAfter: now0.Add(day(1)),
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, BasicConstraintsValid: true}
		if isCA {
			tmpl.IsCA, tmpl.KeyUsage = true, x509.KeyUsageCertSign
		} else {
			tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		}
		issuer, signer, salg := tmpl, key, alg
		if parent != nil {
			issuer, signer, salg = parent.cert, parent.key, parent.alg
		}
		tmpl.SignatureAlgorithm = encSigAlg[salg]
		der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, key.Public(), signer)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		if c.Signature[0] == 0 || strings.HasPrefix(salg, "ecdsa-") {
			return &encCert{cert: c, key: key, alg: alg}
		}
	}
	t.Fatalf("%s: no signature with a zero first byte", name)
	return nil
}

// curveOrder is the order of an ECDSA issuer's curve, nil for the other
// algorithms.
func curveOrder(c *encCert) *big.Int {
	if k, ok := c.key.Public().(*ecdsa.PublicKey); ok {
		return k.Curve.Params().N
	}
	return nil
}

// reverse is b in the other byte order (Ed25519 scalars are little-endian).
func reverse(b []byte) []byte {
	out := make([]byte, len(b))
	for i, x := range b {
		out[len(b)-1-i] = x
	}
	return out
}

// encoding is one DER of a certificate and whether crypto/x509 takes it.
type encoding struct {
	name   string
	der    []byte
	accept bool
}

// encodings are the DERs of cert, issued by issuer, that differ from it
// in one way or a few: those crypto/x509 takes with the issuer's
// signature valid, and those it refuses.
func encodings(t *testing.T, cert, issuer *encCert) []encoding {
	t.Helper()
	raw := cert.cert.Raw
	p := splitCert(t, raw)
	sig := p.bits[1:]
	var out []encoding
	add := func(name string, der []byte, accept bool) {
		out = append(out, encoding{name, der, accept})
	}

	// The signature BIT STRING with 1 to 7 unused bits: taken when the
	// bits it shifts out are zero.
	for k := uint(1); k <= 7; k++ {
		add(fmt.Sprintf("signature with %d unused bits", k), p.withPad(k).join(), sig[0]>>(8-k) == 0)
	}
	bad := p.withPad(1)
	bad.bits[len(bad.bits)-1] |= 1
	add("an unused bit set", bad.join(), false)

	// Bytes after the signature, inside the outer SEQUENCE, which the
	// parser does not read; and after the outer SEQUENCE, which it refuses.
	for _, extra := range [][]byte{{0x05, 0x00}, {0xde, 0xad}, bytes.Repeat([]byte{0}, 300)} {
		q := p
		q.rest = extra
		add(fmt.Sprintf("%d bytes %x... after the signature", len(extra), extra[:2]), q.join(), true)
	}
	add("bytes after the certificate", append(append([]byte(nil), raw...), 0x05, 0x00), false)

	// The outer AlgorithmIdentifier with a NULL parameter added or taken
	// away: it must equal the one in the TBSCertificate byte for byte.
	q := p
	_, h, n, _ := derTLV(p.alg)
	if c := p.alg[h : h+n]; bytes.HasSuffix(c, []byte{0x05, 0x00}) {
		q.alg = derElem(0x30, c[:len(c)-2])
	} else {
		q.alg = derElem(0x30, append(append([]byte(nil), c...), 0x05, 0x00))
	}
	add("outer algorithm NULL changed", q.join(), false)

	// Lengths: the outer SEQUENCE length in a longer form, and indefinite.
	_, h, n, _ = derTLV(raw)
	long := append([]byte{0x30, byte(0x80 | (h - 1)), 0}, raw[2:h]...)
	if h == 2 {
		long = []byte{0x30, 0x81, byte(n)}
	}
	add("outer length not minimal", append(long, raw[h:]...), false)
	add("outer length indefinite", append(append([]byte{0x30, 0x80}, raw[h:]...), 0, 0), false)

	switch order := curveOrder(issuer); {
	case order != nil:
		s := p.ecdsa(t)
		neg := p.withECDSA(t, ecdsaSig{s.R, new(big.Int).Sub(order, s.S)})
		add("ecdsa (r, n-s)", neg.join(), true)
		add("ecdsa (r, n-s), 1 unused bit", neg.withPad(1).join(), true)
		neg2 := neg.withPad(2)
		neg2.rest = []byte{0x05, 0x00}
		add("ecdsa (r, n-s), 2 unused bits, bytes after", neg2.join(), true)
		add("ecdsa (r, s+n)", p.withECDSA(t, ecdsaSig{s.R, new(big.Int).Add(s.S, order)}).join(), false)
		add("ecdsa (r+n, s)", p.withECDSA(t, ecdsaSig{new(big.Int).Add(s.R, order), s.S}).join(), false)
		// s with a leading zero byte the INTEGER does not need.
		rb, err := asn1.Marshal(s.R)
		if err != nil {
			t.Fatal(err)
		}
		sb := s.S.Bytes()
		if sb[0]&0x80 != 0 {
			sb = append([]byte{0}, sb...)
		}
		z := p
		z.bits = append([]byte{0}, derElem(0x30, append(rb, derElem(0x02, append([]byte{0}, sb...))...))...)
		add("ecdsa s not minimal", z.join(), false)
	case issuer.alg == "ed25519":
		// S + L, L the group order: the same S mod L, not reduced.
		l, _ := new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)
		sl := new(big.Int).Add(new(big.Int).SetBytes(reverse(sig[32:])), l).FillBytes(make([]byte, 32))
		q := p
		q.bits = append(append([]byte{0}, sig[:32]...), reverse(sl)...)
		add("ed25519 S+L", q.join(), false)
	default: // RSA
		nm := issuer.key.Public().(*rsa.PublicKey).N
		if sn := new(big.Int).Add(new(big.Int).SetBytes(sig), nm); len(sn.Bytes()) <= len(sig) {
			q := p
			q.bits = append([]byte{0}, sn.FillBytes(make([]byte, len(sig)))...)
			add("rsa signature + N", q.join(), false)
		}
	}
	// A signature with a leading zero byte, one byte longer.
	z := p
	z.bits = append([]byte{0, 0}, sig...)
	add("signature with a leading zero byte", z.join(), false)
	return out
}

// takes reports whether crypto/x509 parses der with the issuer's
// signature valid, and the certificate if it does.
func takes(der []byte, issuer *x509.Certificate) (*x509.Certificate, bool) {
	c, err := x509.ParseCertificate(der)
	if err != nil || c.CheckSignatureFrom(issuer) != nil {
		return nil, false
	}
	return c, true
}

// Every DER of a revoked leaf or intermediate that crypto/x509 takes is
// refused by the hash of the certificate as issued, for each issuer
// signature algorithm the client CA rules allow. The DERs it refuses are
// listed too, so a Go change that takes one fails here.
func TestRevokedCertificateEveryEncoding(t *testing.T) {
	for _, alg := range []string{"ecdsa-p224", "ecdsa-p256", "ecdsa-p384", "ecdsa-p521", "rsa-pkcs1", "rsa-pss", "ed25519"} {
		root := encIssue(t, nil, alg, "root "+alg, true)
		inter := encIssue(t, root, alg, "intermediate "+alg, true)
		leaf := encIssue(t, inter, "ecdsa-p256", "client "+alg, false)
		for _, c := range []struct {
			what         string
			cert, issuer *encCert
			chain        func(*x509.Certificate) []*x509.Certificate
		}{
			{"leaf", leaf, inter, func(x *x509.Certificate) []*x509.Certificate { return []*x509.Certificate{x, inter.cert, root.cert} }},
			{"intermediate", inter, root, func(x *x509.Certificate) []*x509.Certificate { return []*x509.Certificate{leaf.cert, x, root.cert} }},
		} {
			r := &Revoked{}
			r.Set([][32]byte{sha256.Sum256(c.cert.cert.Raw)})
			byTBS := &Revoked{}
			byTBS.Set([][32]byte{sha256.Sum256(c.cert.cert.RawTBSCertificate)})
			for _, set := range []*Revoked{r, byTBS} {
				if err := set.Check([][]*x509.Certificate{c.chain(c.cert.cert)}); err == nil {
					t.Fatalf("%s %s as issued: not refused", alg, c.what)
				}
			}
			for _, e := range encodings(t, c.cert, c.issuer) {
				name := alg + " " + c.what + ": " + e.name
				x, ok := takes(e.der, c.issuer.cert)
				if ok != e.accept {
					t.Errorf("%s: crypto/x509 takes it %v, want %v", name, ok, e.accept)
					continue
				}
				if !ok {
					continue
				}
				if !bytes.Equal(x.RawTBSCertificate, c.cert.cert.RawTBSCertificate) || bytes.Equal(x.Raw, c.cert.cert.Raw) {
					t.Fatalf("%s: not another DER of the same certificate", name)
				}
				for i, set := range []*Revoked{r, byTBS} {
					if err := set.Check([][]*x509.Certificate{c.chain(x)}); err == nil {
						t.Errorf("%s: a revoked certificate passes (entry %d: 0 DER hash, 1 TBS hash)", name, i)
					} else {
						wantContains(t, name, err, "is revoked")
					}
				}
			}
		}
	}
}

// An ECDSA signature (r, s) is also valid as (r, n-s), and an issuer may
// write either. A revocation by the hash of one form holds against the
// other.
func TestRevokedEitherECDSAForm(t *testing.T) {
	root := encIssue(t, nil, "ecdsa-p256", "root", true)
	leaf := encIssue(t, root, "ecdsa-p256", "client", false)
	p := splitCert(t, leaf.cert.Raw)
	s := p.ecdsa(t)
	other, ok := takes(p.withECDSA(t, ecdsaSig{s.R, new(big.Int).Sub(curveOrder(root), s.S)}).join(), root.cert)
	if !ok {
		t.Fatal("the other ECDSA form does not verify")
	}
	for _, c := range []struct {
		name          string
		listed, shown *x509.Certificate
	}{{"issued form listed", leaf.cert, other}, {"other form listed", other, leaf.cert}} {
		r := &Revoked{}
		r.Set([][32]byte{sha256.Sum256(c.listed.Raw)})
		wantContains(t, c.name, r.Check([][]*x509.Certificate{{c.shown, root.cert}}), "is revoked")
	}
}

// The handshake refuses a revoked leaf, and a leaf under a revoked
// intermediate, that the client sends in another DER.
func TestRevokedReencodedAtHandshake(t *testing.T) {
	root := encIssue(t, nil, "ecdsa-p256", "root", true)
	inter := encIssue(t, root, "ecdsa-p256", "intermediate", true)
	leaf := encIssue(t, inter, "ecdsa-p256", "client", false)
	other := encIssue(t, inter, "ecdsa-p256", "other client", false)
	negS := func(c, issuer *encCert) []byte {
		p := splitCert(t, c.cert.Raw)
		s := p.ecdsa(t)
		return p.withECDSA(t, ecdsaSig{s.R, new(big.Int).Sub(curveOrder(issuer), s.S)}).join()
	}
	revoked := &Revoked{}
	cfg, _, err := ServerConfig(certPEM(root.cert), (&testClock{t: now0}).Now, WithRevoked(revoked))
	if err != nil {
		t.Fatal(err)
	}
	addr, hs := start(t, cfg)
	expect := func(name string, c *encCert, chain [][]byte, ok bool) {
		t.Helper()
		_, err := try(t, addr, &tls.Config{Certificates: []tls.Certificate{{Certificate: chain, PrivateKey: c.key}}})
		srv := handshakeResult(t, hs)
		if ok && (err != nil || srv != nil) {
			t.Fatalf("%s: refused: client %v, server %v", name, err, srv)
		}
		if !ok {
			if err == nil {
				t.Fatalf("%s: accepted", name)
			}
			wantContains(t, name, srv, "is revoked")
		}
	}
	leafNeg, interNeg := negS(leaf, inter), negS(inter, root)
	expect("nothing revoked, leaf in another DER", leaf, [][]byte{leafNeg, interNeg}, true)

	revoked.Set([][32]byte{sha256.Sum256(leaf.cert.Raw)})
	expect("revoked leaf in another DER", leaf, [][]byte{leafNeg, inter.cert.Raw}, false)
	expect("revoked leaf with 1 unused bit", leaf, [][]byte{splitCert(t, leaf.cert.Raw).withPad(1).join(), inter.cert.Raw}, false)
	expect("another leaf", other, [][]byte{other.cert.Raw, interNeg}, true)

	revoked.Set([][32]byte{sha256.Sum256(inter.cert.Raw)})
	expect("leaf under the revoked intermediate in another DER", leaf, [][]byte{leaf.cert.Raw, interNeg}, false)
	expect("other leaf under the revoked intermediate in another DER", other, [][]byte{other.cert.Raw, interNeg}, false)
}

// An issuer may write a DER that is not the shortest: here with bytes
// after the signature. An entry of the SHA-256 of its TBSCertificate
// refuses that DER and the shortest one the holder can send instead.
func TestRevokedByTBSHashNonCanonicalIssued(t *testing.T) {
	root := encIssue(t, nil, "ecdsa-p256", "root", true)
	leaf := encIssue(t, root, "ecdsa-p256", "client", false)
	p := splitCert(t, leaf.cert.Raw)
	p.rest = []byte{0x05, 0x00}
	issued, ok := takes(p.join(), root.cert)
	if !ok {
		t.Fatal("the issued DER with bytes after the signature does not verify")
	}
	shortest := leaf.cert
	r := &Revoked{}
	r.Set([][32]byte{sha256.Sum256(issued.RawTBSCertificate)})
	for name, c := range map[string]*x509.Certificate{"as issued": issued, "shortest DER": shortest} {
		wantContains(t, name, r.Check([][]*x509.Certificate{{c, root.cert}}), "is revoked")
	}
}

// A certificate whose DER encoding/asn1 cannot read again has no shortest
// form to hash, so the revocation check refuses it rather than match
// c.Raw alone. crypto/x509 and encoding/asn1 take the same DER for the
// outer SEQUENCE and the AlgorithmIdentifier, so no such certificate was
// found; the test forces the error through reparse.
func TestRevokedUnreadableCertificate(t *testing.T) {
	root := encIssue(t, nil, "ecdsa-p256", "root", true)
	leaf := encIssue(t, root, "ecdsa-p256", "client", false)
	old := reparse
	t.Cleanup(func() { reparse = old })
	reparse = func([]byte, any) ([]byte, error) { return nil, errors.New("test: unreadable") }
	for name, r := range map[string]*Revoked{"empty set": {}, "another entry": func() *Revoked { x := &Revoked{}; x.Set([][32]byte{{1}}); return x }()} {
		wantContains(t, name, r.Check([][]*x509.Certificate{{leaf.cert, root.cert}}), "cannot be read again")
	}
}

// A certificate of a signature algorithm that EncodingHashes does not
// list is refused, also by an empty set: nobody checked whether its
// signature has a second form.
func TestRevokedUnknownSignatureAlgorithm(t *testing.T) {
	root := encIssue(t, nil, "ecdsa-p256", "root", true)
	leaf := encIssue(t, root, "ecdsa-p256", "client", false)
	for _, alg := range []x509.SignatureAlgorithm{x509.UnknownSignatureAlgorithm, x509.DSAWithSHA256, x509.SignatureAlgorithm(1000)} {
		c := *leaf.cert
		c.SignatureAlgorithm = alg
		if _, err := EncodingHashes(&c); err == nil {
			t.Errorf("%v: EncodingHashes gives no error", alg)
		}
		wantContains(t, alg.String(), (&Revoked{}).Check([][]*x509.Certificate{{&c, root.cert}}), "does not know signature algorithm")
	}
	if err := (&Revoked{}).Check([][]*x509.Certificate{{leaf.cert, root.cert}}); err != nil {
		t.Fatalf("the certificate as issued: %v", err)
	}
}

// An ECDSA signature that cannot be read as SEQUENCE { r, s } with s above
// zero has no (r, n-s) form to hash, so the certificate is refused.
// crypto/ecdsa refuses each of these signatures, so no handshake gets
// here; the test sets the parsed field.
func TestRevokedUnreadableECDSASignature(t *testing.T) {
	root := encIssue(t, nil, "ecdsa-p256", "root", true)
	leaf := encIssue(t, root, "ecdsa-p256", "client", false)
	s := splitCert(t, leaf.cert.Raw).ecdsa(t)
	marshal := func(v any) []byte {
		b, err := asn1.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for name, sig := range map[string][]byte{
		"not DER":         {0xde, 0xad},
		"empty":           nil,
		"bytes after":     append(marshal(s), 0),
		"s zero":          marshal(ecdsaSig{s.R, big.NewInt(0)}),
		"s below zero":    marshal(ecdsaSig{s.R, big.NewInt(-1)}),
		"one INTEGER":     marshal(struct{ R *big.Int }{s.R}),
		"an OCTET STRING": marshal([]byte{1}),
	} {
		c := *leaf.cert
		c.Signature = sig
		wantContains(t, name, (&Revoked{}).Check([][]*x509.Certificate{{&c, root.cert}}), "ECDSA signature cannot be read")
	}
}
