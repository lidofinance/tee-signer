package server

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/lidofinance/tee-signer/signer-protocol"
	"github.com/lidofinance/tee-signer/signer-protocol/wire"
	"github.com/lidofinance/tee-signer/tee-signer/attls"
)

// The holder of a certificate revoked by its certificate hash may send the
// same certificate in another DER that crypto/x509 takes: the ECDSA
// signature (r, s) as (r, n-s), or bytes after the signature inside the
// outer SEQUENCE. The runner refuses it at the handshake and closes an
// open connection at its next frame, for a revoked leaf and for a leaf
// under a revoked intermediate, signing and admin clients alike.
// tee-signer/attls TestRevokedCertificateEveryEncoding covers every such
// DER; this test covers the runner's two checks.

// reencoded is der with its ECDSA signature (r, s) written as (r, n-s), n
// the order of the issuer's curve (P-256 here), and extra bytes after the
// signature inside the outer SEQUENCE.
func reencoded(t *testing.T, der []byte, extra []byte) []byte {
	t.Helper()
	var outer struct {
		TBS, Alg asn1.RawValue
		Sig      asn1.BitString
	}
	if rest, err := asn1.Unmarshal(der, &outer); err != nil || len(rest) > 0 {
		t.Fatalf("certificate: %v", err)
	}
	var sig struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(outer.Sig.Bytes, &sig); err != nil {
		t.Fatal(err)
	}
	n, _ := new(big.Int).SetString("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)
	sig.S.Sub(n, sig.S)
	sb, err := asn1.Marshal(sig)
	if err != nil {
		t.Fatal(err)
	}
	body := append(append(append([]byte(nil), outer.TBS.FullBytes...), outer.Alg.FullBytes...), asn1Elem(0x03, append([]byte{0}, sb...))...)
	return asn1Elem(0x30, append(body, extra...))
}

func asn1Elem(tag byte, content []byte) []byte {
	b, err := asn1.Marshal(asn1.RawValue{Class: int(tag >> 6), Tag: int(tag & 0x1f), IsCompound: tag&0x20 != 0, Bytes: content})
	if err != nil {
		panic(err)
	}
	return b
}

// serveRevoked serves s on loopback over the runner's TLS configuration
// with the trusted clock clk and the revoked set r, as main.go builds it,
// and returns a dialer that connects with a certificate and sends HEALTH.
func serveRevoked(t *testing.T, s *Server, rootPEM []byte, clk *movingClock, r *attls.Revoked) func(tls.Certificate) (*conn, error) {
	t.Helper()
	cfg, _, err := attls.ServerConfig(rootPEM, clk.Now, attls.WithRevoked(r))
	if err != nil {
		t.Fatal(err)
	}
	s.ClientCAs = cfg.ClientCAs
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go s.handleConn(context.Background(), attls.Server(c, cfg))
		}
	}()
	return func(cert tls.Certificate) (*conn, error) {
		peer, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { peer.Close() })
		c := tls.Client(peer, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13,
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &cert, nil }})
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		if err := c.Handshake(); err != nil {
			return nil, err
		}
		cn := &conn{t: t, c: c}
		// TLS 1.3: a refused client certificate shows at the first read.
		if _, err := cn.call(wire.TypeHealth, nil); err != nil {
			return nil, err
		}
		return cn, nil
	}
}

// roleOfChain is the role the runner gives cert (attls.RoleOf), with its
// chain verified under root.
func roleOfChain(t *testing.T, root *testCA, cert tls.Certificate) string {
	t.Helper()
	var certs []*x509.Certificate
	inter := x509.NewCertPool()
	for i, d := range cert.Certificate {
		c, err := x509.ParseCertificate(d)
		if err != nil {
			t.Fatal(err)
		}
		certs = append(certs, c)
		if i > 0 {
			inter.AddCert(c)
		}
	}
	roots := x509.NewCertPool()
	roots.AddCert(root.cert)
	chains, err := certs[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, KeyUsages: clientAuth})
	if err != nil {
		t.Fatal(err)
	}
	return attls.RoleOf(&tls.ConnectionState{PeerCertificates: certs, VerifiedChains: chains}).String()
}

func TestRevokedReencodedCertificate(t *testing.T) {
	root := newTestCA(t, nil, nil, nil)
	signCA := newTestCA(t, root, clientAuth, nil)
	adminCA := newTestCA(t, root, clientAuth, adminMark)
	for _, rl := range []struct {
		role  string
		ca    *testCA
		marks []asn1.ObjectIdentifier
	}{{"signing", signCA, nil}, {"admin", adminCA, adminMark}} {
		for _, target := range []string{"leaf", "intermediate"} {
			for _, extra := range [][]byte{nil, {0x05, 0x00}} {
				name := rl.role + " " + target
				if extra != nil {
					name += " bytes after the signature"
				}
				t.Run(name, func(t *testing.T) {
					s := roleServer(t)
					s.Revoked = &attls.Revoked{}
					clk := &movingClock{t: time.Now()}
					s.Platform.Clock = clk
					dial := serveRevoked(t, s, root.pem(), clk, s.Revoked)

					cert := rl.ca.leaf(t, clientAuth, rl.marks, rl.ca)
					revoke, shown := cert.Certificate[0], 0
					if target == "intermediate" {
						revoke, shown = rl.ca.cert.Raw, 1
					}
					sent := cert
					sent.Certificate = append([][]byte(nil), cert.Certificate...)
					sent.Certificate[shown] = reencoded(t, revoke, extra)
					if c, err := x509.ParseCertificate(sent.Certificate[shown]); err != nil || sha256.Sum256(c.Raw) == sha256.Sum256(revoke) {
						t.Fatalf("the other DER: %v", err)
					}
					if r := roleOfChain(t, root, sent); r != rl.role {
						t.Fatalf("role %q of the other DER, want %q", r, rl.role)
					}

					// Open before the revocation: closed at the next frame.
					c, err := dial(sent)
					if err != nil {
						t.Fatalf("before the revocation: %v", err)
					}
					s.Revoked.Set([][32]byte{sha256.Sum256(revoke)})
					if _, err := c.call(wire.TypeHealth, nil); refusedWith(err) != backend.StatusForbidden || !strings.Contains(err.Error(), "revoked") {
						t.Errorf("next frame after the revocation: %v, want FORBIDDEN for the revocation", err)
					}

					// A new connection: refused at the handshake.
					if _, err := dial(sent); err == nil {
						t.Errorf("a new connection after the revocation passed the handshake")
					}
					if _, err := dial(cert); err == nil {
						t.Errorf("the certificate as issued passed the handshake")
					}
				})
			}
		}
	}
}

// The attestation limits key on the certificate the issuer signed, so
// another DER of one certificate shares its limit: one certificate cannot
// take its role's whole minute by sending more DERs.
func TestAttestLimitKeysOnTheSignedCertificate(t *testing.T) {
	root := newTestCA(t, nil, nil, nil)
	for _, c := range []struct {
		name  string
		marks []asn1.ObjectIdentifier
		typ   wire.MsgType
		limit int
	}{{"attest-only", attestOnly, wire.TypeAttest, backend.AttestOnlyPerMinute}, {"signing", nil, wire.TypeIdentity, SigningIdentityPerMinute}} {
		s, _, _ := limitServer(t)
		der := root.leaf(t, clientAuth, c.marks).Certificate[0]
		ders := [][]byte{der, reencoded(t, der, nil), reencoded(t, der, []byte{0x05, 0x00})}
		clientFor := func(d []byte) *client {
			x, err := x509.ParseCertificate(d)
			if err != nil {
				t.Fatal(err)
			}
			return s.clientOf(&tls.ConnectionState{PeerCertificates: []*x509.Certificate{x}, VerifiedChains: [][]*x509.Certificate{{x, root.cert}}})
		}
		for n := 1; n <= c.limit; n++ {
			if _, err := s.dispatchFor(context.Background(), attestFrame(c.typ, byte(n)), clientFor(ders[n%len(ders)])); err != nil {
				t.Fatalf("%s: fresh attestation %d: %v", c.name, n, err)
			}
		}
		for i, d := range ders {
			if _, err := s.dispatchFor(context.Background(), attestFrame(c.typ, 200), clientFor(d)); refusedWith(err) != backend.StatusRateLimited {
				t.Errorf("%s: DER %d over the certificate's limit: %v, want RATE_LIMITED", c.name, i, err)
			}
		}
	}
}
