package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lidofinance/tee-signer/attestation-verify/runnerclient"
	"github.com/lidofinance/tee-signer/platform/dev"
	remoteadmin "github.com/lidofinance/tee-signer/signer-admin/remote/admin"
	"github.com/lidofinance/tee-signer/signer-protocol"
	"github.com/lidofinance/tee-signer/signer-protocol/wire"
	wireadmin "github.com/lidofinance/tee-signer/signer-protocol/wire/admin"
	"github.com/lidofinance/tee-signer/tee-signer/attls"
)

// The error bound of the fake coarse clock: up to MaxAdvance (75 s) ahead
// of real time, and a 15 s round trip plus the HTTP Date resolution
// behind it (clock.Anchored.Window).
const (
	coarseAhead  = 75 * time.Second
	coarseBehind = 16 * time.Second
)

// coarsePKI is a root with an admin intermediate under it. Admin leaves
// come from the intermediate, signing and attest-only leaves from the
// root, each with the dates a test picks.
type coarsePKI struct {
	root, admin       *x509.Certificate
	rootKey, adminKey *ecdsa.PrivateKey
}

func newCoarsePKI(t *testing.T) *coarsePKI {
	t.Helper()
	nb, na := time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2200, 1, 1, 0, 0, 0, 0, time.UTC)
	p := &coarsePKI{}
	p.rootKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p.root = issueCert(t, &x509.Certificate{SerialNumber: big.NewInt(21), Subject: pkix.Name{CommonName: "coarse test CA"}, NotBefore: nb, NotAfter: na,
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}, nil, p.rootKey, p.rootKey)
	p.adminKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p.admin = issueCert(t, &x509.Certificate{SerialNumber: big.NewInt(22), Subject: pkix.Name{CommonName: "coarse test admin CA"}, NotBefore: nb, NotAfter: na,
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign,
		ExtKeyUsage: clientAuth, UnknownExtKeyUsage: adminMark}, p.root, p.rootKey, p.adminKey)
	return p
}

func issueCert(t *testing.T, tmpl, parent *x509.Certificate, parentKey, key *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	if parent == nil {
		parent = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (p *coarsePKI) rootPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.root.Raw})
}

// leaf is a client certificate of role (admin, signing or attest-only)
// valid from nb to na, with its intermediate.
func (p *coarsePKI) leaf(t *testing.T, role string, nb, na time.Time) tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serial++
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "coarse test " + role}, NotBefore: nb, NotAfter: na,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: clientAuth}
	issuer, issuerKey := p.root, p.rootKey
	switch role {
	case "admin":
		tmpl.UnknownExtKeyUsage, issuer, issuerKey = adminMark, p.admin, p.adminKey
	case "attest-only":
		tmpl.UnknownExtKeyUsage = []asn1.ObjectIdentifier{backend.AttestOnlyClientOID}
	}
	c := issueCert(t, tmpl, issuer, issuerKey, key)
	out := tls.Certificate{Certificate: [][]byte{c.Raw}, PrivateKey: key}
	if role == "admin" {
		out.Certificate = append(out.Certificate, p.admin.Raw)
	}
	return out
}

// coarseEnv is a runner with a setup on a clock whose NTS time the test
// fails while its coarse clock answers, as when the time values in force
// are ones the NTS servers cannot meet.
func coarseEnv(t *testing.T) (*env, *coarsePKI) {
	t.Helper()
	e, _ := newTimeEnv(t, u64(3600))
	e.coarse = &coarseFake{fakeClock: e.clock, ahead: coarseAhead, behind: coarseBehind}
	e.restart()
	e.srv.Platform.Clock = e.coarse
	useRevoked(e)
	return e, newCoarsePKI(t)
}

// rv-7q3.15: without NTS time an admin client whose certificate holds over
// the whole error interval of the coarse clock may send IDENTITY and
// CONFIG_UPDATE, the messages a corrective config update needs. Nothing
// else, no other role, no certificate that may be outside its dates at
// some real time of that interval, no revoked one, and nothing at all
// without a coarse reading.
func TestCoarseTimeAdmitsOnlyTheCorrection(t *testing.T) {
	idReq, _ := wire.EncodeAttest(make([]byte, 32))
	type frame struct {
		typ  wire.MsgType
		body []byte
	}
	identity, update := frame{wire.TypeIdentity, idReq}, frame{wireadmin.TypeConfigUpdate, []byte{0xff}}
	type tc struct {
		name   string
		role   string
		nb, na time.Duration // the leaf dates from the coarse reading
		before bool          // the connection opened while the NTS clock answered
		revoke bool
		off    bool // no coarse reading either
		send   frame
		ok     bool
	}
	h := time.Hour
	cases := []tc{
		{name: "IDENTITY", role: "admin", nb: -h, na: h, send: identity, ok: true},
		{name: "CONFIG_UPDATE reaches the updates", role: "admin", nb: -h, na: h, send: update, ok: true},
		{name: "IDENTITY, opened with NTS time", role: "admin", nb: -h, na: h, before: true, send: identity, ok: true},
		{name: "NotAfter past the interval", role: "admin", nb: -h, na: coarseBehind + time.Second, send: identity, ok: true},
		{name: "NotBefore before the interval", role: "admin", nb: -coarseAhead - time.Second, na: h, send: identity, ok: true},
		{name: "NotAfter inside the interval", role: "admin", nb: -h, na: coarseBehind - time.Second, send: identity},
		{name: "NotAfter inside the interval, opened with NTS time", role: "admin", nb: -h, na: coarseBehind - time.Second, before: true, send: identity},
		{name: "NotBefore inside the interval", role: "admin", nb: -coarseAhead + time.Second, na: h, send: identity},
		{name: "revoked", role: "admin", nb: -h, na: h, revoke: true, send: identity},
		{name: "no coarse reading", role: "admin", nb: -h, na: h, off: true, send: identity},
		{name: "signing IDENTITY", role: "signing", nb: -h, na: h, send: identity},
		{name: "attest-only IDENTITY", role: "attest-only", nb: -h, na: h, send: identity},
	}
	for _, typ := range []wire.MsgType{wire.TypeSign, wire.TypePublicKeys, wire.TypeAttest, wireadmin.TypeImportSealed, wireadmin.TypeImportBatch} {
		cases = append(cases, tc{name: "admin " + typ.String(), role: "admin", nb: -h, na: h, send: frame{typ, nil}})
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, pki := coarseEnv(t)
			t0, _ := e.coarse.Now()
			cert := pki.leaf(t, c.role, t0.Add(c.nb), t0.Add(c.na))
			if c.revoke {
				e.srv.Revoked.Set([][32]byte{sha256.Sum256(cert.Certificate[0])})
			}
			if !c.before {
				e.clock.set(func(fc *fakeClock) { fc.err = errClockDown })
			}
			conn, err := dialNowErr(t, e.srv, pki.rootPEM(), cert, e.coarse.Now)
			if err != nil {
				t.Fatal(err)
			}
			if c.before {
				// The server handshake ends at the first read.
				if _, err := conn.call(wire.TypeHealth, nil); err != nil {
					t.Fatalf("HEALTH with NTS time: %v", err)
				}
				e.clock.set(func(fc *fakeClock) { fc.err = errClockDown })
			}
			e.clock.set(func(*fakeClock) { e.coarse.off = c.off })
			_, err = conn.call(c.send.typ, c.send.body)
			switch {
			case c.ok && c.send.typ == wireadmin.TypeConfigUpdate:
				if refusedWith(err) != backend.StatusBadRequest {
					t.Fatalf("a CONFIG_UPDATE that does not decode, on the coarse clock: %v, want BAD_REQUEST from the updates", err)
				}
			case c.ok && err != nil:
				t.Fatalf("%v on the coarse clock: %v", c.send.typ, err)
			case !c.ok && refusedWith(err) != backend.StatusForbidden:
				t.Fatalf("%v: %v, want FORBIDDEN", c.send.typ, err)
			case !c.ok:
				if _, err := conn.call(wire.TypeHealth, nil); err == nil {
					t.Fatal("the connection stays open after the refusal")
				}
			}
		})
	}
}

// A connection the coarse clock let in gets the full check once NTS time
// is back: an admin client then has its whole role, and loses it again
// when NTS time fails.
func TestCoarseAdmittedConnectionWhenNTSTimeReturns(t *testing.T) {
	e, pki := coarseEnv(t)
	t0, _ := e.coarse.Now()
	e.clock.set(func(fc *fakeClock) { fc.err = errClockDown })
	conn, err := dialNowErr(t, e.srv, pki.rootPEM(), pki.leaf(t, "admin", t0.Add(-time.Hour), t0.Add(time.Hour)), e.coarse.Now)
	if err != nil {
		t.Fatal(err)
	}
	idReq, _ := wire.EncodeAttest(make([]byte, 32))
	if _, err := conn.call(wire.TypeIdentity, idReq); err != nil {
		t.Fatalf("IDENTITY on the coarse clock: %v", err)
	}
	e.clock.set(func(fc *fakeClock) { fc.err = nil })
	if _, err := conn.call(wire.TypePublicKeys, nil); err != nil {
		t.Fatalf("PUBLIC_KEYS with NTS time back: %v", err)
	}
	e.clock.set(func(fc *fakeClock) { fc.err = errClockDown })
	if _, err := conn.call(wire.TypeIdentity, idReq); err != nil {
		t.Fatalf("IDENTITY on the coarse clock again: %v", err)
	}
	if _, err := conn.call(wire.TypePublicKeys, nil); refusedWith(err) != backend.StatusForbidden {
		t.Fatalf("PUBLIC_KEYS on the coarse clock: %v, want FORBIDDEN", err)
	}
}

// adminConnection serves s over the runner TLS configuration on the
// trusted clock now and returns a maker of attestation-verify/runnerclient
// clients of it with the admin certificate cert (dev verifier). Each one
// sends IDENTITY on each new connection and checks the runner TLS key.
func adminConnection(t *testing.T, s *Server, rootPEM []byte, cert tls.Certificate, now func() (time.Time, error)) func() *runnerclient.Client {
	t.Helper()
	cfg, keyHash, err := attls.ServerConfig(rootPEM, now, attls.WithRevoked(s.Revoked))
	if err != nil {
		t.Fatal(err)
	}
	s.ClientCAs, s.TLSKeyHash = cfg.ClientCAs, keyHash
	if s.UndatedRoots, err = attls.UndatedRoots(rootPEM); err != nil {
		t.Fatal(err)
	}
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
			go s.handleConn(ctx, attls.Server(c, cfg))
		}
	}()
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "client.pem"), filepath.Join(dir, "client-key.pem")
	var chain []byte
	for _, der := range cert.Certificate {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certFile, chain, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	conn := runnerclient.Connection{Address: "tcp:" + l.Addr().String(), ClientCert: certFile, ClientKey: keyFile,
		Attestation: runnerclient.Attestation{Verifier: runnerclient.VerifierDev, SetupSHA256: hex.EncodeToString(s.SetupHash[:])}}
	return func() *runnerclient.Client {
		c, err := conn.New(runnerclient.WithTimeout(10 * time.Second))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
}

// forbidden reports whether err is a FORBIDDEN refusal.
func forbidden(err error) bool {
	return refusedWith(err) == backend.StatusForbidden || err != nil && strings.Contains(err.Error(), "FORBIDDEN")
}

// rv-7q3.15 through the admin TLS listener and runnerclient: approvers put
// in force a time_policy the NTS clock cannot meet (a 1 ms bound), and the
// NTS time stops. Their correction still reaches the runner over mutual
// TLS, on an admin connection opened before and on a new one, which sends
// IDENTITY first: the client certificate is checked on the coarse clock.
// Without a coarse reading it is refused, and signing still waits for the
// NTS time.
func TestCorrectionOnCoarseTimeThroughAdminTLS(t *testing.T) {
	e, pki := coarseEnv(t)
	e.srv.Platform.Attester = dev.Attester{}
	t0, _ := e.coarse.Now()
	// runnerclient refuses a certificate expired by the system clock, which
	// is past the fake clock.
	clients := adminConnection(t, e.srv, pki.rootPEM(), pki.leaf(t, "admin", t0.Add(-24*time.Hour), time.Now().Add(24*time.Hour)), e.coarse.Now)
	before := clients()
	if _, err := before.Health(ctx); err != nil {
		t.Fatalf("HEALTH with NTS time: %v", err)
	}
	tight := e.body(locked, 1, e.groupHash(locked), e.now())
	tight.Locked.TimePolicy.MaxBoundMs, tight.Locked.TimePolicy.MaxSampleBoundMs = 1, 80
	h1 := hashOf(t, tight)
	if o, st, err := remoteadmin.Wrap(before.Client).ConfigUpdate(ctx, signed(t, tight, first2, nil)); err != nil || o != wireadmin.ConfigAccepted || st.Locked.Version != 1 {
		t.Fatalf("a 1 ms bound: outcome %d, %+v, %v", o, st, err)
	}
	// No quorum under 1 ms.
	e.clock.set(func(c *fakeClock) { c.err = errClockDown })
	undo := e.body(locked, 2, h1, e.now())
	raw := signed(t, undo, all3, nil)

	e.clock.set(func(*fakeClock) { e.coarse.off = true })
	if _, _, err := remoteadmin.Wrap(clients().Client).ConfigUpdate(ctx, raw); !forbidden(err) {
		t.Fatalf("the correction without a coarse reading: %v, want FORBIDDEN", err)
	}
	e.clock.set(func(*fakeClock) { e.coarse.off = false })

	// Taken, and pending until the earliest end of the coarse window
	// passes the latest end at its arrival.
	o, st, err := remoteadmin.Wrap(before.Client).ConfigUpdate(ctx, raw)
	if err != nil || o != wireadmin.ConfigAccepted || st.Locked.Pending != pending(2, hashOf(t, undo), e.now()+uint64(coarseBehind/time.Second)) {
		t.Fatalf("the correction on the admin connection opened before: outcome %d, %+v, %v", o, st, err)
	}
	e.clock.add(uint64((coarseAhead+coarseBehind)/time.Second) + 1)
	e.upd.reconcile()
	if st := e.upd.SetupState(); st.Locked != (backend.ConfigGroup{Version: 2, Hash: hashOf(t, undo)}) {
		t.Fatalf("the correction once the coarse window passed its effective time: %+v", st.Locked)
	}
	if o, _, err := remoteadmin.Wrap(clients().Client).ConfigUpdate(ctx, raw); err != nil || o != wireadmin.ConfigKnown {
		t.Fatalf("the correction on a new admin client: outcome %d, %v; want known", o, err)
	}
	if _, err := clients().PublicKeys(ctx); !forbidden(err) {
		t.Fatalf("PUBLIC_KEYS on the coarse clock: %v, want FORBIDDEN", err)
	}
	if err := e.register(e.setup.Locked.AllowedFeeRecipients[0]); refusedWith(err) != backend.StatusClock {
		t.Fatalf("signing on the coarse clock: %v, want refused for the clock", err)
	}
}
