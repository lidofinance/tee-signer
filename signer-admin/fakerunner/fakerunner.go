// Package fakerunner is a cloud runner for the tests of signer-admin and
// proof-check. It serves mutual TLS 1.3 on 127.0.0.1 with
// a client CA of its own, and answers IDENTITY and ATTEST with the dev
// platform's document and a setup state the test sets, HEALTH, PUBLIC_KEYS
// and IMPORT_SHARE_SEALED. It opens each sealed share with a real HPKE key, so a
// share sealed to its identity imports. A runner made with StartSetup has a
// setup and takes CONFIG_UPDATE (config.go). It counts the requests it gets
// by type, and signs only with the function a test gives it (SetSigner).
// Only tests use it.
package fakerunner

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/lidofinance/tee-signer/governance/runnerchain"
	cloud "github.com/lidofinance/tee-signer/signer-protocol"
	"github.com/lidofinance/tee-signer/signer-protocol/sealedimport"
	"github.com/lidofinance/tee-signer/signer-protocol/wire"
	wireadmin "github.com/lidofinance/tee-signer/signer-protocol/wire/admin"
)

// Runner is one fake runner.
type Runner struct {
	ln       net.Listener
	caCert   *x509.Certificate
	caKey    *ecdsa.PrivateKey
	tlsKey   []byte // sha256 of its TLS key, as its identity names it
	importer *sealedimport.Key

	mu     sync.Mutex
	state  cloud.SetupState
	keys   []cloud.ValidatorKey
	frames map[wire.MsgType]int
	// afterImport, if set, gives the state of the identities after each
	// import (SetAfterImport).
	afterImport *cloud.SetupState
	// config, if set (StartSetup), holds the setup and the config groups;
	// the state comes from it.
	config *configModel
	// chain is the chain of the build it plays: its certificate's name and
	// its HEALTH version (StartSetupAs).
	chain runnerchain.Chain
	// sign, if set (SetSigner), answers SIGN.
	sign func(cloud.SignRequest) (cloud.Signature, error)
	// batch: it takes IMPORT_SHARES_SEALED (ServeBatch); else it refuses
	// the type, as an older runner does.
	batch bool
	// image, if set (SetImage), is the image check HEALTH reports.
	image *cloud.ImageCheck
	// conns are the open connections (DropConns).
	conns map[net.Conn]struct{}
	// countKeys: the state reports the number of keys as imported_keys
	// (SetKeys).
	countKeys bool
	// imports counts the import requests that carry shares; faults gives
	// the fault of some of them (FaultImport).
	imports int
	faults  map[int]ImportFault
	// stored are the keys of records stored and not loaded (Restart).
	stored []cloud.ValidatorKey
	// failKeys: PUBLIC_KEYS is answered with an error (FailKeys).
	failKeys bool
}

// ImportFault is how the runner treats one import request (FaultImport).
// The answers carry the statuses and texts of the runner.
type ImportFault int

const (
	// ImportDrop keeps the keys and closes the connection without an
	// answer, as a runner that stops after it stored the shares.
	ImportDrop ImportFault = iota + 1
	// ImportStoreError keeps no key and answers PLATFORM "store share",
	// as a runner whose share write failed.
	ImportStoreError
	// ImportStoredNotLoaded stores the records and loads no key, as a
	// runner whose core refused the load after the write. The answer to
	// IMPORT_SHARE_SEALED is the core's own (SC_ERR_NOMEM "add
	// validator"); the one to a batch starts with "the batch is stored".
	// Restart loads the keys.
	ImportStoredNotLoaded
	// ImportRefuse keeps no key and answers DUPLICATE "validator already
	// loaded", as a runner that refused before it wrote anything.
	ImportRefuse
	// ImportStoredAlready keeps no key and answers as a runner that
	// refused a batch, before any write, for a key whose record its store
	// holds and did not load.
	ImportStoredAlready
	// ImportGarbage keeps the keys and answers OK with a body that does
	// not decode.
	ImportGarbage
	// ImportBusy keeps the keys and answers as a runner on which another
	// request is adding the same key at that moment.
	ImportBusy
	// ImportNoKeyLoaded keeps no key and answers as a runner whose start
	// loaded none of the share records its store lists.
	ImportNoKeyLoaded
	// ImportFull keeps the keys, as loaded by an earlier request, and
	// answers as a runner at its max_keys does for a key it holds.
	ImportFull
	// ImportOneLoaded keeps the first key, as loaded by an earlier
	// request, and refuses the request for it.
	ImportOneLoaded
	// ImportBadOrder keeps no key and answers as a runner that refuses
	// the import order.
	ImportBadOrder
)

// FailKeys makes the runner answer PUBLIC_KEYS with an error.
func (r *Runner) FailKeys() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failKeys = true
}

// FaultImport makes the runner treat its n-th import request that carries
// shares (IMPORT_SHARE_SEALED, or IMPORT_SHARES_SEALED with shares; the
// first is 1) as f says.
func (r *Runner) FaultImport(n int, f ImportFault) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.faults == nil {
		r.faults = map[int]ImportFault{}
	}
	r.faults[n] = f
}

// Restart loads the keys whose records the runner stored and did not load
// (ImportStoredNotLoaded), as its next start does.
func (r *Runner) Restart() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.keys, r.stored = append(r.keys, r.stored...), nil
}

// nextFault counts one import request with shares and returns its fault.
func (r *Runner) nextFault() ImportFault {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.imports++
	return r.faults[r.imports]
}

// finishImport applies fault f to an import request whose shares opened
// as keys and returns the answer, nil for none. batch: the request is an
// IMPORT_SHARES_SEALED.
func (r *Runner) finishImport(f ImportFault, keys []cloud.ValidatorKey, batch bool) []byte {
	// The core's refusal of a load with its table full, as the runner
	// passes it on: status SC_ERR_NOMEM, detail "add validator".
	const coreErr = "add validator"
	pk := keys[0].Pubkey.String()[:18]
	switch f {
	case ImportStoreError:
		if batch {
			return wire.EncodeError(cloud.Refused(cloud.StatusPlatform, "store shares: %d of %d records did not land, the batch is not stored: shares/%s: write failed",
				len(keys), len(keys), keys[0].Pubkey.String()[2:]))
		}
		return wire.EncodeError(cloud.Refused(cloud.StatusPlatform, "store share: write failed"))
	case ImportStoredNotLoaded:
		r.mu.Lock()
		r.stored = append(r.stored, keys...)
		r.mu.Unlock()
		if batch {
			return wire.EncodeError(cloud.Refused(cloud.StatusNoMem, "the batch is stored, %d of its %d keys did not load: %s: %v",
				len(keys), len(keys), pk, cloud.Refused(cloud.StatusNoMem, coreErr)))
		}
		return wire.EncodeError(cloud.Refused(cloud.StatusNoMem, coreErr))
	case ImportRefuse:
		if batch {
			return wire.EncodeError(cloud.Refused(cloud.StatusDuplicate, "share 0, validator %s: validator already loaded", pk))
		}
		return wire.EncodeError(cloud.Refused(cloud.StatusDuplicate, "validator already loaded"))
	case ImportNoKeyLoaded:
		return wire.EncodeError(cloud.Refused(cloud.StatusNotReady, "no key loaded: the mark log vouches for a share set that is not empty, and the store lists no share record. "+
			"Put the records back and restart, or import the shares again"))
	case ImportBadOrder:
		if batch {
			return wire.EncodeError(cloud.Refused(cloud.StatusForbidden, "share 0, validator %s: import order: expired at 1798230000 (now 1798233600)", pk))
		}
		return wire.EncodeError(cloud.Refused(cloud.StatusForbidden, "import order: expired at 1798230000 (now 1798233600)"))
	case ImportFull, ImportOneLoaded:
		n := len(keys)
		if f == ImportOneLoaded {
			n = 1
		}
		r.mu.Lock()
		r.keys = append(r.keys, keys[:n]...)
		held := len(r.keys)
		r.mu.Unlock()
		detail := "validator already loaded"
		if f == ImportFull {
			detail = fmt.Sprintf("this runner holds %d keys, its setup's max_keys is %d", held, held)
		}
		if batch {
			detail = fmt.Sprintf("share 0, validator %s: %s", pk, detail)
		}
		code := cloud.StatusDuplicate
		if f == ImportFull {
			code = cloud.StatusNoMem
		}
		return wire.EncodeError(&cloud.RefusedError{Code: code, Detail: detail})
	case ImportStoredAlready:
		return wire.EncodeError(cloud.Refused(cloud.StatusDuplicate, "validator %s: its share record is stored already; a batch adds keys only, import it with IMPORT_SHARE_SEALED", pk))
	}
	r.mu.Lock()
	r.keys = append(r.keys, keys...)
	if r.afterImport != nil && !batch {
		r.state = *r.afterImport
	}
	r.mu.Unlock()
	switch {
	case f == ImportBusy && batch:
		return wire.EncodeError(cloud.Refused(cloud.StatusDuplicate, "validator %s: another request or share of the batch is adding it", pk))
	case f == ImportBusy:
		return wire.EncodeError(cloud.Refused(cloud.StatusDuplicate, "another request is adding this validator"))
	case f == ImportDrop:
		return nil
	case f == ImportGarbage:
		return wire.EncodeOK([]byte{0xff})
	case batch:
		return wire.EncodeOK(wire.EncodeKeys(keys))
	}
	return wire.EncodeOK(wire.AppendKey(nil, keys[0]))
}

// SetKeys gives the runner these keys, as if imported, and makes its setup
// state count them (key_origin.imported_keys), as a runner's does.
func (r *Runner) SetKeys(keys []cloud.ValidatorKey) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.keys, r.countKeys = append([]cloud.ValidatorKey(nil), keys...), true
}

// DropConns closes every open connection, as a runner does with one that
// stayed idle past its timeout. New connections are served as before.
func (r *Runner) DropConns() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for c := range r.conns {
		c.Close()
	}
}

// SetImage makes HEALTH report ic as the runner's image check, as a cloud
// runner reports its own image.
func (r *Runner) SetImage(ic cloud.ImageCheck) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.image = &ic
}

// SetSigner adds k to the runner's keys and makes it answer SIGN with sign.
func (r *Runner) SetSigner(k cloud.ValidatorKey, sign func(cloud.SignRequest) (cloud.Signature, error)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.keys = append(r.keys, k)
	r.sign = sign
}

// ServeBatch makes the runner take IMPORT_SHARES_SEALED.
func (r *Runner) ServeBatch() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.batch = true
}

// SetAfterImport makes the runner report s from the first share it
// imports on, as a runner whose config changed while the shares go in.
func (r *Runner) SetAfterImport(s cloud.SetupState) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.afterImport = &s
}

// Start starts a runner whose identity carries state. It stops at the end
// of the test.
func Start(t testing.TB, state cloud.SetupState) *Runner {
	t.Helper()
	return start(t, state, runnerchain.Mainnet)
}

// start starts a runner of the build of chain f.
func start(t testing.TB, state cloud.SetupState, f runnerchain.Chain) *Runner {
	t.Helper()
	r := &Runner{state: state, frames: map[wire.MsgType]int{}, chain: f, conns: map[net.Conn]struct{}{}}
	certName := f.CertName()
	var err error
	if r.caKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fakerunner client CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &r.caKey.PublicKey, r.caKey)
	if err != nil {
		t.Fatal(err)
	}
	if r.caCert, err = x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(r.caCert)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(99), Subject: pkix.Name{CommonName: certName},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	r.tlsKey = h[:]
	if r.importer, err = sealedimport.Generate(); err != nil {
		t.Fatal(err)
	}
	r.ln, err = tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}},
		ClientAuth:   tls.RequireAndVerifyClientCert, ClientCAs: pool,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.ln.Close() })
	go func() {
		for {
			c, err := r.ln.Accept()
			if err != nil {
				return
			}
			go r.serve(c)
		}
	}()
	return r
}

// Addr is the runner's address, tcp:127.0.0.1:PORT.
func (r *Runner) Addr() string { return "tcp:" + r.ln.Addr().String() }

// SetState changes the setup state of the next identities.
func (r *Runner) SetState(s cloud.SetupState) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.state = s
}

// Seen is the number of requests of type t so far.
func (r *Runner) Seen(t wire.MsgType) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.frames[t]
}

// Keys are the keys of the shares it imported.
func (r *Runner) Keys() []cloud.ValidatorKey {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]cloud.ValidatorKey(nil), r.keys...)
}

// ClientFiles writes a client certificate of the runner's CA and its key
// into dir as client.pem and client-key.pem, and returns their paths.
func (r *Runner) ClientFiles(t testing.TB, dir string) (cert, key string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "client"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, r.caCert, &k.PublicKey, r.caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	cert, key = filepath.Join(dir, "client.pem"), filepath.Join(dir, "client-key.pem")
	if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func (r *Runner) serve(c net.Conn) {
	r.mu.Lock()
	r.conns[c] = struct{}{}
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.conns, c)
		r.mu.Unlock()
		c.Close()
	}()
	for {
		f, err := wire.ReadFrame(c)
		if err != nil {
			return
		}
		r.mu.Lock()
		r.frames[f.Type]++
		r.mu.Unlock()
		var answer []byte
		switch f.Type {
		case wire.TypeIdentity:
			nonce, err := wire.DecodeAttest(f.Payload)
			if err != nil {
				return
			}
			body, err := r.identity(nonce)
			if err != nil {
				return
			}
			answer = wire.EncodeOK(body)
		case wire.TypeAttest:
			nonce, err := wire.DecodeAttest(f.Payload)
			if err != nil {
				return
			}
			body, err := r.attest(nonce)
			if err != nil {
				return
			}
			answer = wire.EncodeOK(body)
		case wire.TypeHealth:
			h := &cloud.Health{Platform: "dev", Ready: true, ClockUnix: uint64(time.Now().Unix())}
			if !r.chain.Prod() {
				h.Version = "0.1.0" + r.chain.VersionSuffix()
			}
			r.mu.Lock()
			if r.config != nil {
				s := r.config.state(unixNow())
				h.Setup, h.ConfigHash = &s, s.SetupHash
				h.ClockSource, h.ClockTrusted = "fake", true
			}
			h.Image = r.image
			r.mu.Unlock()
			body, _ := wire.EncodeHealth(h)
			answer = wire.EncodeOK(body)
		case wire.TypePublicKeys:
			r.mu.Lock()
			fail := r.failKeys
			r.mu.Unlock()
			if answer = wire.EncodeOK(wire.EncodeKeys(r.Keys())); fail {
				answer = wire.EncodeError(cloud.Refused(cloud.StatusInternal, "key list"))
			}
		case wireadmin.TypeImportSealed:
			answer = r.importSealed(f.Payload)
		case wireadmin.TypeImportBatch:
			answer = r.importBatch(f.Payload)
		case wireadmin.TypeConfigUpdate:
			answer = r.configUpdate(f.Payload)
		case wire.TypeSign:
			answer = r.signFrame(f.Payload)
		default:
			// A type the runner does not serve, as the admin role probe sends.
			answer = wire.EncodeError(cloud.Refused(cloud.StatusForbidden, "message type 0x%02x not served", uint8(f.Type)))
		}
		if answer == nil {
			return // ImportDrop: no answer, the connection closes
		}
		if err := wire.WriteFrame(c, wire.Frame{Type: f.Type | wire.ResponseFlag, ID: f.ID, Payload: answer}); err != nil {
			return
		}
	}
}

// signFrame answers SIGN with the function of SetSigner, or refuses it
// without one.
func (r *Runner) signFrame(p []byte) []byte {
	r.mu.Lock()
	sign := r.sign
	r.mu.Unlock()
	if sign == nil {
		return wire.EncodeError(cloud.Refused(cloud.StatusForbidden, "SIGN not served"))
	}
	req, err := wire.DecodeSign(p)
	if err != nil {
		return wire.EncodeError(cloud.Refused(cloud.StatusDecode, "%v", err))
	}
	sig, err := sign(req)
	if err != nil {
		return wire.EncodeError(err)
	}
	return wire.EncodeOK(sig[:])
}

// identity is the IDENTITY answer: the state, the HPKE import key, the TLS
// key hash and the dev platform's document over them.
func (r *Runner) identity(nonce []byte) ([]byte, error) {
	state, _ := r.stateAndKeys()
	id := &cloud.Identity{State: state, TLSKeyHash: r.tlsKey}
	r.importer.Fill(id)
	var err error
	if id.Attestation, err = devDocument(nonce, cloud.IdentityUserData(nonce, id)); err != nil {
		return nil, err
	}
	return wire.EncodeIdentity(id)
}

// attest is the ATTEST answer: the state and the dev platform's document
// over it and the keys.
func (r *Runner) attest(nonce []byte) ([]byte, error) {
	state, keys := r.stateAndKeys()
	a, err := devDocument(nonce, cloud.AttestUserData(nonce, &state, cloud.KeysHash(keys)))
	if err != nil {
		return nil, err
	}
	return wire.EncodeAttestResponse(&state, a)
}

// stateAndKeys are the setup state the runner reports now and its keys.
func (r *Runner) stateAndKeys() (cloud.SetupState, []cloud.ValidatorKey) {
	r.mu.Lock()
	defer r.mu.Unlock()
	state := r.state
	if r.config != nil {
		state = r.config.state(unixNow())
	}
	if r.countKeys {
		state.KeyOrigin.Imported = uint32(len(r.keys))
	}
	return state, append([]cloud.ValidatorKey(nil), r.keys...)
}

// devDocument is the dev platform's unsigned document for nonce and ud.
func devDocument(nonce, ud []byte) (*cloud.Attestation, error) {
	doc, err := json.Marshal(map[string]any{"nonce": nonce, "user_data": ud})
	if err != nil {
		return nil, err
	}
	return &cloud.Attestation{Platform: "dev", Format: "dev-json", UserData: ud, Document: doc}, nil
}

// importBatch opens each share of the batch and keeps their keys, all or
// none. It does not check the shares against their public keys.
func (r *Runner) importBatch(p []byte) []byte {
	r.mu.Lock()
	batch := r.batch
	r.mu.Unlock()
	if !batch {
		return wire.EncodeError(cloud.Refused(cloud.StatusForbidden, "message type 0x%02x not served", uint8(wireadmin.TypeImportBatch)))
	}
	reqs, err := wireadmin.DecodeImportBatch(p)
	if err != nil {
		return wire.EncodeError(cloud.Refused(cloud.StatusDecode, "%v", err))
	}
	var fault ImportFault
	if len(reqs) > 0 {
		fault = r.nextFault()
	}
	keys := make([]cloud.ValidatorKey, 0, len(reqs))
	for i := range reqs {
		secret, err := r.importer.Open(&reqs[i])
		clear(secret[:])
		if err != nil {
			return wire.EncodeError(cloud.Refused(cloud.StatusBadKey, "share %d: %v", i, err))
		}
		keys = append(keys, cloud.ValidatorKey{Pubkey: reqs[i].Pubkey, SharePubkey: reqs[i].SharePubkey, Index: reqs[i].Index})
	}
	if len(keys) == 0 {
		return wire.EncodeOK(wire.EncodeKeys(nil))
	}
	return r.finishImport(fault, keys, true)
}

// importSealed opens the share and keeps its key. It does not check the
// share against its public key.
func (r *Runner) importSealed(p []byte) []byte {
	req, err := wireadmin.DecodeImportSealed(p)
	if err != nil {
		return wire.EncodeError(cloud.Refused(cloud.StatusDecode, "%v", err))
	}
	secret, err := r.importer.Open(&req)
	clear(secret[:])
	if err != nil {
		return wire.EncodeError(cloud.Refused(cloud.StatusBadKey, "%v", err))
	}
	k := cloud.ValidatorKey{Pubkey: req.Pubkey, SharePubkey: req.SharePubkey, Index: req.Index}
	return r.finishImport(r.nextFault(), []cloud.ValidatorKey{k}, false)
}
