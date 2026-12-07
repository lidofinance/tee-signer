//go:build dvt && !debugimport

package server

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lidofinance/tee-signer/governance/setupwire"
	"github.com/lidofinance/tee-signer/signer-protocol"
	"github.com/lidofinance/tee-signer/signer-protocol/sealedimport"
	"github.com/lidofinance/tee-signer/signer-protocol/wire"
	wireadmin "github.com/lidofinance/tee-signer/signer-protocol/wire/admin"
	"github.com/lidofinance/tee-signer/slashing-log"
)

// newSSVEnv is a runner whose setup says signing_mode = ssv_share.
func newSSVEnv(t *testing.T) *tgtEnv {
	t.Helper()
	return newShareTgtEnv(t, "dev", func(s *setupwire.Setup) { s.SigningMode = setupwire.SigningModeSSVShare })
}

func (e *tgtEnv) sendOperatorKey(der []byte) ([]byte, error) {
	e.t.Helper()
	sealed, err := sealedimport.SealBytes(e.sealTo(), wireadmin.OperatorKeyAAD, der)
	if err != nil {
		e.t.Fatal(err)
	}
	p, err := wireadmin.EncodeImportOperatorKey(sealed)
	if err != nil {
		e.t.Fatal(err)
	}
	return e.srv.dispatch(ctx, wire.Frame{Type: wireadmin.TypeImportOperatorKey, Payload: p})
}

func newOperatorKey(t *testing.T) (*rsa.PrivateKey, []byte) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k, x509.MarshalPKCS1PrivateKey(k)
}

// The SSV operator key of an ssv_share runner: imported sealed once, its
// public key served, SHA-256 digests signed as ssv-signer signs them, the
// key kept across a restart, and a second key refused.
func TestOperatorKey(t *testing.T) {
	e := newSSVEnv(t)
	k, der := newOperatorKey(t)

	_, err := e.srv.dispatch(ctx, wire.Frame{Type: wire.TypeOperatorIdentity})
	if backend.StatusOf(err) != backend.StatusUnknownValidator {
		t.Fatalf("OPERATOR_IDENTITY before an import: %v", err)
	}
	pub, err := e.sendOperatorKey(der)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if string(pub) != string(want) {
		t.Fatal("the import answers another public key")
	}

	check := func() {
		t.Helper()
		got, err := e.srv.dispatch(ctx, wire.Frame{Type: wire.TypeOperatorIdentity})
		if err != nil || string(got) != string(want) {
			t.Fatalf("OPERATOR_IDENTITY: %v", err)
		}
		msg := []byte("an SSV message")
		d := sha256.Sum256(msg)
		sig, err := e.srv.dispatch(ctx, wire.Frame{Type: wire.TypeOperatorSign, Payload: d[:]})
		if err != nil {
			t.Fatal(err)
		}
		if err := rsa.VerifyPKCS1v15(&k.PublicKey, crypto.SHA256, d[:], sig); err != nil {
			t.Fatalf("OPERATOR_SIGN: %v", err)
		}
		if _, err := e.srv.dispatch(ctx, wire.Frame{Type: wire.TypeOperatorSign, Payload: msg}); backend.StatusOf(err) != backend.StatusBadRequest {
			t.Fatalf("OPERATOR_SIGN of a payload that is not a digest: %v", err)
		}
	}
	check()

	_, other := newOperatorKey(t)
	if _, err := e.sendOperatorKey(other); backend.StatusOf(err) != backend.StatusDuplicate {
		t.Fatalf("a second operator key: %v", err)
	}

	e.restart()
	check()
	if _, err := e.sendOperatorKey(other); backend.StatusOf(err) != backend.StatusDuplicate {
		t.Fatalf("a second operator key after a restart: %v", err)
	}
}

// With a state copy, the operator key comes back as the shares do after
// a start that lost the local store, as every restart on Azure ACI.
func TestOperatorKeyStateCopy(t *testing.T) {
	e := newSSVEnv(t)
	fl, err := markstore.NewFileLog(filepath.Join(e.dir, "copy"))
	if err != nil {
		t.Fatal(err)
	}
	e.copyLog = fl
	e.restart()
	k, der := newOperatorKey(t)
	if _, err := e.sendOperatorKey(der); err != nil {
		t.Fatal(err)
	}
	e.store = &shareStore{m: map[string][]byte{}}
	e.restart()
	want, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if got, err := e.srv.dispatch(ctx, wire.Frame{Type: wire.TypeOperatorIdentity}); err != nil || string(got) != string(want) {
		t.Fatalf("OPERATOR_IDENTITY after a start from the state copy: %v", err)
	}
}

// A stored operator key that no longer opens, as after a new sealing key
// on Nitro or GCP: the runner says so, and an import replaces it.
func TestOperatorKeyReplaceUnopened(t *testing.T) {
	e := newSSVEnv(t)
	_, der := newOperatorKey(t)
	if _, err := e.sendOperatorKey(der); err != nil {
		t.Fatal(err)
	}
	e.store.mu.Lock()
	e.store.m[operatorKeyName] = []byte("sealed under another key")
	e.store.mu.Unlock()
	e.restart()
	if _, err := e.srv.dispatch(ctx, wire.Frame{Type: wire.TypeOperatorIdentity}); backend.StatusOf(err) != backend.StatusPlatform ||
		!strings.Contains(err.Error(), "import the key again") {
		t.Fatalf("OPERATOR_IDENTITY of a record that does not open: %v", err)
	}
	k, other := newOperatorKey(t)
	if _, err := e.sendOperatorKey(other); err != nil {
		t.Fatalf("an import over a record that does not open: %v", err)
	}
	want, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if got, err := e.srv.dispatch(ctx, wire.Frame{Type: wire.TypeOperatorIdentity}); err != nil || string(got) != string(want) {
		t.Fatalf("OPERATOR_IDENTITY after the new import: %v", err)
	}
}

// Only ssv_share runners take an operator key, not dv_share (Obol) ones,
// and only an RSA key of 2048 to 4096 bits.
func TestOperatorKeyRefused(t *testing.T) {
	_, der := newOperatorKey(t)
	e := newDVEnv(t)
	for _, f := range []wire.Frame{{Type: wire.TypeOperatorIdentity}, {Type: wire.TypeOperatorSign, Payload: make([]byte, 32)}} {
		if _, err := e.srv.dispatch(ctx, f); backend.StatusOf(err) != backend.StatusUnsupported || !strings.Contains(err.Error(), "ssv_share") {
			t.Fatalf("%v on a dv_share runner: %v", f.Type, err)
		}
	}
	if _, err := e.sendOperatorKey(der); backend.StatusOf(err) != backend.StatusUnsupported || !strings.Contains(err.Error(), "ssv_share") {
		t.Fatalf("a dv_share runner took an operator key: %v", err)
	}

	e = newSSVEnv(t)
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.sendOperatorKey(x509.MarshalPKCS1PrivateKey(small)); backend.StatusOf(err) != backend.StatusBadKey {
		t.Fatalf("a 1024-bit key: %v", err)
	}
	if _, err := e.sendOperatorKey([]byte("not a key")); backend.StatusOf(err) != backend.StatusBadKey {
		t.Fatalf("garbage: %v", err)
	}
	// A share sealed for an import does not open as an operator key.
	var sk [32]byte
	sk[31] = 7
	sealed, err := sealedimport.SealAAD(e.sealTo(), []byte("another header"), &sk)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := wireadmin.EncodeImportOperatorKey(sealed)
	if _, err := e.srv.dispatch(ctx, wire.Frame{Type: wireadmin.TypeImportOperatorKey, Payload: p}); backend.StatusOf(err) != backend.StatusBadKey {
		t.Fatalf("a sealed share as an operator key: %v", err)
	}
}

// ssvRequest is d's share sk at index as an ssv_share runner takes it: the
// hex of the secret, after 0x if prefix is set, encrypted to the operator
// key pub as the SSV network holds it.
func (e *tgtEnv) ssvRequest(d *dvShare, sk [32]byte, index uint64, pub *rsa.PublicKey, prefix bool) backend.SealedImportRequest {
	e.t.Helper()
	req := e.dvRequest(d, sk, index)
	plain := hex.AppendEncode(nil, sk[:])
	if prefix {
		plain = append([]byte("0x"), plain...)
	}
	return e.ssvCiphertext(req, pub, plain)
}

// ssvCiphertext is req with plain encrypted to pub in place of its share.
func (e *tgtEnv) ssvCiphertext(req backend.SealedImportRequest, pub *rsa.PublicKey, plain []byte) backend.SealedImportRequest {
	e.t.Helper()
	var err error
	if req.Sealed, err = rsa.EncryptPKCS1v15(rand.Reader, pub, plain); err != nil {
		e.t.Fatal(err)
	}
	return req
}

// sendSSV sends req alone in IMPORT_SHARES_SEALED, under its own order: the
// only import that carries a share index above n.
func (e *tgtEnv) sendSSV(req backend.SealedImportRequest) error {
	e.t.Helper()
	order := req.Order
	req.Order = nil
	p, err := wireadmin.EncodeImportBatch(order, []backend.SealedImportRequest{req})
	if err != nil {
		e.t.Fatal(err)
	}
	_, err = e.srv.dispatch(ctx, wire.Frame{Type: wireadmin.TypeImportBatch, Payload: p})
	return err
}

// An ssv_share runner takes a share at its operator ID, above n, in a
// batch, encrypted to the operator key it holds, and signs with it as a
// dv_share runner does: under the share's own key, with the group's
// selection proof.
func TestSSVShareOperatorID(t *testing.T) {
	e := newSSVEnv(t)
	k, der := newOperatorKey(t)
	if _, err := e.sendOperatorKey(der); err != nil {
		t.Fatal(err)
	}
	d := newOperatorIDShare(t)
	if err := e.sendSSV(e.ssvRequest(d, d.sk, d.index, &k.PublicKey, true)); err != nil {
		t.Fatalf("share 502 of a 3-of-4 split: %v", err)
	}
	if !hasKey(e.srv.Signer.Keys(), d.pk) {
		t.Fatal("the share key is not listed")
	}
	if err := e.signMsg(d.pk, e.groupContribution(d.groupSk, d.group)); err != nil {
		t.Fatalf("contribution: %v", err)
	}
	// One share of each validator, as in dv_share mode.
	if err := e.sendSSV(e.ssvRequest(d, d.otherSk, d.otherIndex, &k.PublicKey, true)); backend.StatusOf(err) != backend.StatusDuplicate {
		t.Fatalf("a second share of the validator: %v", err)
	}
	// SSV DKG encrypts the hex without 0x.
	d2 := newOperatorIDShare(t)
	if err := e.sendSSV(e.ssvRequest(d2, d2.sk, d2.index, &k.PublicKey, false)); err != nil {
		t.Fatalf("a share encrypted as hex without 0x: %v", err)
	}
	e.restart()
	if !hasKey(e.srv.Signer.Keys(), d.pk) || !hasKey(e.srv.Signer.Keys(), d2.pk) {
		t.Fatal("the shares did not load after a restart")
	}
}

// An ssv_share runner opens a share with the operator key only, and
// every ciphertext that is not the order's share gets one answer: the
// import is no test of what a ciphertext holds.
func TestSSVShareDecryption(t *testing.T) {
	e := newSSVEnv(t)
	k, der := newOperatorKey(t)
	other, _ := newOperatorKey(t)
	d := newOperatorIDShare(t)
	good := e.ssvRequest(d, d.sk, d.index, &k.PublicKey, true)

	// The operator key goes in first.
	if err := e.sendSSV(good); backend.StatusOf(err) != backend.StatusUnknownValidator || !strings.Contains(err.Error(), "ssv-operator-key") {
		t.Fatalf("a share before the operator key: %v", err)
	}
	if _, err := e.sendOperatorKey(der); err != nil {
		t.Fatal(err)
	}

	hexOf := func(sk [32]byte) []byte { return hex.AppendEncode([]byte("0x"), sk[:]) }
	base := e.dvRequest(d, d.sk, d.index)
	short := base
	short.Sealed = []byte{1, 2, 3}
	var answers []string
	for _, c := range []struct {
		name string
		req  backend.SealedImportRequest
	}{
		// What the other modes take: the share sealed to the import key.
		{"a share sealed to the import key", base},
		{"a share encrypted to another operator's key", e.ssvRequest(d, d.sk, d.index, &other.PublicKey, true)},
		{"another share of the validator", e.ssvCiphertext(base, &k.PublicKey, hexOf(d.otherSk))},
		{"a plaintext that is not hex", e.ssvCiphertext(base, &k.PublicKey, []byte("0x"+strings.Repeat("zz", 32)))},
		{"a plaintext of 33 bytes", e.ssvCiphertext(base, &k.PublicKey, append(hexOf(d.sk), "00"...))},
		{"the secret itself, not its hex", e.ssvCiphertext(base, &k.PublicKey, d.sk[:])},
		{"a ciphertext of three bytes", short},
	} {
		err := e.sendSSV(c.req)
		if backend.StatusOf(err) != backend.StatusBadKey || !strings.Contains(err.Error(), "does not match share_pubkey") || hasKey(e.srv.Signer.Keys(), d.pk) {
			t.Fatalf("%s: %v, want BAD_KEY", c.name, err)
		}
		answers = append(answers, err.Error())
	}
	for i, a := range answers {
		if a != answers[0] {
			t.Fatalf("answer %d is %q, answer 0 %q: one answer for every ciphertext", i, a, answers[0])
		}
	}
	if err := e.sendSSV(good); err != nil || !hasKey(e.srv.Signer.Keys(), d.pk) {
		t.Fatalf("the share after the refusals: %v", err)
	}
}

// An operator ID up to n has a byte in IMPORT_SHARE_SEALED, which an
// ssv_share runner opens with the operator key as it does a batch.
func TestSSVShareLowOperatorID(t *testing.T) {
	e := newSSVEnv(t)
	k, der := newOperatorKey(t)
	if _, err := e.sendOperatorKey(der); err != nil {
		t.Fatal(err)
	}
	send := func(req backend.SealedImportRequest) error {
		p, err := wireadmin.EncodeImportSealed(&req)
		if err != nil {
			t.Fatal(err)
		}
		_, err = e.srv.dispatch(ctx, wire.Frame{Type: wireadmin.TypeImportSealed, Payload: p})
		return err
	}
	d := newDVShare(t)
	if err := send(e.dvRequest(d, d.sk, d.index)); backend.StatusOf(err) != backend.StatusBadKey || hasKey(e.srv.Signer.Keys(), d.pk) {
		t.Fatalf("a share sealed to the import key: %v, want BAD_KEY", err)
	}
	if err := send(e.ssvRequest(d, d.sk, d.index, &k.PublicKey, true)); err != nil || !hasKey(e.srv.Signer.Keys(), d.pk) {
		t.Fatalf("share %d encrypted to the operator key: %v", d.index, err)
	}
}
