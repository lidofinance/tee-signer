package server

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type fakeOperator struct{ key *rsa.PrivateKey }

func (o *fakeOperator) OperatorIdentity(context.Context) ([]byte, error) {
	return x509.MarshalPKIXPublicKey(&o.key.PublicKey)
}

func (o *fakeOperator) OperatorSign(_ context.Context, d [32]byte) ([]byte, error) {
	return rsa.SignPKCS1v15(rand.Reader, o.key, crypto.SHA256, d[:])
}

func newSSVServer(t *testing.T, logs io.Writer) (*httptest.Server, *fakeSigner, *fakeOperator) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	op := &fakeOperator{key: k}
	srv, f := newTestServerWith(t, logs, func(s *Server) *Server { return s.WithSSV(op) })
	f.dvShare = true // an ssv_share signer's key

	return srv, f, op
}

func request(t *testing.T, method, url, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)

	return resp.StatusCode, string(b)
}

// The ssv-signer API in the shapes ssv's client sends and reads
// (ssvsigner/client.go, types.go, web3signer/types.go).
func TestSSVAPI(t *testing.T) {
	var logs strings.Builder
	srv, f, op := newSSVServer(t, &logs)

	code, body := request(t, http.MethodGet, srv.URL+"/v1/validators", "")
	if code != 200 || !strings.Contains(body, pubHex) {
		t.Fatalf("list: %d %s", code, body)
	}

	// A share the signers hold: "duplicate", which the node takes as added.
	code, body = request(t, http.MethodPost, srv.URL+"/v1/validators",
		`{"share_keys":[{"EncryptedPrivKey":"0x0102","PubKey":"`+pubHex+`"}]}`)
	var add struct {
		Data []struct{ Status, Message string }
	}
	if code != 200 || json.Unmarshal([]byte(body), &add) != nil || len(add.Data) != 1 || add.Data[0].Status != "duplicate" {
		t.Fatalf("add a held share: %d %s", code, body)
	}
	// One they do not hold: 503, never 422 (the node would skip it for
	// good) and never a status the node takes as added. The answer and the
	// log name the first missing key and the count, whatever the request
	// holds.
	other, third := "0x"+strings.Repeat("a1", 48), "0x"+strings.Repeat("c3", 48)
	logs.Reset()
	code, body = request(t, http.MethodPost, srv.URL+"/v1/validators",
		`{"share_keys":[{"EncryptedPrivKey":"0x0102","PubKey":"`+pubHex+`"},{"EncryptedPrivKey":"0x0102","PubKey":"`+other+
			`"},{"EncryptedPrivKey":"0x0102","PubKey":"`+third+`"}]}`)
	if code != http.StatusServiceUnavailable || !strings.Contains(body, "signer-admin") || !strings.Contains(body, "2 of 3") ||
		!strings.Contains(body, other) || strings.Contains(body, third) || strings.Contains(body, `"data"`) {
		t.Fatalf("add shares not imported: %d %s", code, body)
	}
	if l := logs.String(); !strings.Contains(l, "missing=2") || !strings.Contains(l, other) || strings.Contains(l, third) {
		t.Fatalf("add log: %s", l)
	}

	// A remove: "deleted", the only status besides not_found that the node
	// takes, with a message that the signer keeps the share. The log has
	// the count, not the request.
	logs.Reset()
	code, body = request(t, http.MethodDelete, srv.URL+"/v1/validators", `{"pubkeys":["`+pubHex+`"]}`)
	if code != 200 || !strings.Contains(body, `"status":"deleted"`) || !strings.Contains(body, "kept in the TEE signer") {
		t.Fatalf("remove: %d %s", code, body)
	}
	if l := logs.String(); !strings.Contains(l, "count=1") || strings.Contains(l, pubHex[2:]) {
		t.Fatalf("remove log: %s", l)
	}

	// Sign answers JSON without an Accept header.
	code, body = request(t, http.MethodPost, srv.URL+"/v1/validators/sign/"+pubHex, attestationBody(100))
	if code != 200 || !strings.Contains(body, `"signature":"0xab`) || len(f.calls) != 1 {
		t.Fatalf("sign: %d %s", code, body)
	}
	// A registration of the group key passes the gateway, as for any
	// dv_share or ssv_share key; the signer checks it.
	group := "0x" + strings.Repeat("b2", 48)
	code, body = request(t, http.MethodPost, srv.URL+"/v1/validators/sign/"+pubHex, registrationBody(allowedFeeRecipient, group))
	if code != 200 {
		t.Fatalf("registration of the group key: %d %s", code, body)
	}
	code, _ = request(t, http.MethodPost, srv.URL+"/v1/validators/sign/"+pubHex, registrationBody("0x"+strings.Repeat("22", 20), group))
	if code != http.StatusPreconditionFailed {
		t.Fatalf("a fee recipient off the allowlist: %d", code)
	}

	// Identity: base64 of a PEM block of type RSA PUBLIC KEY over PKIX, as
	// ssv's rsaencryption.PublicKeyToBase64PEM.
	code, body = request(t, http.MethodGet, srv.URL+"/v1/operator/identity", "")
	p, err := base64.StdEncoding.DecodeString(body)
	if code != 200 || err != nil {
		t.Fatalf("identity: %d %s", code, body)
	}
	blk, _ := pem.Decode(p)
	if blk == nil || blk.Type != "RSA PUBLIC KEY" {
		t.Fatalf("identity PEM: %q", p)
	}
	pub, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil || !pub.(*rsa.PublicKey).Equal(&op.key.PublicKey) {
		t.Fatalf("identity key: %v", err)
	}

	// Operator sign: RSA PKCS #1 v1.5 over SHA-256 of the body, raw bytes.
	msg := "an SSV message"
	code, body = request(t, http.MethodPost, srv.URL+"/v1/operator/sign", msg)
	d := sha256.Sum256([]byte(msg))
	if code != 200 || rsa.VerifyPKCS1v15(&op.key.PublicKey, crypto.SHA256, d[:], []byte(body)) != nil {
		t.Fatalf("operator sign: %d", code)
	}

	// Encrypt and decrypt are not served: 404, which the node reads as
	// unsupported.
	if code, _ = request(t, http.MethodPost, srv.URL+"/v1/operator/encrypt", "x"); code != http.StatusNotFound {
		t.Fatalf("encrypt: %d", code)
	}
}

// What the ssv-signer API refuses.
func TestSSVAPIRefusals(t *testing.T) {
	var logs strings.Builder
	srv, f, _ := newSSVServer(t, &logs)
	long := "0x" + strings.Repeat("ab", 4096)
	for _, c := range []struct {
		name, method, path, body string
		want                     int
		in                       string
	}{
		{"add: not JSON", http.MethodPost, "/v1/validators", `{"share_keys":`, 400, "failed to parse request"},
		{"add: share_keys of another type", http.MethodPost, "/v1/validators", `{"share_keys":"x"}`, 400, "failed to parse request"},
		{"add: a short share key", http.MethodPost, "/v1/validators", `{"share_keys":[{"PubKey":"0x1234"}]}`, 400, "share 0: bad share public key"},
		{"add: a share key that is not hex", http.MethodPost, "/v1/validators",
			`{"share_keys":[{"PubKey":"` + pubHex + `"},{"PubKey":"0x` + strings.Repeat("zz", 48) + `"}]}`, 400, "share 1: bad share public key"},
		{"add: a long share key is not echoed", http.MethodPost, "/v1/validators", `{"share_keys":[{"PubKey":"` + long + `"}]}`, 400, "share 0: bad share public key"},
		{"remove: not JSON", http.MethodDelete, "/v1/validators", `[`, 400, "failed to parse request"},
		{"operator sign: an empty body", http.MethodPost, "/v1/operator/sign", "", 400, "request payload is empty"},
		{"sign: a key the signer does not hold", http.MethodPost, "/v1/validators/sign/0x" + strings.Repeat("a1", 48), attestationBody(100), 404, ""},
		{"sign: a bad key", http.MethodPost, "/v1/validators/sign/0x1234", attestationBody(100), 404, ""},
		// The node's exitValidator: exits are signed for the admin role only.
		{"sign: a voluntary exit", http.MethodPost, "/v1/validators/sign/" + pubHex,
			`{"type":"VOLUNTARY_EXIT",` + forkInfo + `,"voluntary_exit":{"epoch":"411400","validator_index":"7"}}`, 412, "voluntary exits are never signed"},
		{"operator decrypt: not served", http.MethodPost, "/v1/operator/decrypt", "x", 404, ""},
	} {
		code, body := request(t, c.method, srv.URL+c.path, c.body)
		if code != c.want || !strings.Contains(body, c.in) || strings.Contains(body, long[:64]) {
			t.Errorf("%s: %d %.200s, want %d with %q", c.name, code, body, c.want, c.in)
		}
	}
	if len(f.calls) != 0 {
		t.Fatalf("%d requests reached the signer", len(f.calls))
	}
}

// Without WithSSV the routes do not exist, and a registration of
// another key stays refused.
func TestSSVAPIOff(t *testing.T) {
	srv, _ := newTestServer(t)
	if code, _ := request(t, http.MethodGet, srv.URL+"/v1/operator/identity", ""); code != http.StatusNotFound {
		t.Fatalf("identity without ssv_api: %d", code)
	}
	code, _, _ := post(t, srv, pubHex, "", registrationBody(allowedFeeRecipient, "0x"+strings.Repeat("b2", 48)))
	if code != http.StatusPreconditionFailed {
		t.Fatalf("registration of another key without ssv_api: %d", code)
	}
}
