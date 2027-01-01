package server

import (
	"testing"
	"time"

	"github.com/lidofinance/tee-signer/signer-protocol"
	"github.com/lidofinance/tee-signer/signer-protocol/wire"
	wireadmin "github.com/lidofinance/tee-signer/signer-protocol/wire/admin"
	"github.com/lidofinance/tee-signer/tee-signer/attls"
)

// A client the coarse clock let in (coarseClient) gets IDENTITY and
// CONFIG_UPDATE from the role table and nothing else, whatever its role
// grants with trusted time: no keys, no attestation, no import, no SIGN of
// any kind.
func TestCoarseClientGrant(t *testing.T) {
	cl := &client{role: attls.RoleAdmin, coarse: true}
	for _, typ := range []wire.MsgType{wire.TypeHealth, wire.TypeIdentity, wire.TypePublicKeys, wire.TypeAttest, wire.TypeSign,
		wireadmin.TypeConfigUpdate, wireadmin.TypeImportShare, wireadmin.TypeImportSealed, wireadmin.TypeImportBatch} {
		want := deny
		if typ == wire.TypeIdentity || typ == wireadmin.TypeConfigUpdate {
			want = allow
		}
		if got := grantFor(cl, typ); got != want {
			t.Errorf("%v: grant %d, want %d", typ, got, want)
		}
	}
	exit := make([]byte, 49)
	exit[48] = byte(backend.KindVoluntaryExit)
	if g := signGrant(cl, exit); g != deny {
		t.Errorf("a voluntary exit: grant %d, want deny", g)
	}
}

// The client coarseClient returns keeps the certificate's identity: the
// cert hash and the TBS hash (signed) the logs and the limits key on.
func TestCoarseClientKeepsIdentity(t *testing.T) {
	e, _ := coarseEnv(t)
	cl := &client{role: attls.RoleAdmin, cert: [32]byte{1}, signed: [32]byte{2}, notAfter: time.Now().Add(1000 * time.Hour)}
	c, err := e.srv.coarseClient(cl)
	if err != nil {
		t.Fatal(err)
	}
	if c.cert != cl.cert || c.signed != cl.signed || !c.coarse {
		t.Fatalf("coarse client cert %x signed %x coarse %v, want %x %x true", c.cert[:2], c.signed[:2], c.coarse, cl.cert[:2], cl.signed[:2])
	}
}
