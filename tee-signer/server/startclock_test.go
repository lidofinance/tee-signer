package server

import (
	"strings"
	"testing"

	"github.com/lidofinance/tee-signer/signer-protocol"
	"github.com/lidofinance/tee-signer/signer-protocol/wire"
	wireadmin "github.com/lidofinance/tee-signer/signer-protocol/wire/admin"
)

// rv-7q3.15, at start: a runner that started without clock time on the
// time values in force (NoClockAtStart) loaded no share. It answers what
// a corrective config update needs and refuses SIGN and every import, for
// local clients too, until a restart.
func TestNoClockAtStartRefusesSignAndImports(t *testing.T) {
	e := newEnv(t, u64(0))
	e.srv.NoClockAtStart = "the clock had no time on the time values in force at start"
	for _, typ := range []wire.MsgType{wire.TypeSign, wireadmin.TypeImportSealed, wireadmin.TypeImportBatch, wireadmin.TypeImportShare} {
		_, err := e.srv.dispatchFor(ctx, wire.Frame{Type: typ, Payload: []byte{1, 2, 3}}, localAdmin)
		if refusedWith(err) != backend.StatusClock || !strings.Contains(err.Error(), "time values in force") {
			t.Errorf("%v: %v, want refused for the clock", typ, err)
		}
	}
	idReq, _ := wire.EncodeAttest(make([]byte, 32))
	for typ, body := range map[wire.MsgType][]byte{wire.TypeHealth: nil, wire.TypeIdentity: idReq, wire.TypePublicKeys: nil} {
		if _, err := e.srv.dispatchFor(ctx, wire.Frame{Type: typ, Payload: body}, localAdmin); err != nil {
			t.Errorf("%v: %v", typ, err)
		}
	}
	if _, err := e.srv.dispatchFor(ctx, wire.Frame{Type: wireadmin.TypeConfigUpdate, Payload: []byte{0xff}}, localAdmin); refusedWith(err) != backend.StatusBadRequest {
		t.Errorf("CONFIG_UPDATE that does not decode: %v, want BAD_REQUEST from the updates", err)
	}
}
