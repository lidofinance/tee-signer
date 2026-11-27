package server

import (
	"testing"
	"time"

	wireadmin "github.com/lidofinance/tee-signer/signer-protocol/wire/admin"
)

// The earliest end of the coarse window only rises for the coarse due:
// a later round with an earlier answer does not take a time update that
// came into force by it out of force again before Sync writes it.
func TestCoarseEarliestNeverGoesBack(t *testing.T) {
	e := coarseTimeEnv(t)
	t0 := e.now()
	tp := e.body(locked, 1, e.groupHash(locked), t0+600)
	tp.Locked.TimePolicy.MaxBoundMs, tp.Locked.TimePolicy.MaxSampleBoundMs = 150, 200
	raw := signed(t, tp, first2, nil)
	e.mustSend(raw, wireadmin.ConfigAccepted)
	ntsDown(e)
	e.clock.add(3601)
	e.upd.reconcile()
	if st := e.upd.SetupState(); st.Locked.Version != 1 {
		t.Fatalf("on the coarse clock past its effective time: %+v", st.Locked)
	}
	e.clock.set(func(*fakeClock) { e.coarse.shift = -2 * time.Hour })
	// The update sent again reconciles at once, as every Accept does.
	if st := e.mustSend(raw, wireadmin.ConfigKnown); st.Locked.Version != 1 {
		t.Fatalf("after a coarse round 2 h earlier, before a record: %+v, want still in force", st.Locked)
	}
}
