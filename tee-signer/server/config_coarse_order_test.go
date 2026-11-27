package server

import (
	"testing"

	wireadmin "github.com/lidofinance/tee-signer/signer-protocol/wire/admin"
)

// orderEnv has a pending rotation in force at t0 and, after it, a pending
// time-only open update of the old set at t0+3700, as the old set signed
// it. It returns the open update.
func orderEnv(t *testing.T) (*env, uint64) {
	t.Helper()
	e := coarseTimeEnv(t)
	t0 := e.now()
	rot := e.body(locked, 1, e.groupHash(locked), t0)
	rot.Locked.Approvers = approverSet(2, 1, 2, 4)
	e.mustSend(signed(t, rot, first2, []byte{1, 2, 4}), wireadmin.ConfigAccepted)
	ts := e.body(open, 1, e.groupHash(open), t0+3700)
	ts.Open.TimeServers = []string{"obspm"}
	e.mustSend(signed(t, ts, first2, nil), wireadmin.ConfigAccepted)
	return e, t0
}

// rv-7q3.15 (section 8, step 4): pending updates come into force in the
// order of their effective times also on the coarse clock. A rotation
// that is due first and waits for the NTS time holds back a later time
// update of the old set, which the rotation drops once the NTS time is
// back; on NTS time the rotation drops it at once.
func TestCoarseTimeKeepsUpdateOrder(t *testing.T) {
	for _, coarse := range []bool{false, true} {
		e, _ := orderEnv(t)
		if coarse {
			ntsDown(e)
		}
		e.clock.add(3800)
		st := e.synced()
		if st.Open.Version != 0 {
			t.Fatalf("coarse %v: open version %d in force ahead of the earlier rotation (locked version %d)", coarse, st.Open.Version, st.Locked.Version)
		}
		if coarse {
			if st.Locked.Version != 0 || st.Open.Pending.Version != 1 {
				t.Fatalf("on the coarse clock: %+v, want both pending", st)
			}
			ntsUp(e)
			st = e.synced()
		}
		if st.Locked.Version != 1 || st.Open.Version != 0 || st.Open.Pending.Version != 0 {
			t.Fatalf("coarse %v, with NTS time: locked %+v open %+v; want the rotation in force and the open update dropped", coarse, st.Locked, st.Open)
		}
	}
}

// The approvers can clear the block on the coarse clock: a locked update
// that changes nothing replaces the pending rotation, comes into force on
// the coarse clock, and the time update then follows it.
func TestCoarseTimeNoChangeUpdateClearsTheOrder(t *testing.T) {
	e, t0 := orderEnv(t)
	ntsDown(e)
	keep := e.body(locked, 2, e.groupHash(locked), t0)
	e.mustSend(signed(t, keep, first2, nil), wireadmin.ConfigAccepted)
	e.clock.add(3800)
	if st := e.synced(); st.Locked.Version != 2 || st.Open.Version != 1 {
		t.Fatalf("after a locked update that changes nothing, on the coarse clock: %+v, want both in force", st)
	}
}
