package server

import (
	"strings"
	"testing"
	"time"

	"github.com/lidofinance/tee-signer/governance/setupwire"
	"github.com/lidofinance/tee-signer/signer-protocol"
	wireadmin "github.com/lidofinance/tee-signer/signer-protocol/wire/admin"
)

// coarseTimeEnv is newTimeEnv whose clock has a coarse window while the
// NTS time fails.
func coarseTimeEnv(t *testing.T) *env {
	t.Helper()
	e, _ := newTimeEnv(t, u64(3600))
	e.coarse = &coarseFake{fakeClock: e.clock}
	e.restart()
	return e
}

func ntsDown(e *env) { e.clock.set(func(c *fakeClock) { c.err = errClockDown }) }
func ntsUp(e *env)   { e.clock.set(func(c *fakeClock) { c.err = nil }) }

// state is the setup state after a reconcile and a sync, as Run does it.
func (e *env) synced() backend.SetupState {
	e.t.Helper()
	e.upd.reconcile()
	if err := e.upd.Sync(ctx); err != nil {
		e.t.Fatal(err)
	}
	return e.upd.SetupState()
}

// rv-7q3.15: on the coarse clock only pending updates that change nothing
// but time_policy or time_servers come into force, through Run (reconcile
// and Sync); every other one waits for the NTS time, also past its
// effective time.
func TestCoarseTimeActivatesOnlyTimeUpdates(t *testing.T) {
	t.Run("other updates wait", func(t *testing.T) {
		e := coarseTimeEnv(t)
		t0 := e.now()
		fee := e.body(locked, 1, e.groupHash(locked), t0)
		fee.Locked.AllowedFeeRecipients = append(fee.Locked.AllowedFeeRecipients, x)
		if st := e.mustSend(signed(t, fee, first2, nil), wireadmin.ConfigAccepted); st.Locked.Pending != pending(1, hashOf(t, fee), t0+3600) {
			t.Fatalf("fee recipient: %+v", st.Locked)
		}
		rev := openWith(e, 1, e.groupHash(open), t0+600, withBase(e, [32]byte{0xc4, 0x5e, 0x11})...)
		if st := e.mustSend(signed(t, rev, first2, nil), wireadmin.ConfigAccepted); st.Open.Pending != pending(1, hashOf(t, rev), t0+600) {
			t.Fatalf("revocation: %+v", st.Open)
		}
		ntsDown(e)
		e.clock.add(3601)
		if st := e.synced(); st.Locked.Version != 0 || st.Open.Version != 0 {
			t.Fatalf("on the coarse clock past the effective times: %+v, want both pending", st)
		}
		if st := e.log.State(); st.Locked.Version != 0 || st.Open.Version != 0 {
			t.Fatalf("record on the coarse clock: %+v", st)
		}
		ntsUp(e)
		if st := e.synced(); st.Locked.Version != 1 || st.Open.Version != 1 {
			t.Fatalf("with NTS time back: %+v, want both in force", st)
		}
	})
	t.Run("time updates come into force", func(t *testing.T) {
		e := coarseTimeEnv(t)
		t0 := e.now()
		tp := e.body(locked, 1, e.groupHash(locked), t0)
		tp.Locked.TimePolicy.MaxBoundMs, tp.Locked.TimePolicy.MaxSampleBoundMs = 150, 200
		e.mustSend(signed(t, tp, first2, nil), wireadmin.ConfigAccepted)
		ts := e.body(open, 1, e.groupHash(open), t0+600)
		ts.Open.TimeServers = []string{"obspm"}
		e.mustSend(signed(t, ts, first2, nil), wireadmin.ConfigAccepted)
		ntsDown(e)
		e.clock.add(3601)
		if st := e.synced(); st.Locked.Version != 1 || st.Open.Version != 1 {
			t.Fatalf("time updates on the coarse clock past their effective times: %+v, want in force", st)
		}
		if st := e.log.State(); st.Locked.Version != 1 || st.Open.Version != 1 {
			t.Fatalf("record on the coarse clock: %+v", st)
		}
	})
}

// A coarse reading far ahead brings no other update into force, then or
// once the NTS time is back: the coarse clock does not move the time the
// updates keep as the latest they read.
func TestCoarseTimeAheadMovesNothingElse(t *testing.T) {
	e := coarseTimeEnv(t)
	t0 := e.now()
	fee := e.body(locked, 1, e.groupHash(locked), t0)
	fee.Locked.AllowedFeeRecipients = append(fee.Locked.AllowedFeeRecipients, x)
	e.mustSend(signed(t, fee, first2, nil), wireadmin.ConfigAccepted)
	ntsDown(e)
	e.clock.set(func(*fakeClock) { e.coarse.shift = 2 * time.Hour })
	e.synced()
	e.clock.set(func(*fakeClock) { e.coarse.shift = 0 })
	ntsUp(e)
	if st := e.synced(); st.Locked.Version != 0 || st.Locked.Pending.Version != 1 {
		t.Fatalf("after a coarse reading 2 h ahead and NTS time back: %+v, want the update pending", st.Locked)
	}
}

// On the coarse clock a CONFIG_UPDATE is taken only when it changes
// nothing but time_policy or time_servers. Its wait runs from the latest
// end of the coarse window, and its activate_at is checked against the
// earliest end.
func TestCoarseTimeAcceptsOnlyTimeUpdates(t *testing.T) {
	e := coarseTimeEnv(t)
	e.coarse.ahead, e.coarse.behind = 75*time.Second, 16*time.Second
	t0 := e.now()
	ntsDown(e)
	fee := e.body(locked, 1, e.groupHash(locked), t0)
	fee.Locked.AllowedFeeRecipients = append(fee.Locked.AllowedFeeRecipients, x)
	if _, _, err := e.send(signed(t, fee, all3, nil)); refusedWith(err) != backend.StatusClock || !strings.Contains(err.Error(), "time_policy") {
		t.Fatalf("a fee recipient update on the coarse clock: %v, want refused for the clock", err)
	}
	both := e.body(locked, 1, e.groupHash(locked), t0)
	both.Locked.AllowedFeeRecipients = append(both.Locked.AllowedFeeRecipients, x)
	both.Locked.TimePolicy.MaxBoundMs, both.Locked.TimePolicy.MaxSampleBoundMs = 150, 200
	if _, _, err := e.send(signed(t, both, all3, nil)); refusedWith(err) != backend.StatusClock {
		t.Fatalf("a time and fee update on the coarse clock: %v, want refused for the clock", err)
	}
	far := e.body(locked, 1, e.groupHash(locked), t0+16+3600+setupwire.ActivationHorizon)
	far.Locked.TimePolicy.MaxBoundMs, far.Locked.TimePolicy.MaxSampleBoundMs = 150, 200
	if _, _, err := e.send(signed(t, far, first2, nil)); refusedWith(err) != backend.StatusBadRequest || !strings.Contains(err.Error(), "activate_at") {
		t.Fatalf("activate_at past the earliest end + wait + horizon: %v, want refused", err)
	}
	tp := e.body(locked, 1, e.groupHash(locked), t0)
	tp.Locked.TimePolicy.MaxBoundMs, tp.Locked.TimePolicy.MaxSampleBoundMs = 150, 200
	if st := e.mustSend(signed(t, tp, first2, nil), wireadmin.ConfigAccepted); st.Locked.Pending != pending(1, hashOf(t, tp), t0+16+3600) {
		t.Fatalf("a time_policy update on the coarse clock: %+v, want pending from the latest end", st.Locked)
	}
}
