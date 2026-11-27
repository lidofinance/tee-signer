package server

import (
	"context"
	"testing"
	"time"

	"github.com/lidofinance/tee-signer/signer-protocol"
	"github.com/lidofinance/tee-signer/signer-protocol/wire"
	"github.com/lidofinance/tee-signer/trusted-time/clock"
)

// dateSource is a coarse source that answers t, and says whether it is
// independent of the image's cloud.
type dateSource struct {
	name        string
	t           time.Time
	independent bool
}

func (s *dateSource) Name() string                             { return s.name }
func (s *dateSource) Fetch(context.Context) (time.Time, error) { return s.t, nil }
func (s *dateSource) FetchIndependent(context.Context) (time.Time, bool, error) {
	return s.t, s.independent, nil
}

// noNTS is an NTS clock without a quorum whose coarse clock is a, as
// clock.NTS gives it (CoarseWindow).
type noNTS struct{ a *clock.Anchored }

func (noNTS) Now() (time.Time, error)                       { return time.Time{}, errNoQuorum }
func (noNTS) Source() string                                { return "test-nts" }
func (noNTS) Trusted() bool                                 { return true }
func (n noNTS) CoarseWindow() (time.Time, time.Time, error) { return n.a.Window() }

// rv-7q3.15: a cloud that runs the coarse sources and blocks NTS answers
// a time at which an expired admin certificate was still valid. With only
// its own sources the coarse clock gives no window, and the certificate
// is refused; an independent source that tells the real time refuses it
// too, as the answers then disagree. Only a window that every source
// agrees on, with one independent of the cloud, lets IDENTITY through.
func TestCoarseCloudOnlySourcesRefuseExpiredAdmin(t *testing.T) {
	real := time.Now()
	forged := real.Add(-2 * time.Hour)
	for _, c := range []struct {
		name string
		srcs []clock.Source
		ok   bool
	}{
		{"cloud sources only", []clock.Source{&dateSource{"kms", forged, false}, &dateSource{"sts", forged, false}, &dateSource{"cf-under-cloud-root", forged, false}}, false},
		{"an independent source tells real time", []clock.Source{&dateSource{"kms", forged, false}, &dateSource{"sts", forged, false}, &dateSource{"cf", real, true}}, false},
		{"every source, one independent, at that time", []clock.Source{&dateSource{"kms", forged, false}, &dateSource{"sts", forged, false}, &dateSource{"cf", forged, true}}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, pki := coarseEnv(t)
			a := &clock.Anchored{Src: &clock.Quorum{Sources: c.srcs, Min: 2}, Interval: clock.DefaultInterval, TrustedSrc: true}
			if err := a.Refresh(ctx); err != nil {
				t.Fatal(err)
			}
			nts := noNTS{a}
			e.srv.Platform.Clock = nts
			cert := pki.leaf(t, "admin", real.Add(-3*time.Hour), real.Add(-time.Hour))
			conn, err := dialNowErr(t, e.srv, pki.rootPEM(), cert, nts.Now)
			if err != nil {
				t.Fatal(err)
			}
			idReq, _ := wire.EncodeAttest(make([]byte, 32))
			_, err = conn.call(wire.TypeIdentity, idReq)
			if c.ok && err != nil {
				t.Fatalf("IDENTITY: %v", err)
			}
			if !c.ok && refusedWith(err) != backend.StatusForbidden {
				t.Fatalf("IDENTITY with an expired admin certificate: %v, want FORBIDDEN", err)
			}
		})
	}
}
