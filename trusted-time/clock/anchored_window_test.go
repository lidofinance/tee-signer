package clock

import (
	"context"
	"testing"
	"time"
)

// slowSource is a source whose answer takes rtt on the local clock lc.
type slowSource struct {
	fakeSource
	lc  *localClock
	rtt time.Duration
}

func (s *slowSource) Fetch(ctx context.Context) (time.Time, error) {
	s.lc.add(s.rtt)
	return s.fakeSource.Fetch(ctx)
}

// Window is the interval real time lies in at the reading Now gives: from
// MaxAdvance before it (a host that runs the local timer fast) to the last
// fetch's round trip plus the HTTP Date resolution after it (a reading
// made when the request left, truncated to its second).
func TestAnchoredWindow(t *testing.T) {
	lc := &localClock{t: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)}
	src := &slowSource{fakeSource: fakeSource{name: "f", t: base}, lc: lc, rtt: 4 * time.Second}
	a := &Anchored{Src: src, Interval: DefaultInterval, TrustedSrc: true, Local: lc.now}
	if _, _, err := a.Window(); err == nil {
		t.Fatal("Window before any reading must fail")
	}
	if err := a.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	lc.add(10 * time.Second)
	now, err := a.Now()
	if err != nil {
		t.Fatal(err)
	}
	early, late, err := a.Window()
	if err != nil {
		t.Fatal(err)
	}
	if want := now.Add(-75 * time.Second); !early.Equal(want) {
		t.Fatalf("earliest %v, want Now - MaxAdvance (75 s) %v", early, want)
	}
	if want := now.Add(5 * time.Second); !late.Equal(want) {
		t.Fatalf("latest %v, want Now + round trip (4 s) + resolution (1 s) %v", late, want)
	}

	// A stale reading gives no window, as Now gives no time.
	lc.add(a.MaxAgeOrDefault())
	if _, _, err := a.Window(); err == nil {
		t.Fatal("Window on a stale reading must fail")
	}

	// A source read from the host gives no window.
	u := &Anchored{Src: &fakeSource{name: "host", t: base}, Interval: DefaultInterval, Local: lc.now}
	if err := u.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := u.Window(); err == nil {
		t.Fatal("Window of an untrusted source must fail")
	}
}
