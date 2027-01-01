package clock

import (
	"context"
	"testing"
	"time"
)

// roundSource is a source that says whether its answer is independent of
// the runner's cloud, and whose answer takes rtt on the local clock lc.
type roundSource struct {
	fakeSource
	independent bool
	lc          *localClock
	rtt         time.Duration
}

func (s *roundSource) FetchIndependent(ctx context.Context) (time.Time, bool, error) {
	if s.lc != nil {
		s.lc.add(s.rtt)
	}
	t, err := s.fakeSource.Fetch(ctx)
	return t, s.independent, err
}

// windowClock is an Anchored clock over a quorum of the sources, all
// needed, with a hand-made local clock, after one reading.
func windowClock(t *testing.T, lc *localClock, mod func(*Anchored), srcs ...Source) *Anchored {
	t.Helper()
	a := &Anchored{Src: &Quorum{Sources: srcs, Min: 2}, Interval: DefaultInterval, TrustedSrc: true, Local: lc.now}
	if mod != nil {
		mod(a)
	}
	_ = a.Refresh(context.Background())
	return a
}

func newLocal() *localClock { return &localClock{t: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)} }

// Window is the interval real time lies in by a reading that every source
// gave, that agree within the round trip plus the HTTP Date resolution,
// and of which one is independent of the cloud: from the earliest answer
// to the latest one plus the round trip, the resolution and the age of the
// reading.
func TestAnchoredWindow(t *testing.T) {
	lc := newLocal()
	slow := &roundSource{fakeSource: fakeSource{name: "slow", t: base.Add(time.Second)}, lc: lc, rtt: 2 * time.Second}
	a := windowClock(t, lc, nil,
		&roundSource{fakeSource: fakeSource{name: "cloud-1", t: base}},
		&roundSource{fakeSource: fakeSource{name: "cloud-2", t: base.Add(2 * time.Second)}},
		&roundSource{fakeSource: fakeSource{name: "other", t: base.Add(time.Second)}, independent: true},
		slow)
	lc.add(10 * time.Second)
	early, late, err := a.Window()
	if err != nil {
		t.Fatal(err)
	}
	if !early.Equal(base) {
		t.Fatalf("earliest %v, want the earliest answer %v", early, base)
	}
	if want := base.Add(2*time.Second + 10*time.Second + 2*time.Second + DateResolution); !late.Equal(want) {
		t.Fatalf("latest %v, want the latest answer + age + round trip + resolution %v", late, want)
	}
	// A stale reading gives no window, as Now gives no time.
	lc.add(a.MaxAgeOrDefault())
	if _, _, err := a.Window(); err == nil {
		t.Fatal("Window on a stale reading must fail")
	}
}

// The latest end counts the whole age of the reading, not the age Now
// caps at MaxAdvance: past MaxAdvance real time still moves on.
func TestAnchoredWindowUncappedAge(t *testing.T) {
	lc := newLocal()
	a := windowClock(t, lc, func(a *Anchored) { a.MaxAge = 10 * time.Minute },
		&roundSource{fakeSource: fakeSource{name: "a", t: base}, independent: true},
		&roundSource{fakeSource: fakeSource{name: "b", t: base}})
	lc.add(200 * time.Second)
	now, err := a.Now()
	if err != nil || !now.Equal(base.Add(75*time.Second)) {
		t.Fatalf("Now %v, %v; want capped at MaxAdvance", now, err)
	}
	_, late, err := a.Window()
	if err != nil {
		t.Fatal(err)
	}
	if want := base.Add(200*time.Second + DateResolution); !late.Equal(want) {
		t.Fatalf("latest %v, want reading + 200 s age + resolution %v", late, want)
	}
}

// No window unless every source answered, they agree, one of them is
// independent of the cloud, and the source is trusted: with sources a
// cloud controls it could set the coarse time where it likes.
func TestAnchoredWindowRefusesWeakRounds(t *testing.T) {
	src := func(name string, off time.Duration, indep bool) *roundSource {
		return &roundSource{fakeSource: fakeSource{name: name, t: base.Add(off)}, independent: indep}
	}
	down := src("down", 0, true)
	down.err = context.DeadlineExceeded
	for name, c := range map[string]struct {
		srcs []Source
		mod  func(*Anchored)
	}{
		"cloud only":           {srcs: []Source{src("kms", 0, false), src("sts", 0, false), src("cf-on-cloud-root", 0, false)}},
		"one source down":      {srcs: []Source{src("kms", 0, false), src("sts", 0, false), down}},
		"sources disagree":     {srcs: []Source{src("kms", 0, false), src("sts", 0, false), src("cf", 5*time.Second, true)}},
		"no independence info": {srcs: []Source{&fakeSource{name: "a", t: base}, &fakeSource{name: "b", t: base}}},
		"untrusted":            {srcs: []Source{src("a", 0, true), src("b", 0, true)}, mod: func(a *Anchored) { a.TrustedSrc = false }},
	} {
		a := windowClock(t, newLocal(), c.mod, c.srcs...)
		if _, _, err := a.Window(); err == nil {
			t.Errorf("%s: a window", name)
		}
	}
	// A single source, not a quorum, gives none either.
	lc := newLocal()
	a := &Anchored{Src: &fakeSource{name: "f", t: base}, Interval: DefaultInterval, TrustedSrc: true, Local: lc.now}
	if err := a.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.Window(); err == nil {
		t.Error("one plain source: a window")
	}
}
