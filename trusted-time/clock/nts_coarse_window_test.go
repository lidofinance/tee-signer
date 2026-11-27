//go:build nts

package clock

import (
	"context"
	"testing"
	"time"
)

// CoarseWindow is the coarse clock's Window, also while the NTS clock has
// no quorum; a coarse clock without an error bound, or none, gives none.
func TestNTSCoarseWindow(t *testing.T) {
	lc := &localClock{t: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)}
	a := &Anchored{Src: &fakeSource{name: "f", t: base}, Interval: DefaultInterval, TrustedSrc: true, Local: lc.now}
	if err := a.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	n := &NTS{Coarse: a}
	early, late, err := n.CoarseWindow()
	if err != nil {
		t.Fatal(err)
	}
	if !early.Equal(base.Add(-75*time.Second)) || !late.Equal(base.Add(DateResolution)) {
		t.Fatalf("window [%v, %v] around %v", early, late, base)
	}
	if _, err := n.Now(); err == nil {
		t.Fatal("the NTS clock has time without a quorum")
	}
	for name, c := range map[string]interface{ Now() (time.Time, error) }{"no bound": System{}, "none": nil} {
		if _, _, err := (&NTS{Coarse: c}).CoarseWindow(); err == nil {
			t.Fatalf("%s: a window", name)
		}
	}
}
