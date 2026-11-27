//go:build nts

package clock

import (
	"testing"
	"time"
)

// CoarseWindow is the coarse clock's Window, also while the NTS clock has
// no quorum; a coarse clock without an error bound, or none, gives none.
func TestNTSCoarseWindow(t *testing.T) {
	lc := newLocal()
	a := windowClock(t, lc, nil,
		&roundSource{fakeSource: fakeSource{name: "a", t: base}, independent: true},
		&roundSource{fakeSource: fakeSource{name: "b", t: base}})
	n := &NTS{Coarse: a}
	early, late, err := n.CoarseWindow()
	if err != nil {
		t.Fatal(err)
	}
	if !early.Equal(base) || !late.Equal(base.Add(DateResolution)) {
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
