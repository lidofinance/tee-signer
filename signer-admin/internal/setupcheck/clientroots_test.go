package setupcheck

import (
	"math"
	"strings"
	"testing"
	"time"
)

func TestExpiryWarning(t *testing.T) {
	const day = 24 * time.Hour
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	// at is a root valid from long ago until now + d; span one valid from
	// now + from until now + to.
	span := func(from, to time.Duration) ClientRoot {
		return ClientRoot{NotBefore: now.Add(from), NotAfter: now.Add(to)}
	}
	at := func(d time.Duration) ClientRoot { return span(-1000*day, d) }
	const clock = "2027-01-01T00:00:00Z, this machine's clock"
	for _, tc := range []struct {
		name  string
		roots []ClientRoot
		days  int
		want  []string // nil for no warning
	}{
		{"no root", nil, 730, nil},
		{"long enough", []ClientRoot{at(730 * day)}, 730, nil},
		{"an hour short", []ClientRoot{at(729*day + 23*time.Hour)}, 730, []string{"expires on 2028-12-30T23:00:00Z, in 729 days, less than the 730 days", clock}},
		{"the longest root counts", []ClientRoot{at(10 * day), at(800 * day), at(-day)}, 730, nil},
		{"all short", []ClientRoot{at(10 * day), at(100 * day)}, 180, []string{"expires on 2027-04-11T00:00:00Z, in 100 days"}},
		{"all expired", []ClientRoot{at(-10 * day), at(-day)}, 180, []string{"has expired, the last on 2026-12-31T00:00:00Z", clock}},
		// The runner refuses a certificate only after its NotAfter.
		{"valid in its last second", []ClientRoot{at(0)}, 180, []string{"expires on 2027-01-01T00:00:00Z, in 0 days"}},
		{"a second past its end", []ClientRoot{at(-time.Second)}, 180, []string{"has expired"}},
		{"off", []ClientRoot{at(-day)}, 0, nil},
		// A period of more than 292 years does not fit a time.Duration.
		{"106752 days", []ClientRoot{at(400 * day)}, 106752, []string{"in 400 days, less than the 106752 days"}},
		{"200000 days", []ClientRoot{at(400 * day)}, 200000, []string{"in 400 days"}},
		{"the largest int", []ClientRoot{at(400 * day)}, math.MaxInt, []string{"in 400 days"}},
		// The runner also refuses a root before its NotBefore.
		{"not valid yet", []ClientRoot{span(1000*day, 5000*day)}, 180, []string{"no allowed_client_ca root is valid at " + clock, "the first is valid from 2029-09-27T00:00:00Z"}},
		{"one expired, one not valid yet", []ClientRoot{at(-day), span(10*day, 5000*day)}, 180, []string{"no allowed_client_ca root is valid at ", "valid from 2027-01-11T00:00:00Z"}},
		{"a gap before the long root", []ClientRoot{at(30 * day), span(40*day, 5000*day)}, 180,
			[]string{"expires on 2027-01-31T00:00:00Z, in 30 days", "the next root is valid only from 2027-02-10T00:00:00Z"}},
		// A root that is not valid yet is counted from its start.
		{"valid from tomorrow for 3 days", []ClientRoot{span(day, 4*day)}, 180, []string{"no allowed_client_ca root is valid at ", "the first is valid from 2027-01-02T00:00:00Z",
			"The roots then end on 2027-01-05T00:00:00Z, 3 days later, less than the 180 days"}},
		{"valid from tomorrow for long", []ClientRoot{span(day, 4000*day)}, 180, []string{"the first is valid from 2027-01-02T00:00:00Z"}},
		// A root that ends before it starts is never valid.
		{"only a root that ends before it starts", []ClientRoot{span(900*day, -day)}, 180, []string{"no allowed_client_ca root is ever valid"}},
		{"a short root and one that ends before it starts", []ClientRoot{at(100 * day), span(900*day, 800*day)}, 180, []string{"the last allowed_client_ca root expires on 2027-04-11T00:00:00Z, in 100 days"}},
		{"the long root starts in time", []ClientRoot{at(30 * day), span(30*day, 5000*day)}, 180, nil},
		{"a chain of roots", []ClientRoot{span(190*day, 5000*day), at(100 * day), span(90*day, 200*day)}, 730, nil},
	} {
		got := ExpiryWarning(tc.roots, now, tc.days)
		if tc.want == nil && got != "" {
			t.Errorf("%s: %q, want no warning", tc.name, got)
		}
		for _, w := range tc.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: %q lacks %q", tc.name, got, w)
			}
		}
	}
}

func TestClientRootString(t *testing.T) {
	r := ClientRoot{Subject: "CN=x", SHA256: [32]byte{0xab, 0xcd, 0xef, 1}, NotBefore: time.Unix(0, 0), NotAfter: time.Unix(86400, 0)}
	if got, want := r.String(), `client_ca "CN=x" sha256 abcdef01 not_before 1970-01-01T00:00:00Z not_after 1970-01-02T00:00:00Z`; got != want {
		t.Fatalf("%s, want %s", got, want)
	}
}

func TestExpiryWarningNoTailAfterLongFutureRoot(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	got := ExpiryWarning([]ClientRoot{{NotBefore: now.Add(24 * time.Hour), NotAfter: now.Add(4000 * 24 * time.Hour)}}, now, 180)
	if strings.Contains(got, "then end on") {
		t.Fatalf("%q names an end for roots that cover the period", got)
	}
}
