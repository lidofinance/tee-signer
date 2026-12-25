// Package setupcheck holds checks and notes on a setup that only the tools
// make. They warn and refuse nothing; a stored setup still decodes.
package setupcheck

import (
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"time"

	"github.com/lidofinance/tee-signer/governance/setupwire"
)

// Days the client roots of a setup should still cover: for a setup made
// now (NewSetupRootDays) and for one a signer runs (RunningRootDays). A
// signer without a valid root takes no client, and its roots never change,
// so the way back is a new setup and a new import of every share. Two
// years cover the planned life of a new setup; 180 days leave time to make
// that move for a running one.
const (
	NewSetupRootDays = 730
	RunningRootDays  = 180
)

// ClientRoot is one allowed_client_ca certificate of a setup.
type ClientRoot struct {
	Subject             string
	SHA256              [32]byte // of the DER certificate
	NotBefore, NotAfter time.Time
}

// String is the root as the tools print it.
func (r ClientRoot) String() string {
	return fmt.Sprintf("client_ca %q sha256 %x not_before %s not_after %s", r.Subject, r.SHA256[:4],
		r.NotBefore.UTC().Format(time.RFC3339), r.NotAfter.UTC().Format(time.RFC3339))
}

// ClientRoots are the allowed_client_ca certificates of s, in its order.
func ClientRoots(s *setupwire.Setup) ([]ClientRoot, error) {
	var out []ClientRoot
	for i, der := range s.Platform.AllowedClientCA {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("allowed_client_ca %d: %w", i, err)
		}
		out = append(out, ClientRoot{Subject: c.Subject.String(), SHA256: sha256.Sum256(der), NotBefore: c.NotBefore, NotAfter: c.NotAfter})
	}
	return out, nil
}

// ExpiryWarning is the warning for roots that do not keep a client chain
// valid for the next days days from now, or "" when they do, when days is
// 0 or when there is no root. The runner takes a chain only between the
// NotBefore and the NotAfter of its root, both included. One root at a
// time is enough, so the roots count as long as each next one is valid
// before the one before it ends. now is the clock of the machine that runs
// the tool, not the runner's trusted clock, so the text names it.
func ExpiryWarning(roots []ClientRoot, now time.Time, days int) string {
	if len(roots) == 0 || days <= 0 {
		return ""
	}
	const (
		rule = "the runner takes no client, for signing or administration"
		fix  = "no update changes the roots of a setup"
	)
	stamp := func(t time.Time) string { return t.UTC().Format(time.RFC3339) }
	clock := stamp(now) + ", this machine's clock"
	// A root that ends before it starts is never valid.
	var valid []ClientRoot
	for _, r := range roots {
		if !r.NotAfter.Before(r.NotBefore) {
			valid = append(valid, r)
		}
	}
	if len(valid) == 0 {
		return fmt.Sprintf("no allowed_client_ca root is ever valid, each ends before it starts: %s, and %s", rule, fix)
	}
	// cover is how far the roots reach from a time without a gap, zero
	// when none is valid at it.
	cover := func(from time.Time) (end time.Time) {
		for grew := true; grew; {
			grew = false
			for _, r := range valid {
				at := end
				if end.IsZero() {
					at = from
				}
				if !r.NotBefore.After(at) && !r.NotAfter.Before(at) && r.NotAfter.After(end) {
					end, grew = r.NotAfter, true
				}
			}
		}
		return end
	}
	// next is the first root that starts after the cover from now, last
	// the latest end of any root.
	end := cover(now)
	var last, next time.Time
	for _, r := range valid {
		if r.NotAfter.After(last) {
			last = r.NotAfter
		}
		if r.NotBefore.After(now) && (end.IsZero() || r.NotBefore.After(end)) && (next.IsZero() || r.NotBefore.Before(next)) {
			next = r.NotBefore
		}
	}
	daysOf := func(d time.Duration) int64 { return int64(d / (24 * time.Hour)) }
	switch {
	case end.IsZero() && next.IsZero():
		return fmt.Sprintf("every allowed_client_ca root has expired, the last on %s (compared with %s): %s, and %s. Access needs a new setup and a new import of every share under it",
			stamp(last), clock, rule, fix)
	case end.IsZero():
		w := fmt.Sprintf("no allowed_client_ca root is valid at %s: the first is valid from %s. Until then %s, and %s",
			clock, stamp(next), rule, fix)
		if then := cover(next); daysOf(then.Sub(next)) < int64(days) {
			w += fmt.Sprintf(". The roots then end on %s, %d days later, less than the %d days this check asks for", stamp(then), daysOf(then.Sub(next)), days)
		}
		return w
	}
	left := daysOf(end.Sub(now))
	if left >= int64(days) {
		return ""
	}
	advice := fmt.Sprintf("Pin a root that lives longer (a setup takes up to %d), or plan a new setup and a new import of every share under it before that day", setupwire.MaxAllowedClientCA)
	if !next.IsZero() {
		return fmt.Sprintf("an allowed_client_ca root expires on %s, in %d days, less than the %d days this check asks for (counted from %s), and the next root is valid only from %s: between the two %s, and %s. %s",
			stamp(end), left, days, clock, stamp(next), rule, fix, advice)
	}
	return fmt.Sprintf("the last allowed_client_ca root expires on %s, in %d days, less than the %d days this check asks for (counted from %s): from then on %s, and %s. %s",
		stamp(end), left, days, clock, rule, fix, advice)
}
