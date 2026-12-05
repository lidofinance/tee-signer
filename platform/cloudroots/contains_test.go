package cloudroots

import "testing"

// Contains finds a provider's roots by their key, so a re-issued root of
// the same key counts too, and no other provider's.
func TestContains(t *testing.T) {
	for p, rs := range roots {
		for _, r := range rs {
			c, err := load(r)
			if err != nil {
				t.Fatal(err)
			}
			for q := range roots {
				if got := Contains(q, c); got != (q == p) {
					t.Errorf("Contains(%d, %s) = %v", q, r.file, got)
				}
			}
		}
	}
}
