package setupcheck

import (
	"strings"
	"testing"
)

func TestHolderNote(t *testing.T) {
	got := HolderNote(5, 3)
	for _, w := range []string{"approvers: 5 keys, approvals_needed 3.", "cannot tell who holds a key", "holds 3 of them", "waits for the change delay", "all 5 approvers"} {
		if !strings.Contains(got, w) {
			t.Errorf("%q lacks %q", got, w)
		}
	}
}
