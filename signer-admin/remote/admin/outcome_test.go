package admin

import (
	"errors"
	"testing"

	"github.com/lidofinance/tee-signer/signer-protocol"
)

const storedBeforeAnswer = "validator 0x8c774dc723a491fe: its share record is stored already; a batch adds keys only, import it with IMPORT_SHARE_SEALED"

// Which answers to an import request leave open whether the runner stored
// the shares. The texts are the runner's.
func TestOutcomeUnknownByAnswer(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"no answer", errors.New("EOF"), true},
		{"store share failed", backend.Refused(backend.StatusPlatform, "store share: write failed"), true},
		{"storage status", backend.Refused(backend.StatusStorage, "initial watermark record: write failed"), true},
		{"internal status", backend.Refused(backend.StatusInternal, "signer closed"), true},
		{"batch stored, not loaded", backend.Refused(backend.StatusNoMem, "the batch is stored, 1 of its 5 keys did not load: 0x8c774dc723a491fe: backend refused: SC_ERR_NOMEM: add validator"), true},
		{"core refused the load: clock", backend.Refused(backend.StatusClock, "add validator: clock read failed"), true},
		{"core refused the load: table full", backend.Refused(backend.StatusNoMem, "add validator"), true},
		{"core refused the load: share under another key", backend.Refused(backend.StatusDuplicate, "add validator: this share is loaded under another pubkey"), true},
		{"core refused the maxima", backend.Refused(backend.StatusStorage, "import: store failed"), true},
		{"core refused the maxima, bare", backend.Refused(backend.StatusArg, "import"), true},
		{"already loaded", backend.Refused(backend.StatusDuplicate, "validator already loaded"), false},
		{"already loaded, in a batch", backend.Refused(backend.StatusDuplicate, "share 0, validator 0x8c774dc723a491fe: validator already loaded"), false},
		{"a record of an earlier request, stored and not loaded", backend.Refused(backend.StatusDuplicate, storedBeforeAnswer), true},
		{"no free slot", backend.Refused(backend.StatusNoMem, "this runner stores, holds or is adding 6 keys with this one, its setup's max_keys is 5"), false},
		{"image not allowed", backend.Refused(backend.StatusNotReady, "this image is not on the allowed list"), false},
		{"bad share", backend.Refused(backend.StatusBadKey, "decrypted share does not match share_pubkey"), false},
		{"bad share in a batch", backend.Refused(backend.StatusBadKey, "share 3, validator 0x8c774dc723a491fe: decrypted share does not match share_pubkey"), false},
		{"order refused", backend.Refused(backend.StatusForbidden, "import order: expired at 1798230000 (now 1798233600)"), false},
		{"type not served", backend.Refused(backend.StatusUnsupported, "sealed share import is disabled"), false},
	} {
		if got := OutcomeUnknown(&sentError{tc.err}); got != tc.want {
			t.Errorf("%s (%v): unknown %t, want %t", tc.name, tc.err, got, tc.want)
		}
		if got, want := StoredBefore(&sentError{tc.err}), tc.err.Error() == "backend refused: SC_ERR_DUPLICATE: "+storedBeforeAnswer; got != want {
			t.Errorf("%s: stored before %t, want %t", tc.name, got, want)
		}
		// The same error from a step before the request says nothing was sent.
		if OutcomeUnknown(tc.err) {
			t.Errorf("%s: unknown without a request", tc.name)
		}
	}
}
