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
		{"image not allowed", backend.Refused(backend.StatusNotReady, "image check: this image is not on allowed_image_measurements in force"), false},
		{"share under another key", backend.Refused(backend.StatusDuplicate, "this share is loaded under another pubkey"), false},
		{"share twice in a batch", backend.Refused(backend.StatusDuplicate, "share 4, validator 0x8c774dc723a491fe: the batch holds this share twice"), false},
		{"second share of a dv_share validator", backend.Refused(backend.StatusDuplicate,
			"key 0x8c774dc723a491fe is a share of validator 0x97f1d3a73197d794, and this runner holds or is adding its share 0xa572cbea904d6746: a dv_share runner holds one share of each validator"), false},
		{"bad order", backend.Refused(backend.StatusBadRequest, "IMPORT_SHARE_SEALED under an import order needs t, n, the share index and the commitments"), false},
		{"role", backend.Refused(backend.StatusForbidden, "message type 0x45 not served"), false},
		// Another request holds the key and may store it.
		{"another request adds the key", backend.Refused(backend.StatusDuplicate, "another request is adding this validator"), true},
		{"another request adds a key of the batch", backend.Refused(backend.StatusDuplicate, "validator 0x8c774dc723a491fe: another request or share of the batch is adding it"), true},
		// The store holds records that a start did not load.
		{"a start loaded no key", backend.Refused(backend.StatusNotReady,
			"no key loaded: the mark log vouches for a share set that is not empty, and the store lists no share record. Put the records back and restart, or import the shares again"), true},
		{"a start loaded no key, batch", backend.Refused(backend.StatusNotReady,
			"a batch that imports every share the start listed replaces the stored records and is taken; this one leaves out 2 of 5 (shares/8c774dc7). no key loaded: x"), true},
		{"an earlier batch did not complete", backend.Refused(backend.StatusBadRequest,
			"5 keys of an earlier batch that did not complete may have records stored; send a batch that holds all of them (0x8c774dc723a491fe is missing), or import them one at a time"), true},
		{"mark log lost", backend.Refused(backend.StatusNotReady, "mark log: lost"), true},
		// The answers from after the store, under statuses the checks of
		// the request use too.
		{"core refused the load: bad key", backend.Refused(backend.StatusBadKey, "add validator"), true},
		{"core refused the load: duplicate, bare", backend.Refused(backend.StatusDuplicate, "add validator"), true},
		{"core refused the maxima: forbidden", backend.Refused(backend.StatusForbidden, "import: x"), true},
		{"batch stored, not loaded: bad key", backend.Refused(backend.StatusBadKey, "the batch is stored, 1 of its 5 keys did not load: x"), true},
		{"batch stored, not loaded: duplicate", backend.Refused(backend.StatusDuplicate, "the batch is stored, 1 of its 5 keys did not load: x"), true},
		// A listed text counts whole and under its own status only.
		{"already loaded inside another text", backend.Refused(backend.StatusDuplicate, "x validator already loaded y"), true},
		{"already loaded under a storage status", backend.Refused(backend.StatusPlatform, "validator already loaded"), true},
		{"already loaded under another status", backend.Refused(backend.StatusNoMem, "validator already loaded"), true},
		{"max_keys under a storage status", backend.Refused(backend.StatusStorage, "this runner holds 5 keys, its setup's max_keys is 5"), true},
		{"max_keys under another status", backend.Refused(backend.StatusDuplicate, "this runner holds 5 keys, its setup's max_keys is 5"), true},
		{"a full runner, the key may be loaded", backend.Refused(backend.StatusNoMem, "share 0, validator 0x8c774dc723a491fe: this runner holds 5 keys, its setup's max_keys is 5"), false},
		{"a dv_share tail on another text", backend.Refused(backend.StatusDuplicate, "validator 0xab: something else: a dv_share runner holds one share of each validator"), true},
		{"a new text under BAD_KEY", backend.Refused(backend.StatusBadKey, "stored the share, could not load it"), true},
		{"a new text under BAD_REQUEST", backend.Refused(backend.StatusBadRequest, "records of an earlier batch are in the store"), true},
		{"decode status", backend.Refused(backend.StatusDecode, "x"), true},
		{"rate limit status", backend.Refused(backend.StatusRateLimited, "x"), true},
		{"split", backend.Refused(backend.StatusBadKey, "threshold 2 of 4: two disjoint groups of signers could both sign"), false},
		{"split on a prod chain", backend.Refused(backend.StatusBadKey, "share 1, validator 0x8c774dc723a491fe: threshold 2 of 3 on a prod chain (mainnet, or genesis values no row of the chain table matches): two signing sets overlap in 1 signer, want 2t - n >= 2 (3 of 4, 4 of 5)"), false},
		{"sealed for another runner", backend.Refused(backend.StatusBadKey, "sealedimport: open failed (sealed for another runner, or header changed)"), false},
		{"malformed request", backend.Refused(backend.StatusBadRequest, "wire: IMPORT_SHARES_SEALED: short payload"), false},
		// An answer this list does not know is not taken as a refusal
		// from before the write.
		{"a status of a later runner", backend.Refused(backend.Status(4242), "something new"), true},
		{"a known status with a new text", backend.Refused(backend.StatusDuplicate, "something new"), true},
		{"no memory, not the max_keys text", backend.Refused(backend.StatusNoMem, "something new"), true},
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
