package admin

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/lidofinance/tee-signer/signer-protocol"
)

// OutcomeUnknown reports whether err, from ImportBatch, ImportSealed or
// ImportShareSealedWith, leaves open whether the runner stored the shares
// of the request, or stores them through a request that runs beside it.
// Only a closed list of answers says that the request stored nothing
// (beforeWrite), so an answer the list does not know, of a later runner
// for example, counts as open. Open are:
//
//   - no answer: a timeout, a closed connection, an answer that does not
//     decode. The client does not tell a request that never left from one
//     whose answer was lost;
//   - a storage status (PLATFORM, STORAGE, INTERNAL): a write may have
//     landed after the runner gave up on it;
//   - "the batch is stored": the runner stored a batch and could not load
//     it;
//   - the core's refusal of a load ("add validator", "import"), whatever
//     the status: the runner loads a share only after it stored the record,
//     and it returns the core's status unchanged;
//   - "its share record is stored already" (StoredBefore), "no key loaded"
//     and "keys of an earlier batch that did not complete may have records
//     stored": the store holds records, of these keys or of others, that
//     the runner did not load;
//   - "another request is adding this validator" and its batch form:
//     another request holds the key at this moment and may store it, for
//     example a first try that timed out and still runs.
//
// A false result is a statement about this request only. The runner can
// hold the key from an earlier request: a full runner answers with its
// max_keys text for a key it holds, and a batch refused for one loaded
// key can have other keys stored. What the runner holds loaded is on its
// key list (PUBLIC_KEYS), which the tools read after a failed request. An
// error from before the request (sealing, the identity check) is not open.
func OutcomeUnknown(err error) bool {
	var se *sentError
	if !errors.As(err, &se) {
		return false
	}
	var re *backend.RefusedError
	if !errors.As(err, &re) {
		return true
	}
	return !refusedBeforeWrite(re)
}

// batchShare is what the runner puts before the refusal of one share of a
// batch.
var batchShare = regexp.MustCompile(`^share \d+, validator 0x[0-9a-f]+: `)

// beforeWrite lists the refusals of an import that the runner sends before
// it writes a share of the request: the status and the text as the runner
// formats it, where a verb stands for any text (%d for a number). A text
// that passes an inner error on is listed with the start of that error.
// FORBIDDEN and UNSUPPORTED are not listed: they are refusals of the
// client's role, certificate or order and of the message type, whatever
// the text. A test compares this list with the runner's source
// (TestRunnerImportRefusalsAreClassed).
var beforeWrite = []struct {
	code   backend.Status
	format string
}{
	// The request, the order, the interchange maxima.
	{backend.StatusBadRequest, "wire: %v"},
	{backend.StatusBadRequest, "importorder: %v"},
	{backend.StatusBadRequest, "import order: %v"},
	{backend.StatusBadRequest, "IMPORT_SHARE_SEALED under an import order needs t, n, the share index and the commitments"},
	{backend.StatusBadRequest, "interchange maxima (source %d, target %d, block slot %d) above the clock horizon, epoch %d (clock epoch %d)"},
	// The share and its split.
	{backend.StatusBadKey, "sealedimport: %v"},
	{backend.StatusBadKey, "decrypted share does not match share_pubkey"},
	{backend.StatusBadKey, "share secret"},
	{backend.StatusBadKey, "split %d of %d, share index %d; the import order names %d of %d, index %d"},
	{backend.StatusBadKey, "threshold %d of %d: two disjoint groups of signers could both sign"},
	{backend.StatusBadKey, "threshold %d of %d%v"},
	{backend.StatusBadKey, "signing_mode %d: unknown, want threshold, single or dv_share"},
	{backend.StatusBadKey, "%d commitments for threshold %d"},
	{backend.StatusBadKey, "the commitments are not the ones the import order names for %s"},
	{backend.StatusBadKey, "commitment 0 is not the validator key %s"},
	{backend.StatusBadKey, "a commitment of validator %s is the point at infinity: the split is degenerate"},
	{backend.StatusBadKey, "commitments: %v"},
	{backend.StatusBadKey, "share_pubkey is not share %d of validator %s"},
	{backend.StatusBadKey, "share %d of a %d-of-%d split is the validator key %s: the split is degenerate"},
	// The group key of a dv_share key.
	{backend.StatusBadKey, "a group key needs a setup with signing_mode = dv_share"},
	{backend.StatusBadKey, "the setup says signing_mode = dv_share, and key %s has no group key: import it under an import order for its validator key"},
	{backend.StatusBadKey, "key %s is its own group key: a dv_share key is a share, not the validator key"},
	{backend.StatusBadKey, "key %s has a group key, and the setup says signing_mode = %s: group keys are for signing_mode = dv_share"},
	{backend.StatusBadKey, "key %s has a group key: %s"},
	{backend.StatusDuplicate, "key %s is a share of validator %s, and this runner holds or is adding its share %s: a dv_share runner holds one share of each validator"},
	{backend.StatusDuplicate, "key %s is the validator key of share %s, which this runner holds or is adding: a dv_share runner never holds a validator key and a share of it"},
	{backend.StatusDuplicate, "key %s is a share of validator %s, and this runner holds or is adding that validator key as a share: a dv_share runner never holds a validator key and a share of it"},
	// The runner is full, or holds the key or the share loaded. These say
	// that this request stored nothing; the key can be in the runner from
	// an earlier request, which its key list shows.
	{backend.StatusNoMem, "this runner stores, holds or is adding %d keys with this one, its setup's max_keys is %d"},
	{backend.StatusNoMem, "this runner holds %d keys, its setup's max_keys is %d"},
	{backend.StatusDuplicate, "validator already loaded"},
	{backend.StatusDuplicate, "this share is loaded under another pubkey"},
	{backend.StatusDuplicate, "the batch holds this share twice"},
	// The image check.
	{backend.StatusNotReady, "image check: %s"},
}

// beforeWriteRE are the texts of beforeWrite as patterns, by status.
var beforeWriteRE = func() map[backend.Status][]*regexp.Regexp {
	verb := regexp.MustCompile(`%[dsv]`)
	m := map[backend.Status][]*regexp.Regexp{}
	for _, b := range beforeWrite {
		p := verb.ReplaceAllStringFunc(regexp.QuoteMeta(b.format), func(v string) string {
			if v == "%d" {
				return `\d+`
			}
			return `.*`
		})
		m[b.code] = append(m[b.code], regexp.MustCompile(`(?s)^`+p+`$`))
	}
	return m
}()

// refusedBeforeWrite reports whether re is one of the runner's refusals
// of an import that it sends before it writes a share of the request
// (beforeWrite). It says what this request did. It does not say that the
// runner holds no record of the key from an earlier request.
func refusedBeforeWrite(re *backend.RefusedError) bool {
	d := batchShare.ReplaceAllString(re.Detail, "")
	// The answers from after the store carry any status.
	for _, after := range []string{"the batch is stored", "add validator", "import"} {
		if d == after || strings.HasPrefix(d, after+":") || strings.HasPrefix(d, after+",") {
			return false
		}
	}
	if re.Code == backend.StatusForbidden || re.Code == backend.StatusUnsupported {
		return true
	}
	for _, p := range beforeWriteRE[re.Code] {
		if p.MatchString(d) {
			return true
		}
	}
	return false
}

// storedBefore is in the runner's refusal of a batch with a key whose
// record its store holds and did not load.
const storedBefore = "its share record is stored already"

// StoredBefore reports whether err is the runner's refusal of a batch for
// a key whose record its store holds from an earlier request and did not
// load. The runner wrote nothing of this batch. The record loads at a
// later start, so the key counts as maybe imported.
func StoredBefore(err error) bool {
	var re *backend.RefusedError
	return OutcomeUnknown(err) && errors.As(err, &re) && strings.Contains(re.Detail, storedBefore)
}

// UnknownWhy is the reason a tool prints for an err that OutcomeUnknown
// reports: no answer, or an answer that leaves the store open. what names
// the shares of the request ("share", "shares").
func UnknownWhy(err error, what string) string {
	var re *backend.RefusedError
	if errors.As(err, &re) {
		return fmt.Sprintf("the runner's answer leaves open whether it stored the %s (%v)", what, err)
	}
	return fmt.Sprintf("no answer from the runner (%v)", err)
}
