package main

// proof-verify reads a proof file of attest-proof without connecting to
// any signer. The operator made the file, so nothing in it counts until a
// cloud's signature covers it:
//
//   - the IDENTITY answer: its attestation document is signed by the cloud
//     and binds the challenge nonce and every identity field, the setup
//     state among them (setup_hash, the config groups' versions and
//     hashes, approver_set_hash, key_release_hash, imported_keys);
//   - the ATTEST answer: a second document, which binds the nonce, the same
//     state and the hash of the loaded keys, so the key list is attested;
//   - the setup in its public form (setuppublic.Setup: the policy
//     leaves with their salts, and platform_commitment for the private
//     part): it hashes to the attested setup_hash;
//   - the body of a locked config update: its hash is the attested hash of
//     the locked group, so its values are the ones in force;
//   - an import order: it names the attested setup_hash as its target and
//     carries signatures of the approver set whose hash is attested. The
//     state's order slot is not an import order's (it holds a pending
//     handover order, and this image reports zero there), so the orders
//     are held to the attested key list, not to an attested order hash.

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	attest "github.com/lidofinance/tee-signer/attestation-verify"
	"github.com/lidofinance/tee-signer/attestation-verify/proofdoc"
	"github.com/lidofinance/tee-signer/governance/importorder"
	"github.com/lidofinance/tee-signer/governance/setuppublic"
	"github.com/lidofinance/tee-signer/governance/setupwire"
	cloud "github.com/lidofinance/tee-signer/signer-protocol"
	"github.com/lidofinance/tee-signer/signer-protocol/wire"
)

// Lido's mainnet addresses, the defaults of proof-verify.
const (
	lidoELRewardsVault  = "0x388C818CA8B9251b393131C08a736A67ccB19297"
	lidoWithdrawalVault = "0xb9d7934878b5fb9610b3fe8a5e441e8fad7e293f"
)

const (
	statusOK   = "OK"
	statusFail = "FAIL"
	statusInfo = "INFO"
	statusWarn = "WARN"
)

// checkLine is one line of the report. Detail is the whole text, which
// -json prints. text, if set, is Detail as the text report prints it,
// with each value of the file or of a document cut to maxReportValue
// (cutValue).
type checkLine struct {
	Check  string `json:"check"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
	text   string
}

// signerReport is the report of one signer. Name is "signer N", N its
// place in the proof file from 1: the proof carries no name of the
// operator's. The keys of its attested key list are in one of three
// lists, all empty when the key attestation failed: Pubkeys when its setup
// says threshold or single, where a signer lists validator keys;
// SharePubkeys when it says dv_share, where a runner lists each share under
// the share's own key (tee-signer/server, importKey), so these are not
// validator keys; UnclassifiedPubkeys when the proof holds no setup for
// the signer, so its mode is not known.
type signerReport struct {
	Name                string      `json:"signer"`
	Platform            string      `json:"platform,omitempty"`
	Checks              []checkLine `json:"checks"`
	Pubkeys             []string    `json:"validator_pubkeys"`
	SharePubkeys        []string    `json:"share_pubkeys"`
	UnclassifiedPubkeys []string    `json:"unclassified_pubkeys"`
	// keyKind is the signing mode's kind (kindOf), which labels the key
	// list in the text report whether it holds keys or not. Empty while
	// the signer's setup is not known: no setup in the proof gives its
	// attested setup_hash, or its attestation failed before that.
	keyKind string
	// ShareIndices are the share indices it holds: the places of its
	// attested share keys on the keys' committed polynomials.
	ShareIndices []int `json:"share_indices,omitempty"`
}

type proofReport struct {
	OK        bool           `json:"ok"`
	Challenge string         `json:"challenge"`
	Checks    []checkLine    `json:"checks"`
	Signers   []signerReport `json:"signers"`
	// Keys is the key check over the whole file (proofkeys.go).
	Keys   keysResult `json:"keys"`
	Limits []string   `json:"limits"`
}

// proofLimits is what a passing report does not show.
var proofLimits = []string{
	"The proof shows the signers at the times of their documents, inside the challenge window, and says nothing about before or after. Repeat it, for example monthly and after every image change.",
	"It shows the keys loaded in these signers. It does not show that no copy exists elsewhere: backups and signers left out of the proof whose keys are not in the key list are outside it.",
	"A key counts as held as declared when one cluster shows every share index 1 to n, with n from the declared layout. The layout and the key list are the verifier's own; a wrong one gives a wrong answer.",
	"dv_share keys are shown, never proven. A dv_share signer attests a share key, not the validator key. Which validator the share belongs to, and the threshold, come from commitments the operator writes, and commitments that fit can be made for any validator key. The other shares are with other operators and are not part of the proof.",
	"No import order is attested by hash: the state's order slot holds a pending handover order, zero on this image. An order shows that approvers of the setup signed for the keys; it decides neither the threshold nor n.",
	"The operator's approvers signed the setup and the orders. The proof shows what they approved, not who holds their keys.",
	"The image history covers the lists the proof shows. On a chain that is not prod the runner does not hold the key policy's images to the list, and the policy itself is not in the proof: key_release_hash is its hash, not its text.",
	"The open config group: the proof holds it as the setup set it, and the report prints it at open version 0 without a rule for it. After an open update the values in force (fork schedule, revoked client certificates, added time servers) are not in the proof.",
	"Published images are one list for the running image, the list in force and the history. -release must name every release whose images a locked version listed; a release added for the history also passes a signer that still runs it, so read the release each \"image\" line names.",
	"The setup's private part (signer name, stores, key names, client CA) is not in the proof, only its commitment hash, so nothing of it is checked.",
	"GCP: Cloud KMS has no lock on the key rule. MAA and Google change their signing keys, so verify soon after the proof was made, or keep the key set of that day (-jwks).",
}

// docVerifier checks one attestation document for nonce and userData, at
// the document's own time (proofdoc.Verify).
type docVerifier func(ctx context.Context, nonce, userData []byte, a *cloud.Attestation) (*proofdoc.Result, error)

type verifyOptions struct {
	// published are the measurements of the release images.
	published []proofdoc.Image
	// chain is the name of the chain the setups must be for.
	chain        string
	feeRecipient cloud.Address
	withdrawal   cloud.Address
	now          time.Time
	// keys are the verifier's validator keys and layout the clusters the
	// operator declared to it; allowUnproven accepts a listed key that no
	// cluster proves, with a warning.
	keys          []cloud.Pubkey
	layout        []layoutEntry
	allowUnproven bool
	// prodChain, if set, says whether a setup's chain is a prod chain, in
	// place of its own chain values (tests).
	prodChain *bool
	// docs are the settings of proofdoc.Verify. verifyDoc, if set,
	// replaces it (tests).
	docs      proofdoc.Options
	verifyDoc docVerifier
}

func (o *verifyOptions) doc(ctx context.Context, nonce, ud []byte, a *cloud.Attestation) (*proofdoc.Result, error) {
	if o.verifyDoc != nil {
		return o.verifyDoc(ctx, nonce, ud, a)
	}
	opts := o.docs
	opts.Published = o.published
	return proofdoc.Verify(ctx, nonce, ud, a, opts)
}

// checkLines collects check lines.
type checkLines []checkLine

// add adds a line. An error or a foreign value among args is a value the
// tool did not write: the line's text form gets it cut.
func (l *checkLines) add(check, status, format string, args ...any) {
	full, short := make([]any, len(args)), make([]any, len(args))
	for i, a := range args {
		full[i], short[i] = a, a
		switch v := a.(type) {
		case foreign:
			full[i], short[i] = string(v), cutValue(string(v))
		case error:
			short[i] = cutValue(v.Error())
		}
	}
	*l = append(*l, checkLine{Check: check, Status: status, Detail: fmt.Sprintf(format, full...), text: fmt.Sprintf(format, short...)})
}

// materials are the decoded setups, updates and orders of a proof file.
type materials struct {
	setups  map[[32]byte]*setuppublic.Setup
	updates []*setupwire.UpdateBody
	orders  []*importorder.Order
}

func decodeMaterials(p *proofFile, l *checkLines) *materials {
	m := &materials{setups: map[[32]byte]*setuppublic.Setup{}}
	bad := sameLines{l: l, check: "setups", what: "setups"}
	for i, raw := range p.Setups {
		s, err := setuppublic.Decode(raw)
		if err != nil {
			bad.fail("setup %d of the file does not decode as a public setup: %v", i+1, err)
			continue
		}
		h, err := s.Hash()
		if err != nil {
			bad.fail("setup %d of the file: %v", i+1, err)
			continue
		}
		m.setups[h] = s
	}
	bad.flush()
	bad = sameLines{l: l, check: "updates", what: "updates"}
	for i, raw := range p.Updates {
		u, err := setupwire.DecodeUpdateBody(raw)
		if err != nil {
			bad.fail("update %d of the file does not decode as an update body: %v", i+1, err)
			continue
		}
		m.updates = append(m.updates, u)
	}
	bad.flush()
	bad = sameLines{l: l, check: "orders", what: "orders"}
	for i, raw := range p.Orders {
		o, err := importorder.Decode(raw)
		if err != nil {
			bad.fail("order %d of the file does not decode: %v", i+1, err)
			continue
		}
		m.orders = append(m.orders, o)
	}
	bad.flush()
	return m
}

// sameLines adds the FAIL lines of entries of one list that fail in the
// same way: the first maxSameLines one by one, then one line that counts
// the rest. A file with many bad entries cannot fill the report.
type sameLines struct {
	l           *checkLines
	check, what string
	n           int
}

func (s *sameLines) fail(format string, args ...any) {
	if s.n++; s.n <= maxSameLines {
		s.l.add(s.check, statusFail, format, args...)
	}
}

func (s *sameLines) flush() {
	if s.n > maxSameLines {
		s.l.add(s.check, statusFail, "%d more %s of the file fail and are not listed", s.n-maxSameLines, s.what)
	}
}

// verifyProof checks proof p against the challenge ch of the verifier's
// own file.
func verifyProof(ctx context.Context, ch *challengeFile, p *proofFile, o *verifyOptions) *proofReport {
	r := &proofReport{Challenge: ch.Nonce, Limits: proofLimits, Signers: []signerReport{},
		Keys: keysResult{Clusters: []clusterReport{}, Proven: []string{}, Shown: []string{}, Unproven: []string{}, Unlisted: []string{}}}
	var top checkLines
	defer func() {
		r.Checks = top
		r.OK = !slices.ContainsFunc(r.Checks, failed)
		for _, s := range r.Signers {
			r.OK = r.OK && !slices.ContainsFunc(s.Checks, failed)
		}
	}()
	nonce, err := ch.nonceBytes()
	if err != nil {
		top.add("challenge", statusFail, "%v", err)
		return r
	}
	switch {
	case p.Version != proofVersion:
		top.add("challenge", statusFail, "proof file version %d, this tool reads version %d", p.Version, proofVersion)
		return r
	case !strings.EqualFold(p.Challenge.Nonce, ch.Nonce):
		// The file's string, quoted: it is not checked to be hex here.
		top.add("challenge", statusFail, "the proof says it answers another challenge (nonce %.34q)", p.Challenge.Nonce)
	default:
		top.add("challenge", statusOK, "the proof names this challenge, made %s, open until %s", ch.Created.UTC().Format(time.RFC3339), ch.Expires.UTC().Format(time.RFC3339))
	}
	m := decodeMaterials(p, &top)
	if len(p.Signers) == 0 {
		top.add("signers", statusFail, "the proof names no signer")
	}
	seen := map[string]string{}
	var proven []provenSigner
	for i := range p.Signers {
		// The command's time limit holds for the checks as well.
		if ctx.Err() != nil {
			top.add("signers", statusFail, "the time limit passed before signer %d of %d was checked; the rest is not checked", i+1, len(p.Signers))
			break
		}
		rep, shows := o.verifySigner(ctx, ch, nonce, i+1, &p.Signers[i], m, seen)
		r.Signers = append(r.Signers, rep)
		if shows != nil {
			proven = append(proven, *shows)
		}
	}

	// The keys and the layout, over the signers that passed.
	facts := &keyFacts{keys: o.keys, layout: slices.Clone(o.layout), commitments: map[cloud.Pubkey][]cloud.Pubkey{}, allowUnproven: o.allowUnproven}
	badLists := sameLines{l: &top, check: "keys", what: "commitment lists"}
	for i, c := range p.Commitments {
		switch {
		case len(c) == 0:
			badLists.fail("commitment list %d of the file is empty", i+1)
		case facts.commitments[c[0]] != nil && !slices.Equal(facts.commitments[c[0]], c):
			badLists.fail("the file holds two different commitment lists for key %s", c[0])
		default:
			facts.commitments[c[0]] = c
		}
	}
	badLists.flush()
	if row, ok := setupwire.ChainRowByName(o.chain); ok {
		var root cloud.Root
		hex.Decode(root[:], []byte(row.Root))
		facts.thresholdRule = func(t, n int) error { return setupwire.CheckThreshold(row.ForkVersion, root, t, n) }
	}
	res := checkProofKeys(proven, facts, &top)
	r.Keys = *res
	for i := range r.Signers {
		r.Signers[i].ShareIndices = res.indices[i+1]
	}
	return r
}

func failed(c checkLine) bool { return c.Status == statusFail }

// failed counts the FAIL lines of the report.
func (r *proofReport) failed() (n int) {
	count := func(lines []checkLine) {
		for _, c := range lines {
			if failed(c) {
				n++
			}
		}
	}
	count(r.Checks)
	for _, s := range r.Signers {
		count(s.Checks)
	}
	return n
}

// short16 is the first 16 hex digits of a measurement or hash.
func short16(b []byte) string { return hex.EncodeToString(b[:min(len(b), 8)]) }

// verifySigner checks the signer at place n of the proof. It returns the
// report and what the signer shows.
//
// shows is the signer for the key check: its cluster and its attested key
// list. It is nil when the signer's attestation, its documents' times, its
// image, its key attestation or its setup fail, or when it is a runner the
// file shows twice: then nothing shows which keys it holds, or where. A
// setting that fails (a fee recipient, an order) fails the signer's own
// line and leaves its keys shown.
func (o *verifyOptions) verifySigner(ctx context.Context, ch *challengeFile, nonce []byte, n int, s *proofSigner, m *materials, seen map[string]string) (rep signerReport, shows *provenSigner) {
	rep = signerReport{Name: fmt.Sprintf("signer %d", n), Pubkeys: []string{}, SharePubkeys: []string{}, UnclassifiedPubkeys: []string{}}
	var l checkLines
	defer func() { rep.Checks = l }()

	// The identity, under the cloud's signature. Without it nothing else
	// of this signer is more than the operator's word, so the rest is left.
	id, err := wire.DecodeIdentity(s.Identity)
	if err != nil {
		l.add("attestation", statusFail, "the identity does not decode: %v", err)
		return rep, nil
	}
	res, err := o.doc(ctx, nonce, cloud.IdentityUserData(nonce, id), id.Attestation)
	if err != nil {
		l.add("attestation", statusFail, "%v", err)
		return rep, nil
	}
	rep.Platform = res.Platform
	st := &id.State
	if res.Platform == proofdoc.Dev {
		l.add("attestation", statusInfo, "dev platform document: unsigned, it proves nothing (a test build accepts it)")
	} else {
		detail := ""
		if res.Detail != "" {
			detail = " (" + res.Detail + ")"
		}
		l.add("attestation", statusOK, "%s%s, binds the challenge nonce and the identity fields", platformDoc[res.Platform], foreign(detail))
	}

	if res.Warn != "" {
		l.add("maa provider", statusWarn, "%s", foreign(res.Warn))
	}

	// attested stays true while the checks that say which keys this
	// signer holds, and in which cluster, pass.
	attested := true
	runner := hex.EncodeToString(id.ImportKey) + "/" + hex.EncodeToString(id.TLSKeyHash)
	if other, dup := seen[runner]; dup {
		// Nothing more of a copy is checked: the first one has the lines,
		// and a file cannot have the same history and orders checked once
		// per copy.
		l.add("runner", statusFail, "the same runner as %s (same import key and TLS key): one signer shown under two names", other)
		return rep, nil
	}
	seen[runner] = rep.Name

	attested = o.fresh("fresh", res.Time, s.Time, ch, &l) && attested

	switch {
	case res.Platform == proofdoc.Dev:
		l.add("image", statusInfo, "dev platform: no image measurement")
	case res.Image != nil:
		l.add("image", statusOK, "runs an image of %s (%s...)", res.Image.Label, short16(res.Measurement))
	default:
		attested = false
		l.add("image", statusFail, "the %s measurement %s... is not on the published list", res.Platform, short16(res.Measurement))
	}

	switch res.Platform {
	case proofdoc.GCP:
		l.add("key lock", statusInfo, "no lock possible (GCP): Cloud KMS has no lock on the key rule")
	case proofdoc.Dev:
		l.add("key lock", statusInfo, "dev platform: no key rule")
	default:
		if st.KeyReleaseHash == (cloud.Root{}) {
			l.add("key lock", statusFail, "key_release_hash is zero: the runner could not read the key rule at start, or the rule is not locked (a non-prod chain starts on such a rule)")
		} else {
			// On a prod chain the runner starts only on a locked rule
			// (docs/protocol.md, "Key rule lock"); the chain line says
			// whether this setup is on one.
			l.add("key lock", statusOK, "key_release_hash %s: the runner read the key rule at start, and on a prod chain it starts only when the rule is locked", fullHex(st.KeyReleaseHash))
		}
	}

	keys, keysOK := o.verifyKeys(ctx, ch, nonce, s, id, res, &l)
	attested = attested && keysOK
	// What kind of keys the list holds depends on the signing mode of the
	// setup, read below.
	if keysOK {
		for _, k := range keys {
			if pk := k.Pubkey.String(); !slices.Contains(rep.UnclassifiedPubkeys, pk) {
				rep.UnclassifiedPubkeys = append(rep.UnclassifiedPubkeys, pk)
			}
		}
	}

	setup := m.setups[st.SetupHash]
	if setup == nil {
		l.add("setup", statusFail, "no public setup in the proof gives the attested setup_hash %s, so its values and the orders cannot be checked", fullHex(st.SetupHash))
		return rep, nil
	}
	l.add("setup", statusOK, "the public setup in the proof gives the attested setup_hash %s", fullHex(st.SetupHash))
	// The kind of the keys by the signing mode. A mode this tool does not
	// know leaves them unclassified.
	switch rep.keyKind = kindOf(setup.SigningMode); rep.keyKind {
	case kindDVShare:
		rep.SharePubkeys, rep.UnclassifiedPubkeys = rep.UnclassifiedPubkeys, []string{}
	case kindThreshold, kindSingle:
		rep.Pubkeys, rep.UnclassifiedPubkeys = rep.UnclassifiedPubkeys, []string{}
	}
	if attested {
		shows = &provenSigner{n: n, cluster: setup.ClusterID, mode: setup.SigningMode, keys: keys}
	}
	name := "a chain this tool does not know"
	if row, ok := setupwire.ChainRowOf(setup.Chain.GenesisForkVersion, setup.Chain.GenesisValidatorsRoot); ok {
		name = row.Name
	}
	if name == o.chain {
		l.add("chain", statusOK, "%s", name)
	} else {
		l.add("chain", statusFail, "the setup is for %s, want %s", name, o.chain)
	}
	l.add("signing mode", statusInfo, "%s", setup.SigningMode)
	l.add("slashing log lock", statusInfo, "slashing_log_min_lock_days = %d", setup.SlashingLogMinLockDays)

	prod := setup.Chain.Prod()
	if o.prodChain != nil {
		prod = *o.prodChain
	}
	o.verifyOpen(setup, st, &l)

	hist, gap, err := attestedLocked(setup, st, m.updates)
	if err != nil {
		l.add("locked config", statusFail, "%v", err)
		return rep, shows
	}
	l.add("locked config", statusOK, "version %d in force (hash %s)", st.Locked.Version, hex8(st.Locked.Hash))
	o.verifyLocked(hist[0].locked, st, &l)
	o.verifyImageHistory(res.Platform, prod, hist, gap, &l)
	o.verifyPending(setup, st, m.updates, prod, &l)
	sets := make([]*setupwire.ApproverSet, len(hist))
	for i := range hist {
		sets[i] = &hist[i].locked.Approvers
	}
	o.verifyOrders(setup, sets, gap, st, m.orders, keys, keysOK, &l)
	return rep, shows
}

// fresh holds a document's own time to the challenge window. docTime is
// under the cloud's signature. Only the dev document has none; then the
// file's time stands in, which proves nothing, as that document does.
func (o *verifyOptions) fresh(check string, docTime, fileTime time.Time, ch *challengeFile, l *checkLines) bool {
	at, what := docTime, "the document's time"
	if at.IsZero() {
		at, what = fileTime, "the file's time (the dev document has none)"
	}
	stamp := at.UTC().Format(time.RFC3339)
	switch {
	case at.Before(ch.Created.Add(-challengeSkew)):
		l.add(check, statusFail, "%s %s is before the challenge was made (%s)", what, stamp, ch.Created.UTC().Format(time.RFC3339))
	case at.After(ch.Expires):
		l.add(check, statusFail, "%s %s is after the challenge expired (%s)", what, stamp, ch.Expires.UTC().Format(time.RFC3339))
	case at.After(o.now.Add(challengeSkew)):
		l.add(check, statusFail, "%s %s is in the future", what, stamp)
	default:
		l.add(check, statusOK, "%s %s is inside the challenge window", what, stamp)
		return true
	}
	return false
}

var platformDoc = map[string]string{
	proofdoc.Nitro: "AWS Nitro document under the AWS root",
	proofdoc.Azure: "MAA token",
	proofdoc.GCP:   "Confidential Space token",
}

// verifyKeys checks the key attestation: a second document, for the same
// nonce, state and image, over the hash of the key list.
func (o *verifyOptions) verifyKeys(ctx context.Context, ch *challengeFile, nonce []byte, s *proofSigner, id *cloud.Identity, res *proofdoc.Result, l *checkLines) ([]cloud.ValidatorKey, bool) {
	if len(s.Attest) == 0 {
		l.add("keys", statusFail, "the proof holds no key attestation for this signer")
		return nil, false
	}
	keys, err := wire.DecodeKeys(s.Keys)
	if err != nil {
		l.add("keys", statusFail, "the key list does not decode: %v", err)
		return nil, false
	}
	st, a, err := wire.DecodeAttestResponse(s.Attest)
	if err != nil {
		l.add("keys", statusFail, "the key attestation does not decode: %v", err)
		return nil, false
	}
	if *st != id.State {
		l.add("keys", statusFail, "the key attestation carries another setup state than the identity")
		return nil, false
	}
	kres, err := o.doc(ctx, nonce, cloud.AttestUserData(nonce, st, cloud.KeysHash(keys)), a)
	switch {
	case err != nil:
		l.add("keys", statusFail, "key attestation: %v", err)
	case kres.Platform != res.Platform || !bytes.Equal(kres.Measurement, res.Measurement):
		l.add("keys", statusFail, "the key attestation comes from another image than the identity")
	case int(st.KeyOrigin.Imported) != len(keys):
		l.add("keys", statusFail, "imported_keys is %d, the attested key list has %d keys", st.KeyOrigin.Imported, len(keys))
	default:
		l.add("keys", statusOK, "%d keys loaded, every one imported; a second document binds the list to the challenge", len(keys))
		// The key attestation is a document of its own, made at a time
		// of its own.
		return keys, o.fresh("keys fresh", kres.Time, s.Time, ch, l)
	}
	return nil, false
}

// verifyOpen reports the open group. The proof holds it as the setup set
// it (version 0), so at that version its values are printed, as
// information: no rule of this tool says which forks, revoked certificates
// or added time servers are right. The values of an open update, in force
// or waiting, are not in the proof.
func (o *verifyOptions) verifyOpen(setup *setuppublic.Setup, st *cloud.SetupState, l *checkLines) {
	const check = "open config"
	g := st.Open
	pending := ""
	if p := g.Pending; p.Version != 0 {
		pending = fmt.Sprintf(". An open update, version %d, waits, in force from %s; its values are not in the proof", p.Version, when(p.EffectiveAt))
	}
	if g.Version != 0 {
		l.add(check, statusInfo, "version %d in force (hash %s), set by an open update: its fork schedule, revoked client certificates and added time servers are not in the proof and not checked. The proof holds the open group of the setup only%s", g.Version, hex8(g.Hash), pending)
		return
	}
	first, err := setup.GroupHash(setupwire.GroupOpen)
	if err != nil || first != [32]byte(g.Hash) {
		l.add(check, statusFail, "the attested open hash %s at version 0 is not the setup's (%s)", hex8(g.Hash), hex8(first))
		return
	}
	open := &setup.Open
	var forks []string
	for _, f := range open.ForkSchedule {
		forks = append(forks, fmt.Sprintf("%d:0x%x", f.Epoch, f.Version[:]))
	}
	gloas := ""
	if open.GloasForkEpoch != nil {
		gloas = fmt.Sprintf(", gloas_fork_epoch %d", *open.GloasForkEpoch)
	}
	servers := "no added time servers"
	if len(open.TimeServers) > 0 {
		var quoted []string
		for _, ts := range open.TimeServers {
			quoted = append(quoted, fmt.Sprintf("%q", ts))
		}
		servers = "added time servers " + strings.Join(quoted, " ")
	}
	revoked := plural(len(open.RevokedClientCerts), "revoked client certificate")
	if len(open.RevokedClientCerts) == 0 {
		revoked = "0 revoked client certificates"
	}
	l.add(check, statusInfo, "version 0, the setup's: fork schedule %s%s, %s, %s. Shown, not checked%s", strings.Join(forks, " "), gloas, revoked, servers, pending)
}

// lockedAt is the locked group as one version set it; version 0 is the
// setup's.
type lockedAt struct {
	version uint64
	locked  *setupwire.Locked
}

// findLockedBody is the locked update body of the setup's cluster in
// updates with this hash and a version in [from, to]. The hash covers the
// body's values: its header holds the root of the new group's leaves.
func findLockedBody(setup *setuppublic.Setup, updates []*setupwire.UpdateBody, hash [32]byte, from, to uint64) *setupwire.UpdateBody {
	for _, b := range updates {
		if b.Group != setupwire.GroupLocked || b.Locked == nil || b.Version < from || b.Version > to || b.ClusterID != setup.ClusterID {
			continue
		}
		if h, err := b.Hash(); err == nil && h == hash {
			return b
		}
	}
	return nil
}

// attestedLocked is the history of the locked group, the version in force
// first: the setup's group at version 0, else the update body in updates
// whose hash is the attested one, then the bodies before it. The runner
// took each update, so the proof carries no signatures for them, and each
// body names the hash of the one before (prev_hash), so the walk back from
// the attested hash to the setup's group is attested too.
//
// The history serves three checks: the values in force, the approver sets
// an import order may be signed by, and the images every version allowed.
// gap, if not zero, is the version at which the walk stopped because the
// proof holds no body with the hash the one after it names; that version
// and the ones before are then not known.
func attestedLocked(setup *setuppublic.Setup, st *cloud.SetupState, updates []*setupwire.UpdateBody) (hist []lockedAt, gap uint64, err error) {
	g := st.Locked
	first, err := setup.GroupHash(setupwire.GroupLocked)
	if err != nil {
		return nil, 0, err
	}
	zero := lockedAt{0, &setup.Locked}
	if g.Version == 0 {
		if first != [32]byte(g.Hash) {
			return nil, 0, fmt.Errorf("the attested locked hash %s is not the setup's (%s)", hex8(g.Hash), hex8(first))
		}
		return []lockedAt{zero}, 0, nil
	}
	b := findLockedBody(setup, updates, [32]byte(g.Hash), g.Version, g.Version)
	if b == nil {
		return nil, 0, fmt.Errorf("the locked group is at version %d (hash %s), set by a config update; the proof holds no update body with that hash, so the values in force cannot be shown", g.Version, fullHex(g.Hash))
	}
	for {
		hist = append(hist, lockedAt{b.Version, b.Locked})
		if b.PrevHash == first {
			return append(hist, zero), 0, nil
		}
		if b.Version <= 1 {
			return hist, b.Version, nil // names another setup group: nothing before it is known
		}
		prev := findLockedBody(setup, updates, b.PrevHash, 1, b.Version-1)
		if prev == nil {
			return hist, b.Version - 1, nil
		}
		b = prev
	}
}

func addrText(a cloud.Address) string { return "0x" + hex.EncodeToString(a[:]) }

// imageLabels sorts an allowed_image_measurements list into the images on
// the published list, by their labels, and the ones that are not on it.
func (o *verifyOptions) imageLabels(images []setupwire.Image) (listed, unpublished []string) {
	for _, im := range images {
		i := slices.IndexFunc(o.published, func(p proofdoc.Image) bool {
			return p.Platform == im.Kind.String() && bytes.Equal(p.Measurement, im.Measurement)
		})
		if i < 0 {
			unpublished = append(unpublished, fmt.Sprintf("%s %s...", im.Kind, short16(im.Measurement)))
		} else {
			listed = append(listed, fmt.Sprintf("%s of %s", im.Kind, o.published[i].Label))
		}
	}
	return listed, unpublished
}

// verifyImageHistory checks the images that the locked versions before the
// one in force allowed (the one in force has its own line, "allowed
// images"). An image that was on the list could run with the shares while
// it was listed. On AWS there is more: the runner holds the images of the
// key policy to the list in force only at its start (docs/protocol.md,
// "Image rule"), so a policy may still name an image that a later update
// dropped. A list that was never unpublished cannot have let one in.
//
// A gap in the history hides the lists before it. On AWS that is a
// failure, like an unpublished image in a version shown: one of the hidden
// lists may be the one the key policy was held to. On Azure and GCP the key
// rule names no image list (the Azure release policy names the one CCE
// policy hash of the running image, GCP has no rule, and the runner makes
// no such check there), so both are warnings there. They carry one weight
// on purpose: if a shown version failed and a hidden one warned, an
// operator would do better by leaving the body out.
//
// On a chain that is not prod the runner only logs a warning when the key
// policy names an unlisted image, so there a clean history says nothing
// about the policy, and the line says so.
func (o *verifyOptions) verifyImageHistory(platform string, prod bool, hist []lockedAt, gap uint64, l *checkLines) {
	const check = "image history"
	clean := true
	for _, h := range hist[1:] {
		_, unpublished := o.imageLabels(h.locked.AllowedImageMeasurements)
		if len(unpublished) == 0 {
			continue
		}
		clean = false
		was := fmt.Sprintf("locked version %d allowed %s, not published. The list in force no longer names it, but an image of it could run with the shares while it was listed", h.version, strings.Join(unpublished, ", "))
		if platform == proofdoc.Nitro {
			l.add(check, statusFail, "%s, and the key policy may still release the key to it", was)
		} else {
			// The same weight as a version the proof does not show, so
			// that leaving a body out never reads better than showing it.
			l.add(check, statusWarn, "%s. On this platform the key rule names no image list, so this is a warning, as a version the proof does not show is", was)
		}
	}
	if gap != 0 {
		clean = false
		hidden := fmt.Sprintf("the proof holds no body of locked version %d, so the images that version and the ones before it allowed are not shown", gap)
		if platform == proofdoc.Nitro {
			l.add(check, statusFail, "%s; the runner held the key policy's images to one of these lists at a start", hidden)
		} else {
			l.add(check, statusWarn, "%s. On this platform the key rule names no image list, so this is a gap in the history only", hidden)
		}
	}
	if !clean {
		return
	}
	span := "version 0, the setup: no update changed the list"
	if v := hist[0].version; v > 0 {
		span = fmt.Sprintf("every image allowed in locked versions 0 to %d is published", v)
	}
	switch {
	case platform != proofdoc.Nitro:
		l.add(check, statusOK, "%s", span)
	case prod:
		l.add(check, statusOK, "%s. The runner holds the images of the key policy to the list in force at each start, so the policy releases the key to listed images only", span)
	default:
		l.add(check, statusInfo, "%s. This is not a prod chain: the runner only logs a warning when the key policy names an image outside the list, so the policy's images are not checked by the runner", span)
	}
}

// verifyPending checks a locked update that waits. It takes effect by
// itself at its time, so its values are held to the same rules as the ones
// in force. The body is the one with the attested pending hash.
func (o *verifyOptions) verifyPending(setup *setuppublic.Setup, st *cloud.SetupState, updates []*setupwire.UpdateBody, prod bool, l *checkLines) {
	p := st.Locked.Pending
	if p.Version == 0 {
		return
	}
	const check = "locked pending"
	head := fmt.Sprintf("pending version %d, in force from %s", p.Version, when(p.EffectiveAt))
	b := findLockedBody(setup, updates, [32]byte(p.Hash), p.Version, p.Version)
	if b == nil {
		// On a prod chain nothing may take effect unseen. Elsewhere it is
		// a warning.
		status := statusWarn
		if prod {
			status = statusFail
		}
		l.add(check, status, "%s: the proof holds no body with its attested hash %s, so the values it brings are not shown", head, fullHex(p.Hash))
		return
	}
	var values checkLines
	o.lockedValues(b.Locked, &values)
	good := true
	for _, c := range values {
		if c.Status == statusFail {
			good = false
			l.add(check, statusFail, "%s: %s: %s", head, c.Check, c.Detail)
		}
	}
	if good {
		l.add(check, statusOK, "%s: its fee recipients, allowed images, withdrawal credentials and unverified signing pass the checks of the group in force; %d of %d approvers after it", head, b.Locked.Approvers.ApprovalsNeeded, len(b.Locked.Approvers.Keys))
	}
}

// verifyLocked checks the locked group in force: its approvers against the
// attested approver_set_hash, and its values.
func (o *verifyOptions) verifyLocked(locked *setupwire.Locked, st *cloud.SetupState, l *checkLines) {
	ap := &locked.Approvers
	if ap.Hash() == [32]byte(st.ApproverSetHash) {
		l.add("approvers", statusOK, "%d of %d approvers (approver_set_hash %s)", ap.ApprovalsNeeded, len(ap.Keys), hex8(st.ApproverSetHash))
	} else {
		l.add("approvers", statusFail, "the attested approver_set_hash %s is not the hash of the locked group's approvers", fullHex(st.ApproverSetHash))
	}
	o.lockedValues(locked, l)
}

// lockedValues checks the values of a locked group, in force or pending:
// fee recipients, allowed images, withdrawal credentials, unverified
// signing.
func (o *verifyOptions) lockedValues(locked *setupwire.Locked, l *checkLines) {

	if fr := locked.AllowedFeeRecipients; len(fr) == 1 && fr[0] == o.feeRecipient {
		l.add("fee recipients", statusOK, "only %s", addrText(o.feeRecipient))
	} else {
		var got []string
		for _, a := range fr {
			got = append(got, addrText(a))
		}
		l.add("fee recipients", statusFail, "allowed_fee_recipients is [%s], want exactly %s", strings.Join(got, " "), addrText(o.feeRecipient))
	}

	listed, unpublished := o.imageLabels(locked.AllowedImageMeasurements)
	switch {
	case len(unpublished) > 0:
		l.add("allowed images", statusFail, "%d of %d allowed_image_measurements are not published: %s", len(unpublished), len(locked.AllowedImageMeasurements), strings.Join(unpublished, ", "))
	case len(listed) == 0:
		l.add("allowed images", statusOK, "allowed_image_measurements is empty")
	default:
		l.add("allowed images", statusOK, "%d, all published: %s", len(listed), strings.Join(listed, "; "))
	}

	var bad []string
	wcs := locked.DepositPolicy.WithdrawalCredentials
	for _, wc := range wcs {
		if (wc[0] != 0x01 && wc[0] != 0x02) || [11]byte(wc[1:12]) != [11]byte{} || cloud.Address(wc[12:]) != o.withdrawal {
			bad = append(bad, "0x"+hex.EncodeToString(wc[:]))
		}
	}
	switch {
	case len(wcs) == 0:
		l.add("withdrawal credentials", statusFail, "deposit_policy.withdrawal_credentials is empty")
	case len(bad) > 0:
		l.add("withdrawal credentials", statusFail, "%s: not a 0x01 or 0x02 credential of %s", strings.Join(bad, " "), addrText(o.withdrawal))
	default:
		l.add("withdrawal credentials", statusOK, "%d, each 0x01 or 0x02 of %s", len(wcs), addrText(o.withdrawal))
	}

	if locked.AllowUnverifiedNonslashableSigning {
		l.add("unverified signing", statusFail, "allow_unverified_nonslashable_signing is true")
	} else {
		l.add("unverified signing", statusOK, "allow_unverified_nonslashable_signing is false")
	}
}

// verifyOrders checks the import orders whose target is this signer's
// setup, and holds the keys they name to the attested key list. An order
// must carry valid signatures of an approver set of the locked group's
// attested history (sets, attestedLocked): the one in force, or one in
// force before a rotation, when the order was signed. The split an order
// names is not read: the key check takes t from the commitments and n from
// the declared layout.
func (o *verifyOptions) verifyOrders(setup *setuppublic.Setup, sets []*setupwire.ApproverSet, gap uint64, st *cloud.SetupState, orders []*importorder.Order, keys []cloud.ValidatorKey, keysOK bool, l *checkLines) {
	var mine []*importorder.Order
	for _, ord := range orders {
		if ord.Body.Target == [32]byte(st.SetupHash) {
			mine = append(mine, ord)
		}
	}
	if len(mine) == 0 {
		if keysOK && len(keys) == 0 {
			l.add("orders", statusInfo, "the signer holds no keys, and the proof has no import order for it")
		} else {
			l.add("orders", statusFail, "no import order for this signer's setup in the proof")
		}
		return
	}
	var bad, badText []string
	nbad := 0
	named := map[cloud.Pubkey]bool{}
	earlier := 0
	for i, ord := range mine {
		b := &ord.Body
		var err error
		switch {
		case b.ClusterID != setup.ClusterID:
			err = errors.New("for another cluster_id")
		case b.ChainHash != setup.Chain.Hash():
			err = errors.New("for another chain")
		default:
			// The set in force first: its error is the one to show.
			err = ord.Verify(sets[0])
			for k := 1; err != nil && k < len(sets); k++ {
				if ord.Verify(sets[k]) == nil {
					err = nil
					earlier++
				}
			}
			if err != nil && gap != 0 {
				err = fmt.Errorf("%w; the proof holds no body of the locked update of version %d, so the approver sets of that version and before are not known", err, gap)
			}
		}
		if err != nil {
			if nbad++; nbad <= maxSameLines {
				bad = append(bad, fmt.Sprintf("order %d: %v", i+1, err))
				badText = append(badText, fmt.Sprintf("order %d: %s", i+1, cutValue(err.Error())))
			}
			continue
		}
		for _, v := range b.Validators {
			named[v.Pubkey] = true
		}
	}
	if nbad > maxSameLines {
		more := fmt.Sprintf("%d more orders fail and are not listed", nbad-maxSameLines)
		bad, badText = append(bad, more), append(badText, more)
	}
	if len(bad) > 0 {
		*l = append(*l, checkLine{Check: "orders", Status: statusFail, Detail: strings.Join(bad, "; "), text: strings.Join(badText, "; ")})
		return
	}
	if earlier > 0 {
		l.add("orders", statusOK, "%d import orders for this setup, each signed by approvers of the locked group; %d of them by an earlier approver set of the attested update chain, in force before a rotation", len(mine), earlier)
	} else {
		l.add("orders", statusOK, "%d import orders for this setup, each signed by the approvers in force", len(mine))
	}
	if !keysOK {
		return
	}
	if setup.SigningMode == setupwire.SigningModeDVShare {
		// A dv_share signer lists each share under the share's own key,
		// an order names the validator: only the numbers compare, which
		// shows nothing about which validators the shares belong to.
		if len(named) == len(keys) {
			l.add("order keys", statusInfo, "dv_share: the orders name %d validators and the signer holds %d share keys. Only the numbers compare; this does not show that the shares belong to those validators", len(named), len(keys))
		} else {
			l.add("order keys", statusFail, "the orders name %d validators, the signer holds %d share keys", len(named), len(keys))
		}
		return
	}
	held := map[cloud.Pubkey]bool{}
	missing := 0
	for _, k := range keys {
		held[k.Pubkey] = true
		if !named[k.Pubkey] {
			missing++
		}
	}
	switch {
	case missing > 0:
		l.add("order keys", statusFail, "%d of the %d keys the signer holds are named by no order of the proof", missing, len(keys))
	case len(named) != len(held):
		l.add("order keys", statusFail, "the orders name %d keys, the signer holds %d (imported_keys %d)", len(named), len(held), st.KeyOrigin.Imported)
	default:
		l.add("order keys", statusOK, "the orders name exactly the %d keys the signer holds", len(held))
	}
}

// print writes the report for a reader. Every line goes through
// reportLine: a value of the proof file, of a token or of a certificate
// stays inside its line and cannot send a control character.
func (r *proofReport) print(w io.Writer) {
	warns := 0
	row := func(c checkLine) {
		reportLine(w, "  %-5s %s: %s", c.Status, c.Check, cmpOr(c.text, c.Detail))
		if c.Status == statusWarn {
			warns++
		}
	}
	reportLine(w, "Attestation proof for challenge %.16s...", r.Challenge)
	for _, c := range r.Checks {
		row(c)
	}
	for _, s := range r.Signers {
		head := cmpOr(s.Platform, "not proven")
		for _, i := range s.ShareIndices {
			head += fmt.Sprintf(", share index %d", i)
		}
		reportLine(w, "%s (%s)", s.Name, head)
		for _, c := range s.Checks {
			row(c)
		}
		// The label follows the signing mode, also for an empty list.
		keys, label := s.UnclassifiedPubkeys, "keys attested loaded, validator or share keys not known without the setup"
		switch s.keyKind {
		case kindThreshold, kindSingle:
			keys, label = s.Pubkeys, "validator keys proven loaded"
		case kindDVShare:
			keys, label = s.SharePubkeys, "share keys attested loaded (dv_share; not validator keys)"
		case kindUnknown:
			label = "keys attested loaded, signing mode not known to this tool"
		}
		reportLine(w, "  %s: %d", label, len(keys))
		for _, pk := range keys {
			reportLine(w, "    %s", pk)
		}
	}
	reportLine(w, "Clusters and keys")
	for _, c := range r.Keys.Clusters {
		var who []string
		for _, s := range c.Signers {
			if s.ShareIndex != 0 {
				who = append(who, fmt.Sprintf("%s at share index %d", s.Signer, s.ShareIndex))
			} else {
				who = append(who, s.Signer)
			}
		}
		reportLine(w, "  %s (%s), cluster_id %s, %s: %s", c.Name, c.Layout, c.ID, plural(c.Keys, "key"), strings.Join(who, ", "))
	}
	listedKeys := len(r.Keys.Proven) + len(r.Keys.Shown) + len(r.Keys.Unproven)
	reportLine(w, "  keys proven held as declared: %d of %d", len(r.Keys.Proven), listedKeys)
	if n := len(r.Keys.Shown); n > 0 {
		reportLine(w, "  keys shown, not proven (dv_share): %d", n)
		for _, k := range r.Keys.Shown {
			reportLine(w, "    %s", k)
		}
	}
	if n := len(r.Keys.Unproven); n > 0 {
		reportLine(w, "  keys missing or failed: %d", n)
		for _, k := range r.Keys.Unproven {
			reportLine(w, "    %s", k)
		}
	}
	if n := len(r.Keys.Unlisted); n > 0 {
		reportLine(w, "  keys held, not in the key list: %d", n)
	}
	reportLine(w, "Limits")
	for _, l := range r.Limits {
		reportLine(w, "  - %s", l)
	}
	switch {
	case !r.OK:
		reportLine(w, "RESULT: FAIL (%d checks failed)", r.failed())
	case len(r.Keys.Shown) > 0 || len(r.Keys.Unproven) > 0:
		// Passed with keys that are not proven: the counts go in the
		// verdict, so it cannot be read as "every key proven".
		reportLine(w, "RESULT: OK (%s): %d of %d keys proven, %d shown but not proven, %d missing or failed", plural(warns, "warning"),
			len(r.Keys.Proven), listedKeys, len(r.Keys.Shown), len(r.Keys.Unproven))
	case warns > 0:
		reportLine(w, "RESULT: OK (%s)", plural(warns, "warning"))
	default:
		reportLine(w, "RESULT: OK")
	}
}

// releaseAPI is GitHub's API. Tests replace it.
var releaseAPI = "https://api.github.com"

var releaseTag = regexp.MustCompile(`^v[0-9][0-9A-Za-z.+-]{0,63}$`)

// releaseImages reads the published measurements of chain from the notes
// of the release tag on GitHub.
func releaseImages(ctx context.Context, tag, chain string) ([]proofdoc.Image, error) {
	if !releaseTag.MatchString(tag) {
		return nil, fmt.Errorf("-release %q: want a tag like v0.1.0", tag)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, releaseAPI+"/repos/lidofinance/tee-signer/releases/tags/"+tag, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "signer-admin")
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return nil, fmt.Errorf("release %s: %w", tag, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("release %s: GitHub answered %s", tag, resp.Status)
	}
	var rel struct {
		Body string `json:"body"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&rel); err != nil {
		return nil, fmt.Errorf("release %s: %w", tag, err)
	}
	return proofdoc.ParsePublished(rel.Body, chain, tag)
}

// proofTestFlags, set in a test build only, registers the flags of
// proof-verify that the released program does not have and returns whether
// the dev platform's document is accepted.
var proofTestFlags func(fs *flag.FlagSet) *bool

// stringsFlag collects a repeated flag.
type stringsFlag []string

func (f *stringsFlag) String() string     { return strings.Join(*f, ",") }
func (f *stringsFlag) Set(s string) error { *f = append(*f, s); return nil }

// keySets gives the key set of a token issuer: a pinned file of -jwks
// (ISSUER=FILE), else the issuer's own, fetched once.
func keySets(pinned []string) (func(context.Context, string) (*attest.KeySet, error), error) {
	sets := map[string]*attest.KeySet{}
	for _, p := range pinned {
		issuer, file, ok := strings.Cut(p, "=")
		if !ok || !strings.HasPrefix(issuer, "https://") {
			return nil, fmt.Errorf("-jwks %q: want ISSUER=FILE, for example https://confidentialcomputing.googleapis.com=keys.json", p)
		}
		b, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		ks, err := attest.ParseJWKS(b)
		if err != nil {
			return nil, fmt.Errorf("-jwks %s: %w", file, err)
		}
		sets[strings.TrimSuffix(issuer, "/")] = ks
	}
	var mu sync.Mutex
	client := &http.Client{Timeout: 15 * time.Second}
	return func(ctx context.Context, issuer string) (*attest.KeySet, error) {
		mu.Lock()
		defer mu.Unlock()
		if ks := sets[issuer]; ks != nil {
			return ks, nil
		}
		ks, err := attest.DiscoverJWKS(ctx, client, issuer)
		if err != nil {
			return nil, err
		}
		sets[issuer] = ks
		return ks, nil
	}, nil
}

func cmdProofVerify(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("proof-verify", flag.ContinueOnError)
	challengePath := fs.String("challenge", "", "your challenge file, the one you sent")
	proofPath := fs.String("proof", "", "the proof file you got back")
	var releases stringsFlag
	fs.Var(&releases, "release", "release tag: read the published measurements from its notes on GitHub; repeat it for more releases, the list is the union")
	measurements := fs.String("measurements", "", "file of allowed_image_measurements lines: published measurements, offline; adds to those of -release")
	chain := fs.String("chain", "mainnet", "the chain the signers must be for, and whose images of the release count")
	feeRecipient := fs.String("fee-recipient", lidoELRewardsVault, "the one fee recipient the signers may allow (default: Lido's mainnet EL rewards vault)")
	withdrawal := fs.String("withdrawal-address", lidoWithdrawalVault, "the address of every withdrawal credential (default: Lido's mainnet withdrawal vault)")
	nowText := fs.String("now", "", "check as if at this RFC 3339 time (tests)")
	asJSON := fs.Bool("json", false, "print the report as JSON")
	keysPath := fs.String("keys", "", "file of the operator's validator public keys, as you know them (the staking module): one 0x key per line. A key that only a dv_share signer shows is reported as shown, not proven")
	layoutPath := fs.String("layout", "", "file of the clusters the operator declared to you, one per line: 3-of-4, single or dv_share 5-of-7. A dv_share line is matched by the operator's own commitments, so its shape is not proven")
	allowUnproven := fs.Bool("allow-unproven", false, "a key of -keys that the proof does not show held as declared is a warning, not a failure (during a migration)")
	// The dev platform's unsigned document is accepted in a test build
	// only: the flag for it is not part of this program.
	allowDev := new(bool)
	if proofTestFlags != nil {
		allowDev = proofTestFlags(fs)
	}
	gcpAudience := fs.String("gcp-audience", "", "audience of a GCP signer's token (default "+proofdoc.DefaultGCPAudience+")")
	var maaHosts, hwModels, jwks stringsFlag
	fs.Var(&maaHosts, "maa-host", "accept this MAA provider besides Microsoft's shared ones; a signer whose token comes from it gets a WARN line; repeat it")
	fs.Var(&hwModels, "gcp-hwmodel", "accepted hwmodel of a GCP signer (default GCP_INTEL_TDX); repeat it")
	fs.Var(&jwks, "jwks", "ISSUER=FILE: use this key set (JWKS file) for the tokens of ISSUER and fetch nothing; repeat it")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *challengePath == "" || *proofPath == "" {
		return errors.New("-challenge and -proof are required")
	}
	if len(releases) == 0 && *measurements == "" {
		return errors.New("-release or -measurements is required: the published image measurements")
	}
	if *keysPath == "" || *layoutPath == "" {
		return errors.New("-keys and -layout are required: the operator's validator keys as you know them, and the clusters it declared")
	}
	if _, ok := setupwire.ChainRowByName(*chain); !ok {
		return fmt.Errorf("-chain %q: not a chain this tool knows", *chain)
	}
	o := &verifyOptions{chain: *chain, now: now(), allowUnproven: *allowUnproven}
	kb, err := os.ReadFile(*keysPath)
	if err != nil {
		return err
	}
	if o.keys, err = parseProofKeys(string(kb)); err != nil {
		return fmt.Errorf("%s: %w", *keysPath, err)
	}
	lb, err := os.ReadFile(*layoutPath)
	if err != nil {
		return err
	}
	if o.layout, err = parseProofLayout(string(lb)); err != nil {
		return fmt.Errorf("%s: %w", *layoutPath, err)
	}
	if err := o.feeRecipient.UnmarshalText([]byte(*feeRecipient)); err != nil {
		return errors.New("-fee-recipient: want 0x and 40 hex digits")
	}
	if err := o.withdrawal.UnmarshalText([]byte(*withdrawal)); err != nil {
		return errors.New("-withdrawal-address: want 0x and 40 hex digits")
	}
	if *nowText != "" {
		t, err := time.Parse(time.RFC3339, *nowText)
		if err != nil {
			return fmt.Errorf("-now: %w", err)
		}
		o.now = t
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	for _, tag := range releases {
		im, err := releaseImages(ctx, tag, *chain)
		if err != nil {
			return err
		}
		o.published = append(o.published, im...)
	}
	if *measurements != "" {
		b, err := os.ReadFile(*measurements)
		if err != nil {
			return err
		}
		im, err := proofdoc.ParsePublished(string(b), *chain, *measurements)
		if err != nil {
			return err
		}
		o.published = append(o.published, im...)
	}
	keys, err := keySets(jwks)
	if err != nil {
		return err
	}
	o.docs = proofdoc.Options{Keys: keys, MAAHosts: maaHosts, GCPAudience: *gcpAudience, GCPHWModels: hwModels, AllowDev: *allowDev}

	var ch challengeFile
	if err := readProofJSON(*challengePath, &ch); err != nil {
		return err
	}
	if _, err := ch.nonceBytes(); err != nil {
		return fmt.Errorf("%s: %w", *challengePath, err)
	}
	var p proofFile
	if err := readProofJSON(*proofPath, &p); err != nil {
		return err
	}
	r := verifyProof(ctx, &ch, &p, o)
	if *asJSON {
		if err := r.printJSON(out); err != nil {
			return err
		}
	} else {
		r.print(out)
	}
	if !r.OK {
		// main prints the result to stderr as well (printError).
		return &proofFailed{checks: r.failed()}
	}
	return nil
}
