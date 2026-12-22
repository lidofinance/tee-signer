package main

// The key check of proof-verify. The verifier brings two facts of its own:
// the operator's validator keys (-keys) and the cluster layout the operator
// declared (-layout). The proof must show every key held as declared. What
// counts in the proof is attested or checked by arithmetic:
//
//   - which signer holds which key with which share key: the key list of a
//     signer that passed, bound by its ATTEST document;
//   - which cluster a signer belongs to: the cluster_id of the setup its
//     attested setup_hash names;
//   - a key's threshold t: the number of its Feldman commitments, and each
//     shown share key must be the value of those commitments at a share
//     index. Commitments are not attested; they cannot lie, because the
//     share keys are: no polynomial of another degree with a non-zero top
//     coefficient passes through the validator key and n attested share keys;
//   - n: the declared layout, never the proof. The orders of the proof
//     name a split too, but the operator's approvers sign them, so an
//     order is no evidence of n.

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/lidofinance/tee-signer/governance/setupwire"
	"github.com/lidofinance/tee-signer/signer-core/threshold"
	cloud "github.com/lidofinance/tee-signer/signer-protocol"
)

// The kinds of a declared cluster.
const (
	kindThreshold = "threshold"
	kindSingle    = "single"
	kindDVShare   = "dv_share"
	// kindUnknown is the kind of a signer whose setup names a signing mode
	// this tool does not know. No layout line has it (parseProofLayout),
	// so such a signer matches nothing.
	kindUnknown = "unknown"
)

// layoutEntry is one declared cluster: a t-of-n split among n signers of
// the operator, one single-mode signer (1 of 1), or dv_share signers that
// hold one share each of t-of-n validators shared with other operators.
type layoutEntry struct {
	kind string
	t, n int
}

func (e layoutEntry) String() string {
	switch e.kind {
	case kindSingle:
		return "single"
	case kindDVShare:
		return fmt.Sprintf("dv_share %d-of-%d", e.t, e.n)
	}
	return fmt.Sprintf("%d-of-%d", e.t, e.n)
}

// parseProofLayout reads a layout file: one declared cluster per line,
//
//	3-of-4            (or: cluster 3-of-4, 3 of 4)
//	single
//	dv_share 5-of-7
//
// # starts a comment. No cluster IDs: the proof says which signers form a
// cluster, the layout says how many clusters of which shape there are.
func parseProofLayout(text string) ([]layoutEntry, error) {
	var out []layoutEntry
	for n, line := range strings.Split(text, "\n") {
		line, _, _ = strings.Cut(line, "#")
		f := strings.Fields(strings.ToLower(line))
		if len(f) == 0 {
			continue
		}
		bad := func(why string) error {
			return fmt.Errorf("layout, line %d: %s; want a line like 3-of-4, single or dv_share 5-of-7", n+1, why)
		}
		e := layoutEntry{kind: kindThreshold}
		switch f[0] {
		case "cluster":
			f = f[1:]
		case kindSingle:
			if len(f) != 1 {
				return nil, bad("single stands alone")
			}
			out = append(out, layoutEntry{kindSingle, 1, 1})
			continue
		case kindDVShare:
			e.kind, f = kindDVShare, f[1:]
		}
		var t, nn string
		switch {
		case len(f) == 1:
			var ok bool
			if t, nn, ok = strings.Cut(f[0], "-of-"); !ok {
				return nil, bad(fmt.Sprintf("%q is not a split", f[0]))
			}
		case len(f) == 3 && f[1] == "of":
			t, nn = f[0], f[2]
		default:
			return nil, bad("no split")
		}
		var err1, err2 error
		e.t, err1 = strconv.Atoi(t)
		e.n, err2 = strconv.Atoi(nn)
		switch {
		case err1 != nil || err2 != nil:
			return nil, bad("t and n are numbers")
		case e.n > 255 || e.t < 1 || e.t > e.n || 2*e.t <= e.n:
			return nil, bad(fmt.Sprintf("%d of %d is no split with more than half and at most all of up to 255", e.t, e.n))
		case e.n == 1:
			return nil, bad("a signer that holds whole keys is declared as single")
		}
		out = append(out, e)
	}
	if len(out) == 0 {
		return nil, errors.New("layout: no cluster declared")
	}
	return out, nil
}

// parseProofKeys reads a key file: one validator public key per line, 96
// hex digits with or without 0x. # starts a comment. A key given twice is
// an error.
func parseProofKeys(text string) ([]cloud.Pubkey, error) {
	var out []cloud.Pubkey
	seen := map[cloud.Pubkey]bool{}
	for n, line := range strings.Split(text, "\n") {
		line, _, _ = strings.Cut(line, "#")
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		var pk cloud.Pubkey
		if len(f) != 1 || pk.UnmarshalText([]byte("0x"+strings.ToLower(strings.TrimPrefix(f[0], "0x")))) != nil {
			return nil, fmt.Errorf("keys, line %d: want one validator public key, 0x and 96 hex digits", n+1)
		}
		if seen[pk] {
			return nil, fmt.Errorf("keys, line %d: %s is listed twice", n+1, pk)
		}
		seen[pk] = true
		out = append(out, pk)
	}
	if len(out) == 0 {
		return nil, errors.New("keys: no validator key in the file")
	}
	return out, nil
}

// provenSigner is a signer of the proof that passed every check of its
// own: place n in the file, the cluster and signing mode of its setup, and
// its attested key list.
type provenSigner struct {
	n       int
	cluster [32]byte
	mode    setupwire.SigningMode
	keys    []cloud.ValidatorKey
}

// keyFacts is what the key check holds the signers to.
type keyFacts struct {
	// keys are the verifier's validator keys, layout its declared clusters.
	keys   []cloud.Pubkey
	layout []layoutEntry
	// commitments are the Feldman commitments the proof gives per
	// validator key; commitment 0 is the key.
	commitments map[cloud.Pubkey][]cloud.Pubkey
	// thresholdRule, if set, is the chain's rule for a declared t of n
	// (setupwire.CheckThreshold: 2t - n >= 2 on a prod chain).
	thresholdRule func(t, n int) error
	// allowUnproven turns a listed key no cluster proves into a warning.
	allowUnproven bool
}

type clusterSigner struct {
	Signer     string `json:"signer"`
	ShareIndex int    `json:"share_index"`
}

// clusterReport is one cluster the proof shows: signers with one
// cluster_id. Layout is the declared entry it was matched to.
type clusterReport struct {
	Name    string          `json:"cluster"`
	ID      string          `json:"cluster_id"`
	Layout  string          `json:"layout"`
	Signers []clusterSigner `json:"signers"`
	Keys    int             `json:"keys"`
}

// keysResult is the outcome of the key check. Proven are the listed keys
// held as declared in a threshold or single cluster. Shown are the listed
// keys that only a dv_share cluster shows: not proven, because the
// operator's commitments are all that ties a dv_share signer's share key to
// a validator. Unproven are the other listed keys: in no cluster, or in
// one that fails. Unlisted are the keys the signers hold that are not listed.
type keysResult struct {
	Clusters []clusterReport `json:"clusters"`
	Proven   []string        `json:"proven"`
	Unproven []string        `json:"unproven"`
	// Shown are the listed keys that only a dv_share cluster shows.
	Shown    []string `json:"shown_not_proven"`
	Unlisted []string `json:"unlisted"`
	// indices are the share indices each signer shows, by its place.
	indices map[int][]int
}

// identityPoint is the compressed encoding of the G1 point at infinity.
var identityPoint = cloud.Pubkey{0xc0}

// tally groups failures that differ only in the key, so a report on ten
// thousand keys stays readable. A key counts once per failure, also when
// several signers hold a share of it.
type tally struct {
	order []string
	keys  map[string]map[cloud.Pubkey]struct{}
	first map[string]cloud.Pubkey
}

func (a *tally) add(what string, key cloud.Pubkey) {
	if a.keys == nil {
		a.keys, a.first = map[string]map[cloud.Pubkey]struct{}{}, map[string]cloud.Pubkey{}
	}
	if a.keys[what] == nil {
		a.keys[what] = map[cloud.Pubkey]struct{}{}
		a.order, a.first[what] = append(a.order, what), key
	}
	a.keys[what][key] = struct{}{}
}

func (a *tally) flush(check string, l *checkLines) {
	for _, what := range a.order {
		l.add(check, statusFail, "%s: %s, first %s", what, plural(len(a.keys[what]), "key"), a.first[what])
	}
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

func signerNames(signers []int) string {
	var out []string
	for _, n := range signers {
		out = append(out, fmt.Sprintf("signer %d", n))
	}
	return strings.Join(out, " and ")
}

// provenCluster is the signers of one cluster_id and what they show.
type provenCluster struct {
	name    string
	id      [32]byte
	kind    string
	mixed   bool
	signers []int
	// holders[key][index] are the signers that show the key's share of
	// that index; keys keeps the keys in the order first seen.
	holders map[cloud.Pubkey]map[int][]int
	keys    []cloud.Pubkey
	// unknown: a signer of it has a signing mode this tool does not know.
	unknown bool
	// entries counts the keys its signers list, readable or not.
	entries int
	// ts are the thresholds of its keys (the commitment counts).
	ts    []int
	entry *layoutEntry
	// complete are the keys shown as the layout asks.
	complete map[cloud.Pubkey]bool
	// lists are the validator keys the signers of a threshold or single
	// cluster list, whether their shares could be read or not. That list
	// is attested. A dv_share signer lists share keys, so it has none.
	lists map[cloud.Pubkey]bool
}

func (c *provenCluster) label() string {
	if c.entry != nil {
		return fmt.Sprintf("%s (%s)", c.name, c.entry)
	}
	return c.name
}

// kindOf is the kind of a signer with signing mode m. A mode outside the
// three is its own kind, never threshold: the public setup form refuses
// such a mode (setuppublic), and this does not rely on that.
func kindOf(m setupwire.SigningMode) string {
	switch m {
	case setupwire.SigningModeThreshold:
		return kindThreshold
	case setupwire.SigningModeSingle:
		return kindSingle
	case setupwire.SigningModeDVShare:
		return kindDVShare
	}
	return kindUnknown
}

// checkProofKeys holds the signers that passed to the verifier's keys and
// layout, and writes its lines to l.
//
// For each cluster of the proof it finds, per key, the share index of each
// signer: the index at which the key's commitments give the signer's
// attested share key. It matches the clusters to the declared layout by
// kind and threshold, and a threshold or single cluster must then show
// every share index 1 to n of its declared entry, each by exactly one
// signer, for every key. A listed key is proven when exactly one cluster
// holds it and shows it so.
//
// A dv_share signer holds one share of a validator whose other shares are
// with other operators. Its cluster must match a declared dv_share entry
// and each key's share must be a value of the key's commitments at an
// index within n, shown by one signer; the other indices cannot be asked
// for and are not. Such a key is shown, never proven: a dv_share runner
// lists a share under the share's own key, so the attestation covers that
// key and not the validator's. One point fixes no polynomial, so the
// commitments alone tie the share to a validator and give t, and the
// operator writes them: from a validator key, any share key and a random
// point it can make commitments that fit. The same holds for the match of
// a dv_share cluster to its layout entry.
func checkProofKeys(signers []provenSigner, f *keyFacts, l *checkLines) *keysResult {
	res := &keysResult{Clusters: []clusterReport{}, Proven: []string{}, Shown: []string{}, Unproven: []string{}, Unlisted: []string{}, indices: map[int][]int{}}
	maxN := 1
	for _, e := range f.layout {
		maxN = max(maxN, e.n)
	}
	clusters, fails := placeShares(signers, f.commitments, maxN, res.indices)

	// The layout: each declared split passes the chain's rule, and each
	// cluster of the proof takes one declared entry of its kind and
	// threshold. Among equals, the cluster with more signers takes the
	// entry with the larger n.
	for _, e := range f.layout {
		if e.kind == kindSingle || f.thresholdRule == nil {
			continue
		}
		if err := f.thresholdRule(e.t, e.n); err != nil {
			l.add("layout", statusFail, "declared %s: %v", e, err)
		}
	}
	free := make([]*layoutEntry, len(f.layout))
	for i := range f.layout {
		free[i] = &f.layout[i]
	}
	slices.SortStableFunc(free, func(a, b *layoutEntry) int { return b.n - a.n })
	bySize := slices.Clone(clusters)
	slices.SortStableFunc(bySize, func(a, b *provenCluster) int { return len(b.signers) - len(a.signers) })
	for _, c := range bySize {
		slices.Sort(c.ts)
		what := fmt.Sprintf("%s (%s, %s)", c.name, c.kind, plural(len(c.signers), "signer"))
		switch {
		case c.unknown:
			l.add("layout", statusFail, "%s: a signer's setup names a signing_mode this tool does not know, so its keys count for nothing and it matches no declared cluster", what)
			continue
		case c.mixed:
			l.add("layout", statusFail, "%s: its signers' setups name more than one signing_mode", what)
			continue
		case c.entries == 0:
			l.add("layout", statusInfo, "%s: its signers hold no keys, so it stands for no declared cluster", what)
			continue
		case len(c.ts) == 0:
			l.add("layout", statusFail, "%s: no key of it could be read, so its threshold is not known", what)
			continue
		case len(c.ts) > 1:
			var ts []string
			for _, t := range c.ts {
				ts = append(ts, fmt.Sprintf("%d of n", t))
			}
			l.add("layout", statusFail, "%s holds keys of more than one threshold: %s", what, strings.Join(ts, ", "))
			continue
		case c.kind == kindSingle && c.ts[0] != 1:
			l.add("layout", statusFail, "%s: a single-mode signer holds whole keys, but a key here is a share of a %d of n split", what, c.ts[0])
			continue
		}
		i := slices.IndexFunc(free, func(e *layoutEntry) bool { return e.kind == c.kind && e.t == c.ts[0] })
		if i < 0 {
			var declared []string
			for _, e := range f.layout {
				declared = append(declared, e.String())
			}
			l.add("layout", statusFail, "%s with threshold %d: no declared cluster is left for it (declared: %s)", what, c.ts[0], strings.Join(declared, ", "))
			continue
		}
		c.entry = free[i]
		free = slices.Delete(free, i, i+1)
	}
	for _, e := range free {
		l.add("layout", statusFail, "declared %s: no cluster of the proof matches it", e)
	}

	// Per matched cluster and key: the share indices shown.
	for _, c := range clusters {
		if c.entry == nil {
			continue
		}
		n := c.entry.n
		for _, key := range c.keys {
			ok := true
			var shown []int
			for index := range c.holders[key] {
				shown = append(shown, index)
			}
			slices.Sort(shown)
			for _, index := range shown {
				switch who := c.holders[key][index]; {
				case index > n:
					ok = false
					fails.add(fmt.Sprintf("%s: share index %d is not within 1 to %d", c.label(), index, n), key)
				case len(who) > 1:
					ok = false
					fails.add(fmt.Sprintf("%s: share index %d is shown by %s", c.label(), index, signerNames(who)), key)
				}
			}
			for index := 1; c.kind != kindDVShare && index <= n; index++ {
				if len(c.holders[key][index]) == 0 {
					ok = false
					fails.add(fmt.Sprintf("%s: share index %d is shown by no signer that passed", c.label(), index), key)
				}
			}
			c.complete[key] = ok
		}
		if c.kind == kindDVShare {
			l.add("layout", statusInfo, "%s: matched by the threshold of the commitments in the proof, which the operator writes, so its shape is not proven. Each of its signers shows one share per key; the other shares are with other operators, and the proof cannot ask for them", c.label())
		} else {
			l.add("layout", statusOK, "%s: %s, threshold %d from the keys' commitments, n = %d as declared", c.label(), plural(len(c.signers), "signer"), c.entry.t, n)
		}
	}
	fails.flush("keys", l)

	// The verifier's keys. A threshold or single signer lists the validator
	// key itself, under its attestation, so such clusters alone decide a
	// key they list: proven, or failed. A dv_share cluster only shows a
	// key: its signer attests a share key, and the commitments that tie
	// the share key to the validator are the operator's. So a key that
	// only dv_share clusters show is counted apart, and a dv_share claim
	// on a key of a threshold or single cluster changes nothing.
	listed := map[cloud.Pubkey]bool{}
	also := map[string]int{}
	for _, key := range f.keys {
		listed[key] = true
		var held, complete, shown []string
		for _, c := range clusters {
			// lists first: a threshold or single signer lists the key,
			// whatever kind the cluster got from its first signer.
			switch {
			case c.lists[key]:
				held = append(held, c.name)
				if c.complete[key] {
					complete = append(complete, c.name)
				}
			case c.kind == kindDVShare:
				if c.complete[key] {
					shown = append(shown, c.name)
				}
			}
		}
		switch {
		case len(held) > 1:
			l.add("keys", statusFail, "key %s is held in %s: one key must be in one cluster", key, strings.Join(held, " and "))
			res.Unproven = append(res.Unproven, key.String())
		case len(held) == 1 && len(complete) == 1:
			res.Proven = append(res.Proven, key.String())
			for _, name := range shown {
				also[name]++
			}
		case len(held) == 1:
			res.Unproven = append(res.Unproven, key.String())
		case len(shown) > 0:
			res.Shown = append(res.Shown, key.String())
		default:
			res.Unproven = append(res.Unproven, key.String())
		}
	}
	for _, c := range clusters {
		if n := also[c.name]; n > 0 {
			l.add("keys", statusInfo, "%s proven by another cluster %s also shown by dv_share %s; that adds nothing and takes nothing away", plural(n, "key"), map[bool]string{true: "is", false: "are"}[n == 1], c.name)
		}
		for _, key := range c.keys {
			if !listed[key] && !slices.Contains(res.Unlisted, key.String()) {
				res.Unlisted = append(res.Unlisted, key.String())
			}
		}
	}
	const show = 20
	some := func(keys []string) string {
		if len(keys) > show {
			return strings.Join(keys[:show], " ") + fmt.Sprintf(" and %d more", len(keys)-show)
		}
		return strings.Join(keys, " ")
	}
	total := len(f.keys)
	switch {
	case len(res.Unproven) == 0 && len(res.Shown) == 0:
		l.add("keys", statusOK, "all %s of the key list are held as declared: each in one cluster, every share index shown by one signer", plural(total, "key"))
	case len(res.Shown) > 0 && len(res.Proven) > 0:
		// Never "all": some keys are only shown.
		l.add("keys", statusOK, "%d of the %d keys of the key list are proven held as declared: each in one cluster, every share index shown by one signer", len(res.Proven), total)
	}
	if n := len(res.Shown); n > 0 {
		l.add("keys", statusWarn, "%d of the %d keys of the key list are shown, not proven: only a dv_share cluster shows them, and the link from its share key to the validator, like the threshold, comes from commitments the operator writes: %s", n, total, some(res.Shown))
	}
	switch {
	case len(res.Unproven) == 0:
	case f.allowUnproven:
		l.add("keys", statusWarn, "%d of the %d keys of the key list are not proven (accepted by -allow-unproven): %s", len(res.Unproven), total, some(res.Unproven))
	default:
		l.add("keys", statusFail, "%d of the %d keys of the key list are not proven: %s", len(res.Unproven), total, some(res.Unproven))
	}
	if n := len(res.Unlisted); n > 0 {
		l.add("keys", statusInfo, "%s held by the signers, not in the key list: %s", plural(n, "key"), some(res.Unlisted))
	}

	for _, c := range clusters {
		r := clusterReport{Name: c.name, ID: fmt.Sprintf("%x", c.id[:4]), Layout: "not declared", Keys: len(c.keys), Signers: []clusterSigner{}}
		if c.entry != nil {
			r.Layout = c.entry.String()
		}
		for _, n := range c.signers {
			s := clusterSigner{Signer: fmt.Sprintf("signer %d", n)}
			if ix := res.indices[n]; len(ix) == 1 {
				s.ShareIndex = ix[0]
			}
			r.Signers = append(r.Signers, s)
		}
		res.Clusters = append(res.Clusters, r)
	}
	return res
}

// placeShares is the first step of the key check: it groups the signers
// into clusters by cluster_id and finds, for each key a signer lists, the
// share index at which the key's commitments give the signer's attested
// share key, among the indices 1 to maxN. It needs nothing of the
// verifier's but maxN, so attest-proof runs it on its own proof before it
// writes it. fails are the keys it could not place: no commitments,
// commitments that are refused, a share key that is no value of them.
// indices gets the share indices of each signer, by its place.
func placeShares(signers []provenSigner, commitments map[cloud.Pubkey][]cloud.Pubkey, maxN int, indices map[int][]int) ([]*provenCluster, *tally) {
	fails := &tally{}

	// The commitments of a key, checked once: commitment 0 is the key,
	// the top coefficient is not zero, every point is on the curve.
	type checked struct {
		c   []cloud.Pubkey
		at  []cloud.Pubkey // at[i-1]: the value at index i
		err string
	}
	cache := map[cloud.Pubkey]*checked{}
	commitmentsOf := func(k cloud.Pubkey) *checked {
		if c := cache[k]; c != nil {
			return c
		}
		c := &checked{c: commitments[k]}
		cache[k] = c
		switch {
		case len(c.c) == 0:
			return c
		case c.c[0] != k:
			c.err = "commitment 0 is not the validator key"
		case len(c.c) > 1 && c.c[len(c.c)-1] == identityPoint:
			c.err = "the last commitment is the identity, a zero coefficient that only raises the threshold on paper"
		}
		for i := 1; c.err == "" && i <= maxN; i++ {
			v, err := threshold.FeldmanEval(c.c, uint64(i))
			if err != nil {
				c.err = "a commitment is not a point of the curve"
				break
			}
			c.at = append(c.at, v)
		}
		return c
	}
	// For dv_share signers, which list a share under the share's own key:
	// the validator and index of each share key the commitments give.
	type owner struct {
		key   cloud.Pubkey
		index int
	}
	// A share key can fit the commitments of more than one validator (the
	// operator writes them); then it stands for none.
	var owners map[cloud.Pubkey][]owner
	shareOwners := func() map[cloud.Pubkey][]owner {
		if owners != nil {
			return owners
		}
		owners = map[cloud.Pubkey][]owner{}
		for k := range commitments {
			if c := commitmentsOf(k); c.err == "" {
				for i, v := range c.at {
					owners[v] = append(owners[v], owner{k, i + 1})
				}
			}
		}
		return owners
	}

	var clusters []*provenCluster
	byID := map[[32]byte]*provenCluster{}
	for _, s := range signers {
		c := byID[s.cluster]
		if c == nil {
			c = &provenCluster{name: fmt.Sprintf("cluster %d", len(clusters)+1), id: s.cluster, kind: kindOf(s.mode),
				holders: map[cloud.Pubkey]map[int][]int{}, complete: map[cloud.Pubkey]bool{}, lists: map[cloud.Pubkey]bool{}}
			clusters, byID[s.cluster] = append(clusters, c), c
		}
		c.mixed = c.mixed || c.kind != kindOf(s.mode)
		c.signers = append(c.signers, s.n)
		if kindOf(s.mode) == kindUnknown {
			// What its key list holds is not known, so its keys are
			// neither listed nor shown, and the cluster matches no
			// layout line.
			c.unknown = true
			continue
		}
		c.entries += len(s.keys)
		for _, vk := range s.keys {
			key, index, t := vk.Pubkey, 0, 0
			who := fmt.Sprintf("signer %d", s.n)
			cm := commitmentsOf(key)
			// By the signer's own mode, not the cluster's kind, which
			// its first signer set: in a cluster of mixed modes (a
			// layout failure) a threshold signer still lists validator
			// keys, and a dv_share signer share keys.
			dvSigner := kindOf(s.mode) == kindDVShare
			if !dvSigner {
				c.lists[key] = true
			}
			switch {
			case len(cm.c) == 0 && dvSigner:
				os := shareOwners()[vk.SharePubkey]
				if len(os) > 1 {
					fails.add(c.name+": "+who+" holds a share key that fits the commitments of more than one validator in the proof, so it shows none of them", vk.SharePubkey)
					continue
				}
				if len(os) == 0 {
					fails.add(c.name+": "+who+" holds a share key that no commitments of the proof explain (no commitments for its validator, or not a value of them within the declared n)", vk.SharePubkey)
					continue
				}
				key, index, t = os[0].key, os[0].index, len(commitments[os[0].key])
			case len(cm.c) == 0 && vk.SharePubkey == key:
				// A whole key: the split 1 of 1, whose one commitment is the key.
				index, t = 1, 1
			case len(cm.c) == 0:
				fails.add(c.name+": no commitments in the proof for a key "+who+" holds a share of, so its threshold and share index cannot be checked", key)
				continue
			case cm.err != "":
				fails.add(c.name+": the commitments of a key are refused: "+cm.err, key)
				continue
			default:
				t = len(cm.c)
				index = slices.Index(cm.at, vk.SharePubkey) + 1
				if index == 0 {
					fails.add(fmt.Sprintf("%s: the share key of %s is not the value of its commitments at any share index 1 to %d", c.name, who, maxN), key)
					continue
				}
			}
			if c.holders[key] == nil {
				c.holders[key] = map[int][]int{}
				c.keys = append(c.keys, key)
			}
			if !slices.Contains(c.holders[key][index], s.n) {
				c.holders[key][index] = append(c.holders[key][index], s.n)
			}
			if !slices.Contains(c.ts, t) {
				c.ts = append(c.ts, t)
			}
			if !slices.Contains(indices[s.n], index) {
				indices[s.n] = append(indices[s.n], index)
			}
		}
	}
	return clusters, fails
}
