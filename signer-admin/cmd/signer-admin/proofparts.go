package main

// What attest-proof adds to the signers' answers: setups, import orders,
// locked update bodies and commitments. The folders it reads can hold the
// files of the operator's other clusters, so only what belongs to the
// signers of cluster.json goes into the proof:
//
//   - the setup of each signer, from cluster.json;
//   - an order whose target is such a setup, that names only keys the
//     signer holds;
//   - the bodies of the locked updates on a signer's attested chain, from
//     the version in force back to the setup, and of the one that waits;
//   - the commitments of keys a signer holds.
//
// Every file left out is named with the reason, by its name only. Before
// the proof is written, checkOwnProof runs the verifier's own checks on
// it, as far as they need nothing of the verifier's: a proof that must
// fail is not written, and the message names the signer and the part.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/lidofinance/tee-signer/attestation-verify/proofdoc"
	"github.com/lidofinance/tee-signer/governance/importorder"
	"github.com/lidofinance/tee-signer/governance/setuppublic"
	"github.com/lidofinance/tee-signer/governance/setupwire"
	"github.com/lidofinance/tee-signer/signer-core/threshold"
	cloud "github.com/lidofinance/tee-signer/signer-protocol"
)

// provedSigner is a member with what its attested answers say.
type provedSigner struct {
	m        *member
	platform string
	state    cloud.SetupState
	keys     []cloud.ValidatorKey
}

// eachFile calls f with the name and content of each regular file of dir,
// in name order. suffix, if not empty, picks the entries by their
// extension; the others are not mentioned. Of the picked entries a folder
// is passed over, and every other one that is not read is named: a
// symbolic link or another entry that is no regular file, and a file
// larger than maxSize.
func eachFile(out io.Writer, dir, suffix string, maxSize int, f func(name string, raw []byte)) error {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if e.IsDir() || (suffix != "" && filepath.Ext(e.Name()) != suffix) {
			continue
		}
		fi, err := e.Info()
		switch {
		case err != nil:
			fprintf(out, "%s: skipped, cannot be read\n", e.Name())
			continue
		case !fi.Mode().IsRegular():
			fprintf(out, "%s: skipped, not a regular file (a symbolic link is not followed)\n", e.Name())
			continue
		case fi.Size() > int64(maxSize):
			fprintf(out, "%s: skipped, larger than such a file can be\n", e.Name())
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return err
		}
		f(e.Name(), raw)
	}
	return nil
}

// memberSetups returns the public form of each member's setup, in member
// order, with its bytes: the setups cluster.json names, which every
// command checks the signers against.
func memberSetups(c *cluster) (pubs []*setuppublic.Setup, raws [][]byte, err error) {
	for _, m := range c.members {
		pub, err := setuppublic.Of(m.setup)
		if err != nil {
			return nil, nil, fmt.Errorf("signer %s: %w", m.name, err)
		}
		raw, err := pub.Encode()
		if err != nil {
			return nil, nil, fmt.Errorf("signer %s: %w", m.name, err)
		}
		pubs = append(pubs, pub)
		if !slices.ContainsFunc(raws, func(x []byte) bool { return bytes.Equal(x, raw) }) {
			raws = append(raws, raw)
		}
	}
	return pubs, raws, nil
}

// orderFile is an import order of the orders folder for a member's setup.
type orderFile struct {
	name  string
	raw   []byte
	order *importorder.Order
}

// memberOrders returns the import orders of dir whose target is a member's
// setup. A folder without any is fine: signers without keys need none.
func memberOrders(out io.Writer, c *cluster, dir string) ([]orderFile, error) {
	var orders []orderFile
	err := eachFile(out, dir, "", importorder.MaxSize, func(name string, raw []byte) {
		o, err := importorder.Decode(raw)
		if err != nil {
			fprintf(out, "%s: skipped, not an import order\n", name)
			return
		}
		if !slices.ContainsFunc(c.members, func(m *member) bool { return m.setupHash == o.Body.Target }) {
			fprintf(out, "%s: an order for no signer of cluster.json, left out\n", name)
			return
		}
		if i := slices.IndexFunc(orders, func(x orderFile) bool { return bytes.Equal(x.raw, raw) }); i >= 0 {
			fprintf(out, "%s: a second copy of %s, left out\n", name, orders[i].name)
			return
		}
		orders = append(orders, orderFile{name, raw, o})
	})
	if err != nil {
		return nil, fmt.Errorf("-orders: %w", err)
	}
	return orders, nil
}

// usableOrders leaves out, with a note, the orders that would fail the
// proof though the signer needs none of them, and the orders that are not
// about its keys: an order that names a key its signer does not hold
// (stale, or never pushed), and an order whose approver signatures do not
// verify while a copy of the same body does (a half-signed copy next to
// the complete one). sets gives the approver sets of each signer's locked
// history, by setup hash.
//
// A dv_share signer lists share keys, not the validator keys an order
// names. There an order is held to the split files (splits): each of its
// validators needs commitments with the hash the order names, whose value
// at the order's share index is a share key the signer holds
// (unheldShares).
func usableOrders(out io.Writer, orders []orderFile, signers []provedSigner, sets map[[32]byte][]*setupwire.ApproverSet, splits []splitKey) [][]byte {
	verifies := func(o *importorder.Order) bool {
		return slices.ContainsFunc(sets[o.Body.Target], func(set *setupwire.ApproverSet) bool { return o.Verify(set) == nil })
	}
	bySplitKey := map[cloud.Pubkey][]splitKey{}
	for _, k := range splits {
		bySplitKey[k.commitments[0]] = append(bySplitKey[k.commitments[0]], k)
	}
	var keep [][]byte
	for _, f := range orders {
		i := slices.IndexFunc(signers, func(s provedSigner) bool { return s.m.setupHash == f.order.Body.Target })
		if i < 0 {
			continue
		}
		s := signers[i]
		if s.m.setup.SigningMode == setupwire.SigningModeDVShare {
			if extra := unheldShares(&f.order.Body, &s, bySplitKey); extra > 0 {
				fprintf(out, "%s: names %s whose share signer %s does not hold by the commitments of -split, left out\n", f.name, plural(extra, "validator"), s.m.name)
				continue
			}
		} else {
			extra := 0
			for _, v := range f.order.Body.Validators {
				if !slices.ContainsFunc(s.keys, func(k cloud.ValidatorKey) bool { return k.Pubkey == v.Pubkey }) {
					extra++
				}
			}
			if extra > 0 {
				fprintf(out, "%s: names %s that signer %s does not hold, left out\n", f.name, plural(extra, "key"), s.m.name)
				continue
			}
		}
		if !verifies(f.order) {
			body, _ := f.order.Body.Encode()
			j := slices.IndexFunc(orders, func(x orderFile) bool {
				other, _ := x.order.Body.Encode()
				return bytes.Equal(other, body) && verifies(x.order)
			})
			if j >= 0 {
				fprintf(out, "%s: its approver signatures do not verify, and %s is a complete copy, left out\n", f.name, orders[j].name)
				continue
			}
		}
		keep = append(keep, f.raw)
	}
	return keep
}

// unheldShares counts the validators of an order for the dv_share signer s
// that no split file ties to a share key of s: no commitments of the
// validator have the hash the order names, or their value at the order's
// share index is no key the signer lists.
func unheldShares(b *importorder.Body, s *provedSigner, splits map[cloud.Pubkey][]splitKey) (n int) {
	for _, v := range b.Validators {
		held := false
		for _, k := range splits[v.Pubkey] {
			if importorder.CommitmentsHash(k.commitments) != v.CommitmentsHash {
				continue
			}
			share, err := threshold.FeldmanEval(k.commitments, uint64(b.ShareIndex))
			held = held || err == nil && slices.ContainsFunc(s.keys, func(x cloud.ValidatorKey) bool { return x.SharePubkey == share })
		}
		if !held {
			n++
		}
	}
	return n
}

// splitKey is the commitments of one key of a split file, with the file,
// as the notes name it, and that file's n.
type splitKey struct {
	file        string
	n           int
	commitments []cloud.Pubkey
}

// readSplitKeys reads the commitments of the keys of the split files, in
// file order. A file is named by its base name, or by its path as given
// when two of the files share a base name.
func readSplitKeys(paths []string) ([]splitKey, error) {
	var keys []splitKey
	for _, path := range paths {
		sf, err := readSplit(path)
		if err != nil {
			return nil, err
		}
		name := filepath.Base(path)
		if slices.ContainsFunc(paths, func(p string) bool { return p != path && filepath.Base(p) == name }) {
			name = path
		}
		for _, v := range sf.Validators {
			keys = append(keys, splitKey{name, int(sf.N), v.Commitments})
		}
	}
	return keys, nil
}

// heldCommitments are the commitments of the keys a signer holds: a
// threshold or single signer lists the validator key itself, a dv_share
// signer the share key, which is a value of the commitments at an index
// within the split's n. Two files that give a held key different
// commitments are an error: the proof holds one list per key, and which
// one would be the operator's silent choice. Keys no signer holds are left
// out, whatever the files say about them.
func heldCommitments(out io.Writer, keys []splitKey, signers []provedSigner) ([][]cloud.Pubkey, error) {
	listed, shares := map[cloud.Pubkey]bool{}, map[cloud.Pubkey]bool{}
	for _, s := range signers {
		for _, k := range s.keys {
			if s.m.setup.SigningMode == setupwire.SigningModeDVShare {
				shares[k.SharePubkey] = true
			} else {
				listed[k.Pubkey] = true
			}
		}
	}
	var held []splitKey
	left := map[string]int{}
	var files []string
	for _, k := range keys {
		ok := listed[k.commitments[0]]
		for i := 1; !ok && len(shares) > 0 && i <= k.n; i++ {
			v, err := threshold.FeldmanEval(k.commitments, uint64(i))
			ok = err == nil && shares[v]
		}
		if !ok {
			if left[k.file] == 0 {
				files = append(files, k.file)
			}
			left[k.file]++
			continue
		}
		i := slices.IndexFunc(held, func(h splitKey) bool { return h.commitments[0] == k.commitments[0] })
		switch {
		case i < 0:
			held = append(held, k)
		case !slices.Equal(held[i].commitments, k.commitments):
			return nil, fmt.Errorf("-split: %s and %s give different commitments for key %s; pass the file of the split that was imported", held[i].file, k.file, k.commitments[0])
		}
	}
	for _, f := range files {
		fprintf(out, "%s: %s that no signer of cluster.json holds, left out\n", f, plural(left[f], "key"))
	}
	var commitments [][]cloud.Pubkey
	for _, h := range held {
		commitments = append(commitments, h.commitments)
	}
	return commitments, nil
}

// chainBodies returns the bodies of the locked updates on the signers'
// attested chains, from the folder push keeps signed updates in: for each
// signer the version in force and the ones before it back to the setup,
// and the one that waits. missing lists what proof-verify fails for by a
// rule that needs the platform or the chain: a gap in the history of an
// AWS signer, a pending update without its body on a prod chain, and the
// version in force without its body anywhere.
func chainBodies(out io.Writer, c *cluster, signers []provedSigner) (raws [][]byte, bodies []*setupwire.UpdateBody, missing []string, err error) {
	type candidate struct {
		name string
		body *setupwire.UpdateBody
		raw  []byte
		used bool
	}
	setup := c.members[0].setup
	chain := setup.Chain.Hash()
	byHash := map[[32]byte]*candidate{}
	var cands []*candidate
	err = eachFile(out, c.updates, ".signed", setupwire.MaxUpdate, func(name string, raw []byte) {
		u, err := setupwire.DecodeUpdate(raw)
		if err != nil {
			fprintf(out, "%s: skipped, not a signed update\n", name)
			return
		}
		b := &u.Body
		switch {
		case b.ClusterID != setup.ClusterID || b.ChainHash != chain:
			fprintf(out, "%s: an update of another cluster, left out\n", name)
			return
		case b.Group != setupwire.GroupLocked:
			fprintf(out, "%s: an open update, which the proof does not carry, left out\n", name)
			return
		}
		h, err := b.Hash()
		var enc []byte
		if err == nil {
			enc, err = b.Encode()
		}
		if err != nil {
			fprintf(out, "%s: skipped, not a signed update\n", name)
			return
		}
		if cd := byHash[h]; cd != nil {
			fprintf(out, "%s: a second copy of %s, left out\n", name, cd.name)
			return
		}
		cd := &candidate{name: name, body: b, raw: enc}
		byHash[h], cands = cd, append(cands, cd)
	})
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil, err
	}
	use := func(cd *candidate) {
		if !cd.used {
			cd.used = true
			raws, bodies = append(raws, cd.raw), append(bodies, cd.body)
		}
	}
	for _, s := range signers {
		first, err := s.m.setup.GroupHash(setupwire.GroupLocked)
		if err != nil {
			return nil, nil, nil, err
		}
		if g := s.state.Locked; g.Version > 0 {
			cd := byHash[[32]byte(g.Hash)]
			if cd == nil {
				missing = append(missing, fmt.Sprintf("signer %s runs locked version %d, and %s holds no signed update with its hash %s. Put the signed file of every locked update there (push keeps a copy)",
					s.m.name, g.Version, c.updates, hex8(g.Hash)))
			}
			for cd != nil {
				use(cd)
				if cd.body.PrevHash == first {
					break
				}
				prev := byHash[cd.body.PrevHash]
				if prev == nil {
					// proof-verify fails an AWS signer for a gap in its
					// image history, and warns on the other platforms.
					gap := fmt.Sprintf("signer %s: %s holds no signed update for the locked version before %d", s.m.name, c.updates, cd.body.Version)
					if s.platform == proofdoc.Nitro {
						missing = append(missing, gap+"; proof-verify fails an AWS signer whose locked history has a gap")
					} else {
						fprintf(out, "%s; on this platform that is a warning in proof-verify's image history\n", gap)
					}
				}
				cd = prev
			}
		}
		if p := s.state.Locked.Pending; p.Version != 0 {
			switch cd := byHash[[32]byte(p.Hash)]; {
			case cd != nil:
				use(cd)
			case s.m.setup.Chain.Prod():
				missing = append(missing, fmt.Sprintf("signer %s has a pending locked update, version %d, and %s holds no signed update with its hash %s; on a prod chain proof-verify fails a pending update it cannot read",
					s.m.name, p.Version, c.updates, hex8(p.Hash)))
			default:
				fprintf(out, "signer %s: %s holds no signed update for the pending locked version %d; proof-verify will warn\n", s.m.name, c.updates, p.Version)
			}
		}
	}
	for _, cd := range cands {
		if !cd.used {
			fprintf(out, "%s: not on the locked chain of a signer, left out\n", cd.name)
		}
	}
	return raws, bodies, missing, nil
}

// approverSets are the approver sets of each signer's locked history
// (attestedLocked), by setup hash. A signer whose version in force has no
// body gets none; chainBodies reports that.
func approverSets(pubs []*setuppublic.Setup, signers []provedSigner, bodies []*setupwire.UpdateBody) map[[32]byte][]*setupwire.ApproverSet {
	sets := map[[32]byte][]*setupwire.ApproverSet{}
	for i, s := range signers {
		hist, _, err := attestedLocked(pubs[i], &s.state, bodies)
		if err != nil {
			continue
		}
		for _, h := range hist {
			sets[s.m.setupHash] = append(sets[s.m.setupHash], &h.locked.Approvers)
		}
	}
	return sets
}

var signerPlace = regexp.MustCompile(`signer (\d+)\b`)

// checkOwnProof runs proof-verify's checks on the finished proof, as far
// as they need nothing of the verifier's: every part decodes, each signer's
// setup and locked history are there, its orders carry approver signatures
// of that history and name the keys it holds (verifyOrders), and each key
// it lists has commitments that its share key is a value of (placeShares).
// It skips what needs the verifier's input (published images, key list,
// layout) and the documents, which the connection checked. The rules are
// proof-verify's own functions. It returns what is wrong, by signer name:
// the text stays on the operator's terminal.
func checkOwnProof(p *proofFile, signers []provedSigner, maxN int) []string {
	var top checkLines
	m := decodeMaterials(p, &top)
	var wrong []string
	for _, c := range top {
		if failed(c) {
			wrong = append(wrong, c.Check+": "+c.Detail)
		}
	}
	hints := map[string]string{
		"orders":     "check the folder of -orders",
		"order keys": "check the folder of -orders: it needs the order of every key the signer holds",
	}
	o := &verifyOptions{}
	var proven []provenSigner
	for i, s := range signers {
		setup := m.setups[s.state.SetupHash]
		if setup == nil {
			wrong = append(wrong, fmt.Sprintf("signer %s: its setup is not in the proof", s.m.name))
			continue
		}
		proven = append(proven, provenSigner{n: i + 1, cluster: setup.ClusterID, mode: setup.SigningMode, keys: s.keys})
		hist, gap, err := attestedLocked(setup, &s.state, m.updates)
		if err != nil {
			continue // chainBodies names the missing update
		}
		sets := make([]*setupwire.ApproverSet, len(hist))
		for k := range hist {
			sets[k] = &hist[k].locked.Approvers
		}
		var l checkLines
		o.verifyOrders(setup, sets, gap, &s.state, m.orders, s.keys, true, &l)
		for _, c := range l {
			if failed(c) {
				wrong = append(wrong, fmt.Sprintf("signer %s: %s: %s (%s)", s.m.name, c.Check, c.Detail, hints[c.Check]))
			}
		}
	}
	commitments := map[cloud.Pubkey][]cloud.Pubkey{}
	for _, c := range p.Commitments {
		commitments[c[0]] = c
	}
	_, fails := placeShares(proven, commitments, maxN, map[int][]int{})
	var l checkLines
	fails.flush("keys", &l)
	for _, c := range l {
		// placeShares names a signer by its place; here it has a name.
		detail := signerPlace.ReplaceAllStringFunc(c.Detail, func(s string) string {
			n, _ := strconv.Atoi(strings.TrimPrefix(s, "signer "))
			return "signer " + signers[n-1].m.name
		})
		wrong = append(wrong, detail+" (pass the split file of these keys with -split)")
	}
	return wrong
}
