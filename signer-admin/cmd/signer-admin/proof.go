package main

// The attestation proof: a file an operator makes for someone who cannot
// connect to the signers. proof-challenge draws a nonce, attest-proof asks
// every signer of the cluster for an IDENTITY and an ATTEST bound to it and
// stores the raw answers, and proof-verify (proofverify.go) checks the
// file offline. Only the client tools take part: the messages are the
// ones every runner serves to an attest-only certificate.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/lidofinance/tee-signer/attestation-verify/proofdoc"
	"github.com/lidofinance/tee-signer/attestation-verify/runnerclient"
	cloud "github.com/lidofinance/tee-signer/signer-protocol"
	"github.com/lidofinance/tee-signer/signer-protocol/wire"
)

const (
	proofVersion = 1
	// challengeSkew is how far the clocks of the two sides may differ.
	challengeSkew = 5 * time.Minute
	// maxProofFile bounds a challenge or proof file this tool reads.
	maxProofFile = 64 << 20
)

// proofListLimits are the most entries each list of a proof file may
// have. An entry of a few bytes becomes a larger value in memory, so the
// file's size alone does not bound what its lists take. The limits are
// far above what a proof needs: a signer's entry holds two cloud
// documents, and a commitment list holds a key of 48 bytes.
var proofListLimits = map[string]int{"signers": 1024, "setups": 1024, "updates": 4096, "orders": 65536, "commitments": 1 << 20}

const (
	// maxProofPoints bounds the commitments of all keys of a proof file
	// together. A file of maxProofFile bytes has room for fewer.
	maxProofPoints = 1 << 20
	// maxSameLines is how many entries that fail in the same way the
	// report of proof-verify names one by one; it counts the rest.
	maxSameLines = 8
)

// challengeFile is what proof-challenge writes: a nonce and the time
// window in which a proof for it counts.
type challengeFile struct {
	Version int       `json:"version"`
	Nonce   string    `json:"nonce"` // 32 random bytes, hex
	Created time.Time `json:"created"`
	Expires time.Time `json:"expires"`
}

// proofSigner is one signer of a proof file. Identity, Attest and Keys are
// the bodies of its IDENTITY, ATTEST and PUBLIC_KEYS answers as they came
// off the wire; the first two are for the challenge nonce. JSON carries
// them in base64.
//
// A signer has no name here: the names of cluster.json are the operator's
// own. proof-verify calls each signer by its place in the list.
type proofSigner struct {
	Platform string    `json:"platform"`
	Verifier string    `json:"verifier"`
	Time     time.Time `json:"time"`
	Identity []byte    `json:"identity"`
	Attest   []byte    `json:"attest"`
	Keys     []byte    `json:"keys"`
}

// proofFile is what attest-proof writes. Orders are signed import orders
// as their files' bytes. Setups are the signers' setups in their public
// form (setuppublic.Setup), Updates the bodies of the cluster's locked
// config updates. The file holds no address, no client certificate and
// nothing of a setup's private part but its commitment hash.
type proofFile struct {
	Version   int           `json:"version"`
	Challenge challengeFile `json:"challenge"`
	Signers   []proofSigner `json:"signers"`
	Orders    [][]byte      `json:"orders,omitempty"`
	Setups    [][]byte      `json:"setups,omitempty"`
	Updates   [][]byte      `json:"updates,omitempty"`
	// Commitments are the Feldman commitments of validator keys, one list
	// per key with the key first, from the split files (-split).
	Commitments [][]cloud.Pubkey `json:"commitments,omitempty"`
}

// nonceBytes checks the challenge's layout and returns its nonce.
func (c *challengeFile) nonceBytes() ([]byte, error) {
	if c.Version != proofVersion {
		return nil, fmt.Errorf("challenge version %d, this tool reads version %d", c.Version, proofVersion)
	}
	nonce, err := hex.DecodeString(c.Nonce)
	if err != nil || len(nonce) != 32 {
		return nil, errors.New("challenge nonce: want 64 hex digits")
	}
	if c.Created.IsZero() || !c.Expires.After(c.Created) {
		return nil, errors.New("challenge: expires must be after created")
	}
	return nonce, nil
}

// readProofJSON decodes a challenge or proof file strictly. It checks the
// sizes of the file's lists first (checkListSizes) and decodes nothing of
// a file that has too many entries.
func readProofJSON(path string, v any) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if fi.Size() > maxProofFile {
		return fmt.Errorf("%s: %d bytes, at most %d", path, fi.Size(), maxProofFile)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if len(b) > maxProofFile {
		return fmt.Errorf("%s: %d bytes, at most %d", path, len(b), maxProofFile)
	}
	if err := checkListSizes(b); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if dec.More() {
		return fmt.Errorf("%s: data after the JSON object", path)
	}
	return nil
}

// checkListSizes reads the JSON text of a challenge or proof file token by
// token, without building its values, and holds its lists to
// proofListLimits and maxProofPoints. A list of the file's object must
// have one of the names of proofListLimits, spelled exactly: the decoder
// also takes other spellings for a field. A text that is not JSON passes;
// the decoder refuses it before it builds a value.
func checkListSizes(text []byte) error {
	dec := json.NewDecoder(bytes.NewReader(text))
	var (
		depth  int    // open objects and lists
		key    string // the name in the file's object that the next value has
		isKey  bool   // the next token at depth 1 is a name
		list   string // the list of the file's object that is open
		n      int    // its entries so far
		points int    // the entries of all lists inside lists so far
	)
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil
		}
		d, isDelim := tok.(json.Delim)
		if isDelim && (d == '}' || d == ']') {
			if depth--; depth == 1 {
				list, isKey = "", true
			}
			continue
		}
		// tok starts a value, or is a name of an object.
		switch {
		case depth == 1 && isKey:
			key, _ = tok.(string)
			isKey = false
			continue
		case depth == 1:
			isKey = !isDelim
			if d == '[' {
				if _, ok := proofListLimits[key]; !ok {
					return fmt.Errorf("a list named %q, which is no list of a proof file", key)
				}
				list, n = key, 0
			}
		case depth == 2 && list != "":
			if n++; n > proofListLimits[list] {
				return fmt.Errorf("more than %d %s; a proof file has at most that many", proofListLimits[list], list)
			}
		case depth >= 3 && list != "":
			if points++; points > maxProofPoints {
				return fmt.Errorf("more than %d values in the lists of %s; a proof file has at most that many", maxProofPoints, list)
			}
		}
		if isDelim {
			depth++
			if depth == 1 {
				isKey = true
			}
		}
	}
}

// writeNew writes v as JSON to a file that does not exist yet.
func writeNew(path string, v any) error {
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("%s exists; name a new file", path)
	}
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	return writeAtomic(path, append(b, '\n'), 0o644)
}

func cmdProofChallenge(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("proof-challenge", flag.ContinueOnError)
	outPath := fs.String("out", "", "the challenge file to write")
	expiry := fs.Duration("expiry", 24*time.Hour, "how long a proof for this challenge counts")
	if err := fs.Parse(args); err != nil {
		return err
	}
	switch {
	case *outPath == "":
		return errors.New("-out is required")
	case *expiry <= 0:
		return errors.New("-expiry must be a positive duration, like 24h")
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	t := now().UTC().Truncate(time.Second)
	c := challengeFile{Version: proofVersion, Nonce: hex.EncodeToString(nonce), Created: t, Expires: t.Add(*expiry)}
	if err := writeNew(*outPath, c); err != nil {
		return err
	}
	fprintf(out, "wrote %s: a proof for it counts until %s\n", *outPath, c.Expires.Format(time.RFC3339))
	return nil
}

func cmdAttestProof(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("attest-proof", flag.ContinueOnError)
	cf := addClusterFlags(fs)
	challengePath := fs.String("challenge", "", "the challenge file of proof-challenge")
	ordersDir := fs.String("orders", "", "folder with the signed import orders of the keys the signers hold (needed when a signer holds keys). Orders for other signers, for keys a signer does not hold, and half-signed copies are named and left out")
	var splits stringsFlag
	fs.Var(&splits, "split", "split file of the keys (split, dv-split), needed for keys that are split: the proof gets the commitments of the keys the signers hold, which show a key's threshold and each signer's share index; repeat it. Two files that disagree on a held key are refused. Not needed for keys a single-mode signer holds whole")
	outPath := fs.String("out", "", "the proof file to write")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *challengePath == "" || *outPath == "" {
		return errors.New("-challenge and -out are required")
	}
	var ch challengeFile
	if err := readProofJSON(*challengePath, &ch); err != nil {
		return err
	}
	nonce, err := ch.nonceBytes()
	if err != nil {
		return fmt.Errorf("%s: %w", *challengePath, err)
	}
	switch t := now(); {
	case !t.Before(ch.Expires):
		return fmt.Errorf("%s: the challenge expired at %s; ask for a new one", *challengePath, ch.Expires.Format(time.RFC3339))
	case t.Add(challengeSkew).Before(ch.Created):
		return fmt.Errorf("%s: the challenge is not valid yet (created %s); check this machine's clock", *challengePath, ch.Created.Format(time.RFC3339))
	}
	if _, err := os.Lstat(*outPath); err == nil {
		return fmt.Errorf("%s exists; name a new file", *outPath)
	}
	c, err := cf.load()
	if err != nil {
		return err
	}
	p := proofFile{Version: proofVersion, Challenge: ch}

	// The parts that need no signer come first, so a file that does not
	// read costs no attestation: an attest-only certificate gets few a
	// minute.
	pubs, raws, err := memberSetups(c)
	if err != nil {
		return err
	}
	p.Setups = raws
	var orders []orderFile
	if *ordersDir != "" {
		if orders, err = memberOrders(out, c, *ordersDir); err != nil {
			return err
		}
	}
	splitKeys, err := readSplitKeys(splits)
	if err != nil {
		return err
	}

	failed := false
	var signers []provedSigner
	for _, m := range c.members {
		s, proved, err := proveOne(m, nonce, *cf.timeout)
		if err != nil {
			failed = true
			fprintf(out, "%s failed: %v\n", m.name, err)
			continue
		}
		p.Signers, signers = append(p.Signers, *s), append(signers, *proved)
		fprintf(out, "%s %s: identity and key attestation for the challenge\n", m.name, s.Platform)
	}
	if failed {
		return errReported
	}
	if note := disclosureNote(p.Signers); note != "" {
		fprintf(out, "%s\n", note)
	}

	// The parts that follow from what the signers attest, then the
	// verifier's own checks on the whole.
	bodyRaws, bodies, wrong, err := chainBodies(out, c, signers)
	if err != nil {
		return err
	}
	p.Updates = bodyRaws
	p.Orders = usableOrders(out, orders, signers, approverSets(pubs, signers, bodies), splitKeys)
	if p.Commitments, err = heldCommitments(out, splitKeys, signers); err != nil {
		return err
	}
	maxN := len(signers)
	for _, k := range splitKeys {
		maxN = max(maxN, k.n)
	}
	if wrong = append(wrong, checkOwnProof(&p, signers, maxN)...); len(wrong) > 0 {
		if *ordersDir == "" {
			wrong = append(wrong, "no -orders folder was given")
		}
		return ownLines("no proof written, proof-verify would fail it:\n" + strings.Join(wrong, "\n"))
	}
	fprintf(out, "checked: the orders, the locked history and the commitments of %s fit what the signers attest\n", plural(len(signers), "signer"))

	if err := writeNew(*outPath, p); err != nil {
		return err
	}
	fprintf(out, "added %d orders, %d setups, %d updates, commitments of %s\nwrote %s\n", len(p.Orders), len(p.Setups), len(p.Updates), plural(len(p.Commitments), "key"), *outPath)
	return nil
}

// disclosureNote names what a proof of these signers shows of the
// operator's cloud account beyond the README's list of plain fields. Empty
// when no signer is on AWS.
func disclosureNote(signers []proofSigner) string {
	if !slices.ContainsFunc(signers, func(s proofSigner) bool { return s.Platform == proofdoc.Nitro }) {
		return ""
	}
	return "note: the Nitro documents carry PCR3, the hash of the parent role's ARN without a salt. A reader who guesses the role name can find the AWS account ID from it (README, \"What the proof reveals\")"
}

// proveOne connects to m as every command does (TLS, attestation, image
// pin, setup pins), then asks for IDENTITY and ATTEST with nonce and for
// the key list, and keeps the raw answers. It checks them only as far as
// a file that proof-verify would refuse needs no sending.
func proveOne(m *member, nonce []byte, timeout time.Duration) (*proofSigner, *provedSigner, error) {
	conn, err := memberConn(m)
	if err != nil {
		return nil, nil, err
	}
	cl, err := conn.New(runnerclient.WithTimeout(timeout))
	if err != nil {
		return nil, nil, err
	}
	defer cl.Close()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := wire.EncodeAttest(nonce)
	if err != nil {
		return nil, nil, err
	}

	s := &proofSigner{Verifier: conn.Attestation.Verifier}
	if s.Identity, err = cl.RoundTrip(ctx, wire.TypeIdentity, req); err != nil {
		return nil, nil, fmt.Errorf("IDENTITY: %w", err)
	}
	s.Time = now().UTC().Truncate(time.Second)
	id, err := wire.DecodeIdentity(s.Identity)
	if err != nil {
		return nil, nil, err
	}
	if err := cl.Verify(ctx, nonce, id); err != nil {
		return nil, nil, fmt.Errorf("identity not verified: %w", err)
	}
	if id.State.SetupHash != m.setupHash {
		return nil, nil, fmt.Errorf("IDENTITY shows setup %s, cluster.json names the setup %s", hex8(id.State.SetupHash), hex8(m.setupHash))
	}
	s.Platform = id.Attestation.Platform

	if s.Keys, err = cl.RoundTrip(ctx, wire.TypePublicKeys, nil); err != nil {
		return nil, nil, fmt.Errorf("PUBLIC_KEYS: %w", err)
	}
	keys, err := wire.DecodeKeys(s.Keys)
	if err != nil {
		return nil, nil, err
	}
	if s.Attest, err = cl.RoundTrip(ctx, wire.TypeAttest, req); err != nil {
		return nil, nil, fmt.Errorf("ATTEST: %w", err)
	}
	st, a, err := wire.DecodeAttestResponse(s.Attest)
	if err != nil {
		return nil, nil, err
	}
	switch {
	case *st != id.State:
		return nil, nil, errors.New("the setup state changed between IDENTITY and ATTEST; run it again")
	case !bytes.Equal(a.UserData, cloud.AttestUserData(nonce, st, cloud.KeysHash(keys))):
		return nil, nil, errors.New("ATTEST does not bind the keys of PUBLIC_KEYS; the key set changed in between, run it again")
	}
	return s, &provedSigner{m: m, platform: s.Platform, state: id.State, keys: keys}, nil
}
