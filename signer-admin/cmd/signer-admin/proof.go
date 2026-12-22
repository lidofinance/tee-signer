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
	"path/filepath"
	"slices"
	"time"

	"github.com/lidofinance/tee-signer/attestation-verify/runnerclient"
	"github.com/lidofinance/tee-signer/governance/importorder"
	"github.com/lidofinance/tee-signer/governance/setuppublic"
	"github.com/lidofinance/tee-signer/governance/setupwire"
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

// readProofJSON decodes a challenge or proof file strictly.
func readProofJSON(path string, v any) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if fi.Size() > maxProofFile {
		return fmt.Errorf("%s: %d bytes, at most %d", path, fi.Size(), maxProofFile)
	}
	return readStrictJSON(path, v)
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
	ordersDir := fs.String("orders", "", "folder with the signed import orders of the keys the signers hold")
	setupsDir := fs.String("setups", "", "folder with the signers' setup files: the proof gets the public form of each (policy values, salts and the commitment to the private part, never the private part) and the bodies of the cluster's locked updates")
	var splits stringsFlag
	fs.Var(&splits, "split", "split file of the keys (split, dv-split): the proof gets each key's commitments, which show its threshold and each signer's share index; repeat it. Not needed for keys a single-mode signer holds whole")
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
	if *ordersDir != "" {
		if p.Orders, err = readDirOf(*ordersDir, "", importorder.MaxSize, func(b []byte) ([]byte, error) { _, err := importorder.Decode(b); return b, err }); err != nil {
			return err
		}
		if len(p.Orders) == 0 {
			return fmt.Errorf("-orders %s: no import order in it", *ordersDir)
		}
	}
	if *setupsDir != "" {
		if p.Setups, err = readDirOf(*setupsDir, "", setupwire.MaxSetup, publicOfSetup); err != nil {
			return err
		}
		if len(p.Setups) == 0 {
			return fmt.Errorf("-setups %s: no setup file in it", *setupsDir)
		}
		if p.Updates, err = readDirOf(c.updates, ".signed", setupwire.MaxUpdate, bodyOfLockedUpdate); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}

	// Of a split file only the commitments go in: its share indices are
	// by signer name, and the verifier finds each index itself.
	have := map[cloud.Pubkey]bool{}
	for _, path := range splits {
		sf, err := readSplit(path)
		if err != nil {
			return err
		}
		for _, v := range sf.Validators {
			if !have[v.Pubkey] {
				have[v.Pubkey] = true
				p.Commitments = append(p.Commitments, v.Commitments)
			}
		}
	}

	failed := false
	for _, m := range c.members {
		s, err := proveOne(m, nonce, *cf.timeout)
		if err != nil {
			failed = true
			fprintf(out, "%s failed: %v\n", m.name, err)
			continue
		}
		p.Signers = append(p.Signers, *s)
		fprintf(out, "%s %s: identity and key attestation for the challenge\n", m.name, s.Platform)
	}
	if failed {
		return errReported
	}
	if err := writeNew(*outPath, p); err != nil {
		return err
	}
	fprintf(out, "added %d orders, %d setups, %d updates, commitments of %s\nwrote %s\n", len(p.Orders), len(p.Setups), len(p.Updates), plural(len(p.Commitments), "key"), *outPath)
	return nil
}

// proveOne connects to m as every command does (TLS, attestation, image
// pin, setup pins), then asks for IDENTITY and ATTEST with nonce and for
// the key list, and keeps the raw answers. It checks them only as far as
// a file that proof-verify would refuse needs no sending.
func proveOne(m *member, nonce []byte, timeout time.Duration) (*proofSigner, error) {
	conn, err := memberConn(m)
	if err != nil {
		return nil, err
	}
	cl, err := conn.New(runnerclient.WithTimeout(timeout))
	if err != nil {
		return nil, err
	}
	defer cl.Close()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := wire.EncodeAttest(nonce)
	if err != nil {
		return nil, err
	}

	s := &proofSigner{Verifier: conn.Attestation.Verifier}
	if s.Identity, err = cl.RoundTrip(ctx, wire.TypeIdentity, req); err != nil {
		return nil, fmt.Errorf("IDENTITY: %w", err)
	}
	s.Time = now().UTC().Truncate(time.Second)
	id, err := wire.DecodeIdentity(s.Identity)
	if err != nil {
		return nil, err
	}
	if err := cl.Verify(ctx, nonce, id); err != nil {
		return nil, fmt.Errorf("identity not verified: %w", err)
	}
	if id.State.SetupHash != m.setupHash {
		return nil, fmt.Errorf("IDENTITY shows setup %s, cluster.json names the setup %s", hex8(id.State.SetupHash), hex8(m.setupHash))
	}
	s.Platform = id.Attestation.Platform

	if s.Keys, err = cl.RoundTrip(ctx, wire.TypePublicKeys, nil); err != nil {
		return nil, fmt.Errorf("PUBLIC_KEYS: %w", err)
	}
	keys, err := wire.DecodeKeys(s.Keys)
	if err != nil {
		return nil, err
	}
	if s.Attest, err = cl.RoundTrip(ctx, wire.TypeAttest, req); err != nil {
		return nil, fmt.Errorf("ATTEST: %w", err)
	}
	st, a, err := wire.DecodeAttestResponse(s.Attest)
	if err != nil {
		return nil, err
	}
	switch {
	case *st != id.State:
		return nil, errors.New("the setup state changed between IDENTITY and ATTEST; run it again")
	case !bytes.Equal(a.UserData, cloud.AttestUserData(nonce, st, cloud.KeysHash(keys))):
		return nil, errors.New("ATTEST does not bind the keys of PUBLIC_KEYS; the key set changed in between, run it again")
	}
	return s, nil
}

// publicOfSetup turns a setup file into its public form
// (setuppublic.Setup): the policy leaves with their salts and
// platform_commitment. The private part stays with the operator.
func publicOfSetup(raw []byte) ([]byte, error) {
	s, err := setupwire.DecodeSetup(raw)
	if err != nil {
		return nil, err
	}
	p, err := setuppublic.Of(s)
	if err != nil {
		return nil, err
	}
	return p.Encode()
}

// bodyOfLockedUpdate is the body of a signed locked update: the new
// group's values and salts, which its hash covers. The signatures stay
// out: the runner checked them, and the attested hash names the body.
func bodyOfLockedUpdate(raw []byte) ([]byte, error) {
	u, err := setupwire.DecodeUpdate(raw)
	if err != nil {
		return nil, err
	}
	if u.Body.Group != setupwire.GroupLocked {
		return nil, errors.New("not a locked update")
	}
	return u.Body.Encode()
}

// readDirOf reads the regular files of dir whose name ends in suffix, in
// name order, and returns what form makes of each. A file form refuses is
// left out, and so is a second copy.
func readDirOf(dir, suffix string, maxSize int, form func([]byte) ([]byte, error)) ([][]byte, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out [][]byte
	for _, e := range ents {
		fi, err := e.Info()
		if err != nil || !fi.Mode().IsRegular() || fi.Size() > int64(maxSize) || (suffix != "" && filepath.Ext(e.Name()) != suffix) {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		b, err := form(raw)
		if err == nil && !slices.ContainsFunc(out, func(x []byte) bool { return bytes.Equal(x, b) }) {
			out = append(out, b)
		}
	}
	return out, nil
}
