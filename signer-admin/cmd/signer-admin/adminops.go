package main

// The commands of share import: probe, import-draft, import, and the import
// order paths of show, sign and assemble.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"time"

	"github.com/lidofinance/tee-signer/attestation-verify/runnerclient"
	"github.com/lidofinance/tee-signer/governance/importorder"
	"github.com/lidofinance/tee-signer/governance/setupwire"
	adminapprover "github.com/lidofinance/tee-signer/signer-admin/approver"
	admincluster "github.com/lidofinance/tee-signer/signer-admin/cluster"
	"github.com/lidofinance/tee-signer/signer-admin/internal/lockdown"
	remoteadmin "github.com/lidofinance/tee-signer/signer-admin/remote/admin"
	"github.com/lidofinance/tee-signer/signer-admin/singlekey"
	"github.com/lidofinance/tee-signer/signer-core/core"
	"github.com/lidofinance/tee-signer/signer-core/threshold"
	cloud "github.com/lidofinance/tee-signer/signer-protocol"
)

// ---- probe ----

// connectAdmin opens an attested connection to m for admin messages.
// memberConn pins the setup built for m when the connection file has no
// setup_sha256, so probe and import work before pin and still check that
// the signer runs that setup.
func connectAdmin(m *member, timeout time.Duration) (*runnerclient.Client, error) {
	conn, err := memberConn(m)
	if err != nil {
		return nil, err
	}
	return conn.New(runnerclient.WithTimeout(timeout))
}

// probeMember runs admin/cluster.Probe against m.
func probeMember(m *member, timeout time.Duration) (admincluster.ProbeResult, error) {
	cl, err := connectAdmin(m, timeout)
	if err != nil {
		return admincluster.ProbeResult{}, err
	}
	defer cl.Close()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return admincluster.Probe(ctx, cl.Client)
}

func cmdProbe(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	cf := addClusterFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("usage: signer-admin probe -cluster cluster.json [-signers NAME,...]")
	}
	c, err := cf.load()
	if err != nil {
		return err
	}
	failed := false
	for _, m := range c.members {
		r, err := probeMember(m, *cf.timeout)
		switch {
		case err != nil:
			failed = true
			fprintf(out, "%s failed: %v\n", m.name, err)
		case !r.OK():
			failed = true
			fprintf(out, "%s %s\n", m.name, r)
		default:
			fprintf(out, "%s %s\n", m.name, r)
		}
	}
	if failed {
		return errReported
	}
	return nil
}

// ---- the split file ----

// splitFile is the public side of a key split, as import-draft and import
// read it:
//
//	{
//	  "t": 3, "n": 4,
//	  "shares": {"signer-1": 1, "signer-2": 2, "signer-3": 3, "signer-4": 4},
//	  "validators": [
//	    {"pubkey": "0x...", "commitments": ["0x...", "0x...", "0x..."]}
//	  ]
//	}
//
// shares maps each signer name to its share index, one signer per index;
// each validator has its t public commitments (Feldman), commitment 0
// first, which is the validator key. It holds no secret.
type splitFile struct {
	T          uint8            `json:"t"`
	N          uint8            `json:"n"`
	Shares     map[string]uint8 `json:"shares"`
	Validators []splitValidator `json:"validators"`
}

// splitValidator is one validator of a split file.
type splitValidator struct {
	Pubkey      cloud.Pubkey   `json:"pubkey"`
	Commitments []cloud.Pubkey `json:"commitments"`
}

func readSplit(path string) (*splitFile, error) {
	var s splitFile
	if err := readStrictJSON(path, &s); err != nil {
		return nil, err
	}
	if s.T == 0 || s.N < s.T || len(s.Validators) == 0 {
		return nil, fmt.Errorf("%s: want t, n with 1 <= t <= n and at least one validator", path)
	}
	if err := setupwire.CheckShareIndices(int(s.N), s.Shares); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for i, v := range s.Validators {
		if len(v.Commitments) != int(s.T) {
			return nil, fmt.Errorf("%s: validator %d has %d commitments, t is %d", path, i+1, len(v.Commitments), s.T)
		}
		if v.Commitments[0] != v.Pubkey {
			return nil, fmt.Errorf("%s: validator %d: commitment 0 is not the validator key", path, i+1)
		}
	}
	return &s, nil
}

// commitmentsOf is the validator's commitments in the split.
func (s *splitFile) commitmentsOf(pk cloud.Pubkey) ([]cloud.Pubkey, bool) {
	for _, v := range s.Validators {
		if v.Pubkey == pk {
			return v.Commitments, true
		}
	}
	return nil, false
}

// ---- active files of import orders ----

// lockedInForce reads the attested state of m and its locked group in
// force: the body from the archive of push, or the setup's version 0.
func lockedInForce(c *cluster, m *member, timeout time.Duration) (*setupwire.Locked, []byte, ref, error) {
	conn, err := memberConn(m)
	if err != nil {
		return nil, nil, ref{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	st, cl, err := readState(ctx, m, conn, timeout)
	if err != nil {
		return nil, nil, ref{}, fmt.Errorf("%s: %w", m.name, err)
	}
	cl.Close()
	r := activeRef(st.state.Locked)
	arch, err := loadArchive(c.updates)
	if err != nil {
		return nil, nil, ref{}, err
	}
	body, raw, err := values(m.setup, setupwire.GroupLocked, r, arch)
	if err != nil {
		return nil, nil, ref{}, err
	}
	if body != nil {
		return body.Locked, raw, r, nil
	}
	return &m.setup.Locked, nil, r, nil
}

// writeActive writes path.active: the setup and the locked body in force.
func writeActive(path string, setupRaw, lockedRaw []byte) error {
	af := activeFile{Setup: hex.EncodeToString(setupRaw)}
	if lockedRaw != nil {
		af.Locked = hex.EncodeToString(lockedRaw)
	}
	aj, err := json.MarshalIndent(af, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path+".active", append(aj, '\n'), 0o644)
}

// loadSetupActive reads an active file of a setup and its locked group in
// force, as import-draft writes it.
func loadSetupActive(path string) (*orderActive, error) {
	var f activeFile
	if err := readStrictJSON(path, &f); err != nil {
		return nil, err
	}
	raw, err := hex.DecodeString(f.Setup)
	if err != nil {
		return nil, fmt.Errorf("%s: setup: not hex", path)
	}
	a := &orderActive{}
	if a.setup, err = setupwire.DecodeSetup(raw); err != nil {
		return nil, fmt.Errorf("%s: setup: %w", path, err)
	}
	a.locked = &a.setup.Locked
	h, _ := a.setup.GroupHash(setupwire.GroupLocked)
	a.ref = ref{0, h}
	if f.Locked != "" {
		lb, err := hex.DecodeString(f.Locked)
		if err != nil {
			return nil, fmt.Errorf("%s: locked: not hex", path)
		}
		u, err := setupwire.DecodeUpdateBody(lb)
		if err != nil {
			return nil, fmt.Errorf("%s: locked: %w", path, err)
		}
		if u.Group != setupwire.GroupLocked || u.Matches(a.setup) != nil {
			return nil, fmt.Errorf("%s: locked: an update of another group or cluster", path)
		}
		uh, err := setupwire.UpdateHash(lb)
		if err != nil {
			return nil, err
		}
		a.locked, a.ref = u.Locked, ref{u.Version, uh}
	}
	return a, nil
}

// ---- import-draft ----

func cmdImportDraft(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("import-draft", flag.ContinueOnError)
	cf := addClusterFlags(fs)
	target := fs.String("signer", "", "the target: the signer of cluster.json that takes the shares")
	splitPath := fs.String("split", "", "the split file: t, n, each signer's share index and each validator's commitments (no secret)")
	notAfter := fs.String("not-after", "12h", "the runner takes no share under the order from then on: RFC 3339 time, or a duration from now; at most 7 days")
	outPath := fs.String("out", "import.bin", "the order body to sign; the target's setup and locked values in force go to the same name with .active")
	allowGCPSingle := fs.Bool("allow-gcp-unsafe-single-key", false, "confirm a 1 of 1 order to a GCP signer whose setup accepts it; UNSAFE: "+setupwire.UnsafeSingleKeyWarning)
	allowAzureSingle := fs.Bool(singlekey.AzureFlag, false, "confirm a 1 of 1 order to an Azure signer; UNSAFE: "+singlekey.AzureWarning)
	lockPath := fs.String("lock", "", "for a dv_share signer (required): the Charon cluster-lock.json the split file came from")
	beacon := fs.String("beacon", "", "for a dv_share signer: a beacon node API URL for the chain check; refuse a share key that is a validator, warn on a group key that is not an active one (on a prod chain: refuse)")
	chainFile := fs.String("chain-file", "", "for a dv_share signer: the chain check offline, from the file of signer-admin chain-export (at most 24h old)")
	yes := fs.Bool("yes", false, "for a dv_share signer on a non-prod chain: confirm without a question that the keys are shares from a Charon cluster when no chain check backs them")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *target == "" || *splitPath == "" {
		return errors.New("usage: signer-admin import-draft -cluster cluster.json -signer NAME -split FILE [-lock cluster-lock.json [-beacon URL | -chain-file chain.json] [-yes]] [-not-after 12h] [-allow-gcp-unsafe-single-key] [-allow-azure-unsafe-single-key] [-out import.bin]")
	}
	split, err := readSplit(*splitPath)
	if err != nil {
		return err
	}
	*cf.only = *target
	c, err := cf.load()
	if err != nil {
		return err
	}
	m := c.members[0]
	idx, ok := split.Shares[m.name]
	if !ok || idx == 0 || idx > split.N {
		return fmt.Errorf("%s: no share index 1 to %d for %s", *splitPath, split.N, m.name)
	}
	// The target's own rule, so an order its runner refuses is not drafted
	// (CheckThresholdOn: the split must fit the setup's signing_mode, 1 of 1
	// only for single and never for threshold, and a 1 of 1 order to a GCP
	// signer needs the setup's acceptance). A 1 of 1 order to a GCP signer is unsafe even with it,
	// so the drafter confirms it with -allow-gcp-unsafe-single-key and
	// sees the warning; show prints the same line to each approver.
	if err := setupwire.CheckThresholdOn(m.setup, int(split.T), int(split.N)); err != nil {
		return fmt.Errorf("%s (signing_mode %s): %w", m.name, m.setup.SigningMode, err)
	}
	if m.setup.SigningMode != setupwire.SigningModeDVShare {
		if *lockPath != "" || *beacon != "" || *chainFile != "" || *yes {
			return fmt.Errorf("%s: -lock, -beacon, -chain-file and -yes are for a dv_share signer, its setup says signing_mode = %s", m.name, m.setup.SigningMode)
		}
	} else {
		if *lockPath == "" {
			return fmt.Errorf("%s: a dv_share signer: -lock is required, the Charon cluster lock the split file came from", m.name)
		}
		shares, err := checkLockSplit(split, *lockPath, idx)
		if err != nil {
			return err
		}
		fprintf(out, "%s: %d validators of the split are in the lock, share %d of each is the lock's public share\n", *lockPath, len(shares), idx)
		if err := checkDVChain(m.name, &m.setup.Chain, shares, *beacon, *chainFile, *yes, out); err != nil {
			return err
		}
	}
	if m.setup.Platform.Platform == setupwire.PlatformGCP && split.T == 1 && split.N == 1 {
		if !*allowGCPSingle {
			return fmt.Errorf("%s: a 1 of 1 order to a GCP signer: %s; -allow-gcp-unsafe-single-key confirms it", m.name, setupwire.UnsafeSingleKeyWarning)
		}
		fprintf(out, "WARNING %s: 1 of 1 on GCP: %s\n", m.name, setupwire.UnsafeSingleKeyWarning)
	}
	// The same for an Azure signer, where the rule is the tools' alone
	// (package singlekey): the setup holds no acceptance and the runner
	// takes the order either way.
	if err := singlekey.CheckOrder(m.setup, m.name, *allowAzureSingle); err != nil {
		return err
	}
	if singlekey.OnAzure(m.setup) {
		fprintf(out, "%s\n", singlekey.WarningLine(m.name))
	}
	b := &importorder.Body{ClusterID: m.setup.ClusterID, ChainHash: m.setup.Chain.Hash(), Target: m.setupHash,
		T: split.T, N: split.N, ShareIndex: idx}
	t := now()
	if b.NotAfter, err = parseNotAfter(*notAfter, t); err != nil {
		return fmt.Errorf("-not-after: %w", err)
	}
	if b.NotAfter > uint64(t.Add(maxOrderLife).Unix()) {
		return fmt.Errorf("-not-after %s: more than 7 days from now; the order can be used again until then, so keep it short", when(b.NotAfter))
	}
	for _, v := range split.Validators {
		b.Validators = append(b.Validators, importorder.Entry{Pubkey: v.Pubkey, CommitmentsHash: importorder.CommitmentsHash(v.Commitments)})
	}
	slices.SortFunc(b.Validators, func(x, y importorder.Entry) int { return bytes.Compare(x.Pubkey[:], y.Pubkey[:]) })
	raw, err := b.Encode()
	if err != nil {
		return err
	}
	locked, lockedRaw, r, err := lockedInForce(c, m, *cf.timeout)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*outPath, raw, 0o644); err != nil {
		return err
	}
	if err := writeActive(*outPath, m.setupRaw, lockedRaw); err != nil {
		return err
	}
	fprintf(out, "import order for %s (setup %s, signing_mode %s): %d validators, %d of %d, share index %d, not after %s\n", m.name, hex8(m.setupHash),
		m.setup.SigningMode, len(b.Validators), b.T, b.N, b.ShareIndex, when(b.NotAfter))
	fprintf(out, "  approvers in force: locked version %d, %d of %d sign\n", r.version, locked.Approvers.ApprovalsNeeded, len(locked.Approvers.Keys))
	fprintf(out, "order_sha256 %s\nwrote %s and %s\n", fullHex(importorder.Hash(raw)), *outPath, *outPath+".active")
	return nil
}

// isImportFile reports whether raw starts like an import order body or a
// signed one.
func isImportFile(raw []byte) bool { return len(raw) > 0 && (raw[0] == 'I' || raw[0] == 'J') }

// readImport reads an import order body or a signed one.
func readImport(raw []byte) (*importorder.Body, []byte, *importorder.Order, error) {
	if raw[0] == 'J' {
		o, err := importorder.Decode(raw)
		if err != nil {
			return nil, nil, nil, err
		}
		body, err := o.Body.Encode()
		if err != nil {
			return nil, nil, nil, err
		}
		return &o.Body, body, o, nil
	}
	b, err := importorder.DecodeBody(raw)
	if err != nil {
		return nil, nil, nil, err
	}
	return b, raw, nil, nil
}

func showImport(out io.Writer, path string, raw []byte, activePath string) error {
	b, body, signed, err := readImport(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	fprintf(out, "import order\ncluster_id = 0x%x\nchain_hash = 0x%x\ntarget_setup_sha256 = 0x%x\nnot_after = %s\nt = %d\nn = %d\nshare_index = %d\n",
		b.ClusterID, b.ChainHash, b.Target, when(b.NotAfter), b.T, b.N, b.ShareIndex)
	for _, v := range b.Validators {
		fprintf(out, "validator = %s commitments_sha256 0x%x\n", v.Pubkey, v.CommitmentsHash)
	}
	fprintf(out, "\norder_sha256 %s\n", fullHex(importorder.Hash(body)))
	a, err := optionalSetupActive(path, activePath)
	if err != nil {
		return err
	}
	single := b.T == 1 && b.N == 1
	if a == nil && single {
		fprintf(out, "1 of 1: the target holds the whole key; show with its active values (-active, or %s.active) says whether it is a GCP or an Azure signer, where that is UNSAFE\n", path)
	}
	if a != nil {
		if h, _ := a.setup.Hash(); h != b.Target || a.setup.ClusterID != b.ClusterID {
			fprintf(out, "target: the active values are not of this order's target\n")
		} else {
			fprintf(out, "target: %s, the setup of the active values; approvers of its locked version %d\n", a.setup.SignerName, a.ref.version)
			fprintf(out, "target signing_mode = %s\n", a.setup.SigningMode)
			if err := setupwire.CheckThresholdOn(a.setup, int(b.T), int(b.N)); err != nil {
				fprintf(out, "WARNING %s: its runner refuses this order: %v\n", a.setup.SignerName, err)
			}
			// What import-draft printed to the drafter, for each approver
			// before sign.
			if single && a.setup.Platform.Platform == setupwire.PlatformGCP {
				fprintf(out, "WARNING %s: 1 of 1 on GCP: %s\n", a.setup.SignerName, setupwire.UnsafeSingleKeyWarning)
			}
			if single && singlekey.OnAzure(a.setup) {
				fprintf(out, "%s\n", singlekey.WarningLine(a.setup.SignerName))
			}
		}
	}
	if signed != nil {
		for _, ap := range signed.Approvals {
			fprintf(out, "approver_signature position %d\n", ap.Position)
		}
		if a != nil {
			if err := signed.Verify(&a.locked.Approvers); err != nil {
				return fmt.Errorf("signatures: %w", err)
			}
			fprintf(out, "signatures: complete and valid against the approver set %s in force\n", hex8(a.locked.Approvers.Hash()))
		}
	}
	return nil
}

// optionalSetupActive loads activePath, or path.active when it exists.
func optionalSetupActive(path, activePath string) (*orderActive, error) {
	p := activePath
	if p == "" {
		p = path + ".active"
		if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
	}
	return loadSetupActive(p)
}

// ---- import ----

// share is one line of the shares file.
type share struct {
	line   int // line number in the file, from 1
	pubkey cloud.Pubkey
	index  uint64
	secret [32]byte
	// sharePub, if set, is what the secret's public key must be.
	sharePub cloud.Pubkey
	// markKey, if set, is the key a dv_share runner lists the share under
	// and the slashing protection file names it by: the share's own key,
	// for a share filed under its group key (fileDVShares).
	markKey cloud.Pubkey
}

// readShares reads the shares file: one share per line, either
//
//	0x<validator pubkey> <validator index, or - when unknown> 0x<share secret>
//
// or the line of a seed file,
//
//	0x<share secret> 0x<validator pubkey> <validator index> 0x<share pubkey>
//
// whose share pubkey must be the secret's. The file holds secrets, so it
// must be a regular file of mode 0600 or stricter, like an approver key.
// The secrets are decoded from the file's bytes straight into the shares,
// with no string in between, and the shares slice is sized up front: an
// append that grew it would leave secrets in the old array. Errors name
// the line and the field but never show a field: a damaged line can put
// the secret in any of them.
func readShares(path string) ([]share, error) {
	if err := adminapprover.CheckPrivateFile(path); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	out := make([]share, 0, bytes.Count(data, []byte{'\n'})+1)
	fail := func(n int, format string, a ...any) ([]share, error) {
		for i := range out {
			clear(out[i].secret[:])
		}
		return nil, fmt.Errorf("%s:%d: "+format, append([]any{path, n}, a...)...)
	}
	for n, rest := 1, data; len(rest) > 0; n++ {
		line, more, _ := bytes.Cut(rest, []byte{'\n'})
		rest = more
		l, _, _ := bytes.Cut(line, []byte{'#'})
		f := bytes.Fields(l)
		if len(f) == 0 {
			continue
		}
		var pkField, indexField, secField, sharePub []byte
		switch len(f) {
		case 3:
			pkField, indexField, secField = f[0], f[1], f[2]
		case 4:
			secField, pkField, indexField, sharePub = f[0], f[1], f[2], f[3]
		default:
			return fail(n, "want pubkey, index and secret")
		}
		out = out[:len(out)+1]
		s := &out[len(out)-1]
		s.line, s.index = n, cloud.IndexUnknown
		if err := s.pubkey.UnmarshalText(pkField); err != nil {
			return fail(n, "pubkey: %w", err)
		}
		if string(indexField) != "-" {
			i, err := strconv.ParseUint(string(indexField), 10, 64)
			if err != nil {
				return fail(n, "index: want a decimal number or -")
			}
			s.index = i
		}
		if sharePub != nil {
			if err := s.sharePub.UnmarshalText(sharePub); err != nil {
				return fail(n, "share pubkey: %w", err)
			}
		}
		sec := bytes.TrimPrefix(secField, []byte("0x"))
		if len(sec) != 2*len(s.secret) {
			return fail(n, "secret: want 32 bytes of hex")
		}
		if _, err := hex.Decode(s.secret[:], sec); err != nil {
			return fail(n, "secret: want 32 bytes of hex")
		}
	}
	return out, nil
}

// checkShareIndex refuses the shares of another signer: under an import
// order, every share that the split file knows must be the share of the
// order's index, the public key of the commitments at that index. It runs
// before the runner is dialed, so a wrong file is refused with nothing
// sealed and nothing sent. The runner makes the same check inside the
// TEE; this one keeps the share out of it.
func checkShareIndex(sharesPath string, shares []share, split *splitFile, o *importorder.Order) error {
	for i := range shares {
		s := &shares[i]
		comm, ok := split.commitmentsOf(s.pubkey)
		if !ok {
			continue // reported in the import loop, as before
		}
		sp, err := core.PubkeyOf(&s.secret)
		if err != nil {
			continue // reported in the import loop
		}
		want, err := threshold.FeldmanEval(comm, uint64(o.Body.ShareIndex))
		if err != nil {
			return fmt.Errorf("commitments of %s: %w", s.pubkey, err)
		}
		if want == sp {
			continue
		}
		which := "not a share"
		for x := 1; x <= int(o.Body.N); x++ {
			if p, err := threshold.FeldmanEval(comm, uint64(x)); err == nil && p == sp {
				which = fmt.Sprintf("share %d", x)
				break
			}
		}
		return fmt.Errorf("%s:%d is %s of validator %s, the order is for share index %d; nothing sent",
			sharesPath, s.line, which, s.pubkey, o.Body.ShareIndex)
	}
	return nil
}

// chainOf reads a runner's setup file, or the -config file of a runner
// without a setup, and returns its genesis_validators_root, the
// setup_hash such a runner reports (the setup's hash, or the SHA-256 of the
// -config file) and the setup, nil for a -config file.
func chainOf(path string) (cloud.Root, [32]byte, *setupwire.Setup, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return cloud.Root{}, [32]byte{}, nil, err
	}
	if s, err := setupwire.DecodeSetup(raw); err == nil {
		h, err := setupwire.SetupHash(raw)
		if err != nil {
			return cloud.Root{}, [32]byte{}, nil, fmt.Errorf("%s: %w", path, err)
		}
		return cloud.Root(s.Chain.GenesisValidatorsRoot), h, s, nil
	}
	cfg, _, err := core.LoadConfig(path)
	if err != nil {
		return cloud.Root{}, [32]byte{}, nil, fmt.Errorf("%s: neither a setup file nor a signer config: %w", path, err)
	}
	return cfg.GenesisValidatorsRoot, sha256.Sum256(raw), nil, nil
}

func cmdImport(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("import", flag.ContinueOnError)
	cf := addClusterFlags(fs)
	target := fs.String("signer", "", "the signer of cluster.json that takes the shares")
	connPath := fs.String("conn", "", "in place of -cluster and -signer: the runner's connection file (cloud.json), for a runner outside a cluster.json")
	orderPath := fs.String("order", "", "the signed import order (import.signed); a runner with a setup takes no share without one")
	sharesPath := fs.String("shares", "", "the shares file: one share per line, mode 0600")
	commPath := fs.String("commitments", "", "with -order: the split file of import-draft, for each validator's commitments")
	skip := fs.Bool("skip-loaded", false, "leave out the shares whose validator the runner holds already")
	icPath := fs.String("interchange", "", "EIP-3076 slashing protection file (format 5): each share goes in with its validator's maxima, so the runner refuses everything at or below them")
	chainPath := fs.String("setup", "", "with -conn: the runner's setup file, or with -interchange the -config file of a runner without a setup; "+
		"required for any verifier but dev, and the image that cloud.json pins must be on its approved list; "+
		"with -interchange the runner must report its hash, and the file's genesis_validators_root must be the interchange file's (with -cluster it is the member's setup)")
	updatesPath := fs.String("updates", "", "with -setup: the folder of the cluster's signed updates, whose locked updates extend the approved image list")
	allowAzureSingle := fs.Bool(singlekey.AzureFlag, false, "confirm an import to a single-node (1 of 1) Azure signer; UNSAFE: "+singlekey.AzureWarning)
	if err := fs.Parse(args); err != nil {
		return err
	}
	byCluster := *cf.path != "" || *target != ""
	if fs.NArg() != 0 || *sharesPath == "" || byCluster == (*connPath != "") || byCluster && (*cf.path == "" || *target == "") ||
		(*orderPath == "") != (*commPath == "") || *chainPath != "" && byCluster || *updatesPath != "" && *chainPath == "" {
		return errors.New("usage: signer-admin import (-cluster cluster.json -signer NAME | -conn cloud.json [-setup FILE [-updates DIR]]) " +
			"[-order import.signed -commitments FILE] -shares FILE [-interchange FILE] [-skip-loaded] [-allow-azure-unsafe-single-key]")
	}
	// The shares file is plaintext: no core dumps from here on.
	if err := lockdown.Secrets(os.Stderr); err != nil {
		return err
	}
	var (
		name  string
		setup *[32]byte
		dial  func() (*runnerclient.Client, error)
		clID  [32]byte
		// For -interchange: the runner's chain and the setup_hash the runner
		// must report for it.
		gvr       cloud.Root
		gvrOfHash [32]byte
		// mode is the target's signing_mode, 0 if no setup says it.
		mode setupwire.SigningMode
	)
	if byCluster {
		*cf.only = *target
		c, err := cf.load()
		if err != nil {
			return err
		}
		m := c.members[0]
		name, setup, clID = m.name, &m.setupHash, m.setup.ClusterID
		gvr, gvrOfHash = cloud.Root(m.setup.Chain.GenesisValidatorsRoot), m.setupHash
		mode = m.setup.SigningMode
		// A whole key goes to an Azure signer only on the operator's
		// acceptance (package singlekey), whoever drafted the order.
		if err := singlekey.CheckOrder(m.setup, m.name, *allowAzureSingle); err != nil {
			return err
		}
		if singlekey.OnAzure(m.setup) {
			fprintf(out, "%s\n", singlekey.WarningLine(m.name))
		}
		dial = func() (*runnerclient.Client, error) { return connectAdmin(m, *cf.timeout) }
	} else {
		conn, err := loadConn(*connPath)
		if err != nil {
			return err
		}
		name = conn.Address
		if *icPath != "" && *chainPath == "" {
			return errors.New("-conn with -interchange needs -setup: the runner's setup file, or its -config file if it runs without a setup")
		}
		var s *setupwire.Setup
		if *chainPath != "" {
			if gvr, gvrOfHash, s, err = chainOf(*chainPath); err != nil {
				return err
			}
		}
		// The setup holds the image pin and the trust anchor of cloud.json
		// to the approvers' list, as for a member. Without one only the dev
		// verifier goes on.
		// The order binds the share to that setup: it must name the setup's
		// hash and cluster (checked below), and a runner of another setup
		// refuses it.
		switch {
		case s != nil:
			if err := singlekey.CheckOrder(s, s.SignerName, *allowAzureSingle); err != nil {
				return err
			}
			if singlekey.OnAzure(s) {
				fprintf(out, "%s\n", singlekey.WarningLine(s.SignerName))
			}
			if *updatesPath != "" {
				if _, err := os.Stat(*updatesPath); err != nil {
					return fmt.Errorf("-updates: %w", err)
				}
			}
			v, err := admincluster.CheckConn(conn, s, *updatesPath, now())
			if err != nil {
				return fmt.Errorf("%s: %w", *connPath, err)
			}
			if conn.Attestation.Verifier != runnerclient.VerifierDev {
				if *orderPath == "" {
					return fmt.Errorf("%s: verifier %s: -conn needs -order, an import order for the -setup file, so the share goes to a runner of that setup only (refusing)",
						*connPath, conn.Attestation.Verifier)
				}
				if *updatesPath == "" {
					fprintf(out, "%s: checked against the setup's own list, locked version 0 (no -updates)\n", *connPath)
				} else {
					fprintf(out, "%s: the image pin is on the approved list of locked version %d\n", *connPath, v)
				}
			}
			setup, clID, mode = &gvrOfHash, s.ClusterID, s.SigningMode
		case conn.Attestation.Verifier != runnerclient.VerifierDev:
			return fmt.Errorf("%s: verifier %s: -conn needs -setup, the runner's setup file, to check the image that cloud.json pins against the approvers' list (refusing)",
				*connPath, conn.Attestation.Verifier)
		}
		dial = func() (*runnerclient.Client, error) { return conn.New(runnerclient.WithTimeout(*cf.timeout)) }
	}
	var (
		raw   []byte
		o     *importorder.Order
		split *splitFile
		err   error
	)
	if *orderPath != "" {
		if raw, err = os.ReadFile(*orderPath); err != nil {
			return err
		}
		if o, err = importorder.Decode(raw); err != nil {
			return fmt.Errorf("%s: %w", *orderPath, err)
		}
		if setup != nil && (o.Body.Target != *setup || o.Body.ClusterID != clID) {
			return fmt.Errorf("%s is an import order for setup %s, %s runs setup %s", *orderPath, hex8(o.Body.Target), name, hex8(*setup))
		}
		if split, err = readSplit(*commPath); err != nil {
			return err
		}
		if split.T != o.Body.T || split.N != o.Body.N {
			return fmt.Errorf("%s is a %d of %d split, the order names %d of %d", *commPath, split.T, split.N, o.Body.T, o.Body.N)
		}
	}
	var ic *interchange
	if *icPath != "" {
		if ic, err = loadInterchange(*icPath); err != nil {
			return err
		}
		fprintf(out, "interchange %s: %d validators, genesis_validators_root %s\n", *icPath, len(ic.marks), ic.gvr)
		// History of another chain says nothing about this one, and its
		// maxima would set the runner's floor for this chain.
		if ic.gvr != gvr {
			return fmt.Errorf("%s: genesis_validators_root %s is not the runner's chain %s (refusing)", *icPath, ic.gvr, gvr)
		}
	}
	shares, err := readShares(*sharesPath)
	if err != nil {
		return err
	}
	defer func() {
		for i := range shares {
			clear(shares[i].secret[:])
		}
	}()
	if o != nil {
		n, err := fileDVShares(shares, split, o.Body.ShareIndex, mode == setupwire.SigningModeDVShare)
		if err != nil {
			return err
		}
		if n > 0 {
			fprintf(out, "%d shares named by their own key are shares %d of split validators: filed under the validator key, sent with their own key as share_pubkey (dv_share)\n", n, o.Body.ShareIndex)
		}
		if err := checkShareIndex(*sharesPath, shares, split, o); err != nil {
			return err
		}
	}
	// A key named twice: the runner answers such a batch as it answers a
	// key that another request is adding, which says nothing about the
	// file. Refused here, before anything is sent.
	lineOf := map[cloud.Pubkey]int{}
	for i := range shares {
		for _, pk := range []cloud.Pubkey{shares[i].pubkey, shares[i].markKey} {
			if pk == (cloud.Pubkey{}) {
				continue
			}
			if l, twice := lineOf[pk]; twice && l != shares[i].line {
				return fmt.Errorf("%s: lines %d and %d name the same key %s (refusing; nothing was sent)", *sharesPath, l, shares[i].line, pk)
			}
			lineOf[pk] = shares[i].line
		}
	}

	cl, err := dial()
	if err != nil {
		return err
	}
	defer cl.Close()
	// The role first: a connection without the admin role is refused before
	// any share is sealed.
	ctx, cancel := context.WithTimeout(context.Background(), *cf.timeout)
	r, err := admincluster.Probe(ctx, cl.Client)
	cancel()
	if err != nil {
		return fmt.Errorf("%s: probe: %w", name, err)
	}
	if !r.OK() {
		return fmt.Errorf("%s: %s", name, r)
	}
	if ic != nil {
		// The chain compared above is the runner's only if the runner runs
		// the setup or -config file it came from.
		ctx, cancel := context.WithTimeout(context.Background(), *cf.timeout)
		st, err := cl.SetupState(ctx, cl.Verify)
		cancel()
		if err != nil {
			return fmt.Errorf("%s: setup state: %w", name, err)
		}
		if st.SetupHash != gvrOfHash {
			return fmt.Errorf("%s: the runner reports setup %s, the chain of the interchange check is that of %s (refusing)",
				name, fullHex(st.SetupHash), fullHex(gvrOfHash))
		}
	}
	held := map[cloud.Pubkey]bool{}
	if *skip {
		ctx, cancel := context.WithTimeout(context.Background(), *cf.timeout)
		keys, err := cl.PublicKeys(ctx)
		cancel()
		if err != nil {
			return fmt.Errorf("%s: public keys: %w", name, err)
		}
		for _, k := range keys {
			held[k.Pubkey] = true
		}
	}
	ac := remoteadmin.Wrap(cl.Client)
	failed := false
	start, imported, skipped := time.Now(), 0, 0
	// How each share's request ended, for the shares that did not end as
	// imported: a refusal tells what that request did, not what the runner
	// holds, so the runner's key list is read for them below.
	ends := make([]shareEnd, len(shares))
	var batchOf []int // batch[i] is shares[batchOf[i]]
	// The shares to send, each with its secret, as IMPORT_SHARES_SEALED
	// takes them: under one order, in batches, if the runner knows it.
	var (
		batch   []cloud.SealedImportRequest
		secrets [][32]byte
	)
	defer clear(secrets)
	ctx, cancel = context.WithTimeout(context.Background(), *cf.timeout)
	batched, err := ac.BatchImport(ctx)
	cancel()
	if err != nil {
		return fmt.Errorf("%s: batch import probe: %w", name, err)
	}
	for i := range shares {
		s := &shares[i] // not a copy of the secret
		// A dv_share runner lists the share under its own key.
		if held[s.pubkey] || s.markKey != (cloud.Pubkey{}) && held[s.markKey] {
			skipped++
			continue
		}
		sp, err := core.PubkeyOf(&s.secret)
		if err != nil || s.sharePub != (cloud.Pubkey{}) && sp != s.sharePub {
			failed = true
			fprintf(out, "%s %s: the share is not a valid BLS secret key of its share pubkey\n", name, s.pubkey)
			continue
		}
		extra := &cloud.SealedImportRequest{}
		if o != nil {
			comm, ok := split.commitmentsOf(s.pubkey)
			if !ok {
				failed = true
				fprintf(out, "%s %s: not in the split file, not sent\n", name, s.pubkey)
				continue
			}
			extra = &cloud.SealedImportRequest{Order: raw, T: o.Body.T, N: o.Body.N, ShareIndex: o.Body.ShareIndex, Commitments: comm}
		}
		req := cloud.ImportShareRequest{Pubkey: s.pubkey, Secret: s.secret, Index: s.index}
		if ic != nil {
			mk := s.pubkey
			if s.markKey != (cloud.Pubkey{}) {
				mk = s.markKey
			}
			if req.Interchange, err = ic.markOf(mk); err != nil {
				failed = true
				fprintf(out, "%s %s: %v, not sent\n", name, s.pubkey, err)
				continue
			}
			if w := req.Interchange; w == nil {
				fprintf(out, "%s %s: interchange: no signed history for this validator\n", name, s.pubkey)
			} else {
				fprintf(out, "%s %s: interchange maxima block_slot %d (%t) source %d target %d (%t)\n", name, s.pubkey,
					w.BlockSlot, w.HasBlock, w.SourceEpoch, w.TargetEpoch, w.HasAttestation)
			}
		}
		if batched {
			extra.Pubkey, extra.SharePubkey, extra.Index, extra.Interchange, extra.Order = s.pubkey, sp, s.index, req.Interchange, nil
			batch, secrets, batchOf = append(batch, *extra), append(secrets, s.secret), append(batchOf, i)
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), *cf.timeout)
		k, err := ac.ImportShareSealedWith(ctx, &req, sp, cl.Verify, extra)
		cancel()
		if err != nil {
			failed = true
			if remoteadmin.OutcomeUnknown(err) {
				ends[i] = endOpen
				fprintf(out, "%s %s may be imported: %s\n", name, s.pubkey, remoteadmin.UnknownWhy(err, "share"))
				continue
			}
			ends[i] = endRefused
			fprintf(out, "%s %s refused, this request stored nothing: %v\n", name, s.pubkey, err)
			continue
		}
		imported++
		if len(shares) <= 16 {
			fprintf(out, "%s imported %s share_pubkey %s index %d (sealed to the attested import key)\n", name, k.Pubkey, k.SharePubkey, k.Index)
		}
	}
	if len(batch) > 0 {
		n, failedLen, open, err := importBatches(ac, cl, raw, batch, secrets, *cf.timeout, out, name, len(shares) <= 16)
		imported += n
		if err != nil {
			failed = true
			fprintf(out, "%s: %v\n", name, err)
			for j, i := range batchOf[n:] {
				switch {
				case j >= failedLen:
					ends[i] = endUnsent
				case open:
					ends[i] = endOpen
				default:
					ends[i] = endRefused
				}
			}
		}
	}
	// What the runner holds comes from the runner: its key list, read
	// after the requests. A stored record that is not loaded is not on it.
	var pending []int
	for i, e := range ends {
		if e != endDone {
			pending = append(pending, i)
		}
	}
	found, counts := 0, map[shareEnd]int{}
	if len(pending) > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), *cf.timeout)
		keys, err := cl.PublicKeys(ctx)
		cancel()
		now := map[cloud.Pubkey]bool{}
		for _, k := range keys {
			now[k.Pubkey] = true
		}
		if err != nil {
			fprintf(out, "%s: the runner's key list (PUBLIC_KEYS) could not be read (%v): which of these keys the runner holds loaded is not known\n", name, err)
		}
		unlisted := 0
		for _, i := range pending {
			s := &shares[i]
			switch {
			case now[s.pubkey] || s.markKey != (cloud.Pubkey{}) && now[s.markKey]:
				found++
				fprintf(out, "%s loaded in this runner %s\n", name, s.pubkey)
				continue
			case ends[i] == endOpen && err != nil:
				fprintf(out, "%s maybe imported %s\n", name, s.pubkey)
			case ends[i] == endOpen:
				fprintf(out, "%s maybe imported %s: not in the runner's key list\n", name, s.pubkey)
			default:
				unlisted++
			}
			counts[ends[i]]++
		}
		switch {
		case err != nil:
		case unlisted == 1:
			fprintf(out, "%s: 1 key of a refused or unsent request is not in the runner's key list\n", name)
		case unlisted > 1:
			fprintf(out, "%s: %d keys of refused or unsent requests are not in the runner's key list\n", name, unlisted)
		}
	}
	sum := fmt.Sprintf("imported %d shares, skipped %d already held", imported, skipped)
	for _, c := range []struct {
		n    int
		what string
	}{{found, "found loaded in the runner"}, {counts[endOpen], "maybe imported"}, {counts[endRefused], "refused"}, {counts[endUnsent], "not sent"}} {
		if c.n > 0 {
			sum += fmt.Sprintf(", %d %s", c.n, c.what)
		}
	}
	fprintf(out, "%s: %s, in %s\n", name, sum, time.Since(start).Round(time.Millisecond))
	if n := len(pending) - found; n > 0 {
		fprintf(out, "%s: %s\n", name, pendingRule(n))
	}
	if failed {
		return errReported
	}
	return nil
}

// shareEnd is how the request of a share ended.
type shareEnd int

const (
	endDone    shareEnd = iota // imported, skipped, or not sent for a fault of the file
	endOpen                    // the answer leaves open whether the runner stored it
	endRefused                 // refused, the request stored nothing
	endUnsent                  // not sent: a batch before it failed
)

// importBatches seals the shares of batch to the runner's import key and
// sends them in IMPORT_SHARES_SEALED requests under order, one after
// another, until one fails. Each request is stored all or none. It
// returns how many shares the runner took; each one if list is set. After
// a failed request, failedLen is its number of shares, and open says that
// its answer leaves open whether the runner stored them
// (remoteadmin.OutcomeUnknown); the shares after it were not sent.
func importBatches(ac *remoteadmin.Client, cl *runnerclient.Client, order []byte, batch []cloud.SealedImportRequest, secrets [][32]byte,
	timeout time.Duration, out io.Writer, name string, list bool) (done, failedLen int, open bool, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	batches, err := ac.SealBatches(ctx, order, batch, secrets, cl.Verify)
	cancel()
	if err != nil {
		return 0, 0, false, fmt.Errorf("seal the shares, none was sent: %w", err)
	}
	for i, b := range batches {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		keys, err := ac.ImportBatch(ctx, order, b)
		cancel()
		// after says that the shares behind a failed batch were not sent.
		after := ""
		switch rest := len(batch) - done - len(b); {
		case rest == 1:
			after = "; the 1 share after it was not sent"
		case rest > 1:
			after = fmt.Sprintf("; the %d shares after it were not sent", rest)
		}
		head := fmt.Sprintf("batch %d of %d (%d shares, from %s)", i+1, len(batches), len(b), b[0].Pubkey)
		if len(b) == 1 {
			head = fmt.Sprintf("batch %d of %d (1 share, from %s)", i+1, len(batches), b[0].Pubkey)
		}
		switch {
		case remoteadmin.StoredBefore(err):
			// The runner names the first such key only, so every key of
			// the batch counts.
			return done, len(b), true, fmt.Errorf("%s was not written: the runner's store holds a record of one of its keys from an earlier request, not loaded (%w). "+
				"Sending them again changes nothing: the stored records load at a start of the runner, once the cause of the failed load is gone (its log names it)%s",
				head, err, after)
		case remoteadmin.OutcomeUnknown(err):
			return done, len(b), true, fmt.Errorf("%s may be imported: %s%s", head, remoteadmin.UnknownWhy(err, "shares"), after)
		case err != nil:
			return done, len(b), false, fmt.Errorf("%s refused, this request stored nothing: %w%s", head, err, after)
		}
		for _, k := range keys {
			if list {
				fprintf(out, "%s imported %s share_pubkey %s index %d (sealed to the attested import key, batch %d)\n", name, k.Pubkey, k.SharePubkey, k.Index, i+1)
			}
		}
		done += len(keys)
	}
	return done, 0, false, nil
}

// pendingRule is what the operator does with n shares that did not end as
// imported and that the runner's key list does not show. The ban on other
// signers has no end: the two ways to finish (the key list shows the key,
// an import with -skip-loaded ends clean) both mean that this runner
// holds the key.
func pendingRule(n int) string {
	head, ban := fmt.Sprintf("%d shares did not end as imported", n), "These shares belong to this signer only: give them to no other signer and start no other signer that holds them"
	keys, these := "these keys", "these shares"
	if n == 1 {
		head, ban = "1 share did not end as imported", "This share belongs to this signer only: give it to no other signer and start no other signer that holds it"
		keys, these = "this key", "this share"
	}
	return head + ". Keep the shares file. " + ban + ". " +
		"A stored record can be missing from the key list until a start of the runner loads it, so a key the list lacks is not proven absent. " +
		"To finish here: remove the reason the runner gave, restart the runner if a share is maybe imported, and run import again with -skip-loaded. " +
		"The import is done when it ends with no maybe imported, refused or not sent line. " +
		"The other signers of a threshold cluster still take their own shares of " + keys + ". " +
		"If " + these + ` must go to another signer after all, follow "Shares that must go to another signer" in signer-admin/README.md first.`
}

// ---- sign and assemble of import orders ----

// signKind signs an import order body.
func signKind(out io.Writer, path string, raw []byte, key adminapprover.Signer, hashed bool, outPath string) error {
	b, err := importorder.DecodeBody(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	// What show printed for a 1 of 1 order to an Azure signer, once more
	// where the approver signs. Only a warning: assemble and import hold
	// the rule (package singlekey), and sign works without the active values.
	if a, err := optionalSetupActive(path, ""); err == nil && a != nil && singlekey.OnAzure(a.setup) {
		if h, _ := a.setup.Hash(); h == b.Target {
			fprintf(out, "%s\n", singlekey.WarningLine(a.setup.SignerName))
		}
	}
	ctx, hash := setupwire.CtxImportOrder, importorder.Hash(raw)
	what := fmt.Sprintf("import order of %d validators for setup %s", len(b.Validators), hex8(b.Target))
	sig, err := adminapprover.Sign(key, ctx, hashed, raw)
	if err != nil {
		return err
	}
	s := &sigFile{bodyHash: hash, key: adminapprover.Key(key), sig: sig, context: ctx.String(), hashed: hashed}
	if outPath == "" {
		outPath = fmt.Sprintf("%s.%s.sig", path, hex.EncodeToString(s.key[:4]))
	}
	if err := os.WriteFile(outPath, s.format(), 0o644); err != nil {
		return err
	}
	fprintf(out, "signed %s, sha256 %s, %s form, with key %s\nwrote %s\n", what, fullHex(hash), adminapprover.Form(hashed), hex.EncodeToString(s.key[:]), outPath)
	return nil
}

// collect checks signature files against hash and the set, and returns the
// approvals in ascending positions.
func collect(sigs []string, hash [32]byte, set *setupwire.ApproverSet, ctx setupwire.Context, body []byte) ([]setupwire.Approval, error) {
	approvals := map[int][64]byte{}
	for _, p := range sigs {
		s, err := parseSigFile(p)
		if err != nil {
			return nil, err
		}
		if s.bodyHash != hash {
			return nil, fmt.Errorf("%s signs %s, not this one (%s)", p, hex8(s.bodyHash), hex8(hash))
		}
		if !setupwire.VerifyApproval(s.key, ctx, s.sig, body) {
			return nil, fmt.Errorf("%s: the signature does not verify", p)
		}
		pa := position(set.Keys, s.key)
		if pa < 0 {
			return nil, fmt.Errorf("%s: key %s is not an approver in force", p, hex.EncodeToString(s.key[:]))
		}
		approvals[pa] = s.sig
	}
	var out []setupwire.Approval
	for p := range len(set.Keys) {
		if sig, ok := approvals[p]; ok {
			out = append(out, setupwire.Approval{Position: uint8(p), Signature: sig})
		}
	}
	return out, nil
}

func assembleKind(out io.Writer, path string, raw []byte, activePath string, sigs []string, outPath string, allowAzureSingle bool) error {
	a, err := loadSetupActive(activePath)
	if err != nil {
		return err
	}
	set := &a.locked.Approvers
	b, err := importorder.DecodeBody(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if h, _ := a.setup.Hash(); h != b.Target {
		return fmt.Errorf("%s: the active values are not of the order's target", activePath)
	}
	// The signed order is what a runner takes, so a 1 of 1 order to an
	// Azure signer is assembled only on the operator's acceptance, also
	// when another tool drafted it (package singlekey).
	if err := singlekey.CheckOrder(a.setup, a.setup.SignerName, allowAzureSingle); err != nil {
		return err
	}
	if singlekey.OnAzure(a.setup) {
		fprintf(out, "%s\n", singlekey.WarningLine(a.setup.SignerName))
	}
	approvals, err := collect(sigs, importorder.Hash(raw), set, setupwire.CtxImportOrder, raw)
	if err != nil {
		return err
	}
	if len(approvals) < int(set.ApprovalsNeeded) {
		return fmt.Errorf("%d of the approvers in force signed, approvals_needed is %d: %d more needed", len(approvals), set.ApprovalsNeeded,
			int(set.ApprovalsNeeded)-len(approvals))
	}
	o := &importorder.Order{Body: *b, Approvals: approvals}
	if err := o.Verify(set); err != nil {
		return err
	}
	enc, err := o.Encode()
	if err != nil {
		return err
	}
	outPath = cmpOr(outPath, "import.signed")
	if err := os.WriteFile(outPath, enc, 0o644); err != nil {
		return err
	}
	fprintf(out, "import order for setup %s: %d approvers (k %d)\nwrote %s\n", hex8(b.Target), len(approvals), set.ApprovalsNeeded, outPath)
	return nil
}

// ---- the signing messages, for show ----

// printSigning names both messages an approver may sign for raw, so an
// approver can compare them over a second channel: the direct form and
// the hashed form.
func printSigning(out io.Writer, raw []byte) {
	ctx, body, ok := signingInput(raw)
	if !ok {
		return
	}
	direct := setupwire.ApprovalMessage(ctx, false, body)
	d := sha256.Sum256(direct)
	hc, _ := setupwire.HashedContext(ctx)
	fprintf(out, "signing message, direct form: %s and the body, %d bytes, sha256 %s\n", ctx, len(direct), fullHex(d))
	fprintf(out, "signing message, hashed form (sign -hashed): sha256 of %s and sha256 %s, the 32 bytes %s\n", hc, fullHex(d),
		fullHex([32]byte(setupwire.ApprovalMessage(ctx, true, body))))
}

// signingInput is the approver context and the signed body of any file
// show reads.
func signingInput(raw []byte) (setupwire.Context, []byte, bool) {
	if len(raw) == 0 {
		return setupwire.Context{}, nil, false
	}
	switch {
	case isImportFile(raw):
		if _, body, _, err := readImport(raw); err == nil {
			return setupwire.CtxImportOrder, body, true
		}
	case raw[0] == 'U':
		if u, err := setupwire.DecodeUpdate(raw); err == nil {
			if h, err := u.Body.Header(); err == nil {
				return setupwire.CtxConfigUpdate, h, true
			}
		}
	default:
		if b, err := setupwire.DecodeUpdateBody(raw); err == nil {
			if h, err := b.Header(); err == nil {
				return setupwire.CtxConfigUpdate, h, true
			}
		}
	}
	return setupwire.Context{}, nil, false
}
