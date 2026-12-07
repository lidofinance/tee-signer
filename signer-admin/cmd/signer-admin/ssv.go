package main

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"golang.org/x/crypto/sha3"

	"github.com/lidofinance/tee-signer/governance/setupwire"
	adminapprover "github.com/lidofinance/tee-signer/signer-admin/approver"
	"github.com/lidofinance/tee-signer/signer-admin/internal/lockdown"
	remoteadmin "github.com/lidofinance/tee-signer/signer-admin/remote/admin"
	"github.com/lidofinance/tee-signer/signer-core/core"
	cloud "github.com/lidofinance/tee-signer/signer-protocol"
)

// ---- SSV: the operator key and the split of a keyshares file ----
//
// An ssv_share signer behind an SSV node holds the operator's share of each
// validator and the operator's RSA key (gateway ssv_api). ssv-operator-key
// imports the key; ssv-split checks a keyshares file (ssv-keys, SSV DKG)
// and writes the split file of the import. In a keyshares file each
// validator's shares data is the validator key's signature over the owner
// and its nonce (96 bytes), the n share public keys (48 bytes each) and
// the n shares encrypted to the operators' RSA keys, in the order of the
// operator IDs; a share's x coordinate is its operator's ID, and t is
// n - (n - 1) / 3. No tool here decrypts a share: import -keyshares sends
// the operator's as the file holds it, and the runner opens it with the
// operator key. import-draft -keyshares, chain-export -keyshares and
// dv-exit -keyshares read the same file.

// maxSSVOperators is the largest cluster the SSV network runs (4, 7, 10 or
// 13 operators).
const maxSSVOperators = 13

// readOperatorKey reads an SSV operator key: ssv-node's encrypted keystore
// (generate-operator-keys --password-file: the EIP-2335 crypto at the top
// level over the PEM) with its password file, base64 of the PEM block RSA
// PRIVATE KEY, or the PEM itself. It returns the key and its PKCS #1 DER,
// which the caller clears.
func readOperatorKey(path, passwordFile string) (*rsa.PrivateKey, []byte, error) {
	if err := adminapprover.CheckPrivateFile(path); err != nil {
		return nil, nil, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	defer clear(raw)
	data := bytes.TrimSpace(raw)
	switch {
	case bytes.HasPrefix(data, []byte("{")):
		if passwordFile == "" {
			return nil, nil, fmt.Errorf("%s is an encrypted keystore: -password-file is required", path)
		}
		if err := adminapprover.CheckPrivateFile(passwordFile); err != nil {
			return nil, nil, err
		}
		pw, err := os.ReadFile(passwordFile)
		if err != nil {
			return nil, nil, err
		}
		defer clear(pw)
		var c keystoreCrypto
		if err := json.Unmarshal(data, &c); err != nil {
			return nil, nil, fmt.Errorf("%s: %w", path, err)
		}
		if data, err = c.open(bytes.TrimSpace(pw), 0); err != nil {
			return nil, nil, fmt.Errorf("%s: %w", path, err)
		}
		defer clear(data)
	case !bytes.HasPrefix(data, []byte("-----BEGIN")):
		dec := make([]byte, base64.StdEncoding.DecodedLen(len(data)))
		defer clear(dec)
		n, err := base64.StdEncoding.Decode(dec, data)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: not an SSV operator key (keystore, base64 PEM or PEM)", path)
		}
		data = dec[:n]
	}
	blk, _ := pem.Decode(data)
	if blk == nil || blk.Type != "RSA PRIVATE KEY" {
		return nil, nil, fmt.Errorf("%s: want a PEM block of type RSA PRIVATE KEY", path)
	}
	k, err := x509.ParsePKCS1PrivateKey(blk.Bytes)
	if err != nil {
		clear(blk.Bytes)
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	return k, blk.Bytes, nil
}

// operatorPublicText is the operator public key as the SSV network shows
// it: base64 of the PEM block RSA PUBLIC KEY over the PKIX DER.
func operatorPublicText(der []byte) string {
	return base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: der}))
}

func cmdSSVOperatorKey(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("ssv-operator-key", flag.ContinueOnError)
	cf := addClusterFlags(fs)
	target := fs.String("signer", "", "the ssv_share signer of cluster.json that takes the key")
	keyPath := fs.String("operator-key", "", "the SSV operator key: ssv-node's encrypted keystore, base64 PEM or PEM")
	pwPath := fs.String("password-file", "", "the password file of an encrypted keystore")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *target == "" || *keyPath == "" {
		return errors.New("usage: signer-admin ssv-operator-key -cluster cluster.json -signer NAME -operator-key FILE [-password-file FILE]")
	}
	if err := lockdown.Secrets(os.Stderr); err != nil {
		return err
	}
	k, der, err := readOperatorKey(*keyPath, *pwPath)
	if err != nil {
		return err
	}
	defer clear(der)
	*cf.only = *target
	c, err := cf.load()
	if err != nil {
		return err
	}
	m := c.members[0]
	if m.setup.SigningMode != setupwire.SigningModeSSVShare {
		return fmt.Errorf("%s: signing_mode = %s; the operator key goes to an ssv_share signer", m.name, m.setup.SigningMode)
	}
	cl, err := connectAdmin(m, *cf.timeout)
	if err != nil {
		return err
	}
	defer cl.Close()
	ctx, cancel := context.WithTimeout(context.Background(), *cf.timeout)
	defer cancel()
	pub, err := remoteadmin.Wrap(cl.Client).ImportOperatorKey(ctx, der, cl.Verify)
	if err != nil {
		return fmt.Errorf("%s: %w", m.name, err)
	}
	want, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		return err
	}
	if !bytes.Equal(pub, want) {
		return fmt.Errorf("%s answers another public key than the key sent", m.name)
	}
	fprintf(out, "%s holds the SSV operator key (%d bits)\npublic key: %s\n", m.name, k.N.BitLen(), operatorPublicText(pub))
	return nil
}

// keysharesFile is the part of a keyshares file that ssv-split reads.
type keysharesFile struct {
	Shares []struct {
		Data struct {
			OwnerNonce   *uint64 `json:"ownerNonce"`
			OwnerAddress string  `json:"ownerAddress"`
		} `json:"data"`
		Payload struct {
			PublicKey   cloud.Pubkey `json:"publicKey"`
			OperatorIDs []uint64     `json:"operatorIds"`
			SharesData  string       `json:"sharesData"`
		} `json:"payload"`
	} `json:"shares"`
}

// eip55 is the Ethereum address addr (hex, with or without 0x, in any
// case) in the mixed case of EIP-55: a letter is upper case where the
// Keccak-256 hash of the lower case address has a hex digit of 8 or more.
func eip55(addr string) (string, error) {
	a := []byte(strings.ToLower(strings.TrimPrefix(addr, "0x")))
	if raw, err := hex.DecodeString(string(a)); err != nil || len(raw) != 20 {
		return "", errors.New("want an address of 20 bytes of hex")
	}
	sum := keccak256(a)
	for i, c := range a {
		if c >= 'a' && sum[i/2]>>(4*uint(1-i%2))&0xf >= 8 {
			a[i] = c - 'a' + 'A'
		}
	}
	return "0x" + string(a), nil
}

func keccak256(b []byte) (r cloud.Root) {
	h := sha3.NewLegacyKeccak256()
	h.Write(b)
	h.Sum(r[:0])
	return r
}

// ownerMessage is what the validator key signs at the start of the shares
// data: Keccak-256 of "<owner address, EIP-55>:<owner nonce>". An SSV node
// skips a registration whose signature does not verify under the
// validator key (ssv eth/eventhandler, verifySignature).
func ownerMessage(owner string, nonce uint64) (cloud.Root, error) {
	addr, err := eip55(owner)
	if err != nil {
		return cloud.Root{}, fmt.Errorf("ownerAddress: %w", err)
	}
	return keccak256(fmt.Appendf(nil, "%s:%d", addr, nonce)), nil
}

// ssvSplit reads a keyshares file into a split file for the operator
// opID. For each validator of the operator it computes the commitments
// from the first t share keys at the operator IDs, checks the validator
// key and every share key against them, and checks the owner's signature
// under the validator key. It keeps the operator's share key and its
// share as the file holds it, encrypted to the operator's RSA key: it
// decrypts nothing and takes no key, and the runner opens the share
// (import -keyshares). Validators without the operator are left out;
// opID 0 keeps every validator, with no share.
func ssvSplit(path string, opID uint64) (*splitFile, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f keysharesFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	sf := &splitFile{}
	fail := func(v int, format string, a ...any) (*splitFile, error) {
		return nil, fmt.Errorf("%s: validator %d: "+format, append([]any{path, v}, a...)...)
	}
	seen := map[cloud.Pubkey]bool{}
	for i, s := range f.Shares {
		ids := s.Payload.OperatorIDs
		pos := slices.Index(ids, opID)
		if pos < 0 && opID != 0 {
			continue
		}
		if seen[s.Payload.PublicKey] {
			return fail(i+1, "%s is listed twice", s.Payload.PublicKey)
		}
		seen[s.Payload.PublicKey] = true
		n := len(ids)
		if n < 4 || n > maxSSVOperators || (n-1)%3 != 0 || !slices.IsSorted(ids) || len(slices.Compact(slices.Clone(ids))) != n || ids[0] == 0 {
			return fail(i+1, "operator IDs %v: want 4, 7, 10 or 13 distinct IDs above 0, ascending", ids)
		}
		switch {
		case sf.N == 0:
			sf.T, sf.N = uint8(n-(n-1)/3), uint8(n)
		case int(sf.N) != n:
			return fail(i+1, "%d operators, the validators before %d: run ssv-split per cluster size", n, sf.N)
		}
		data, err := hex.DecodeString(strings.TrimPrefix(s.Payload.SharesData, "0x"))
		if err != nil {
			return fail(i+1, "sharesData: want hex")
		}
		enc := (len(data) - 96 - 48*n) / n
		if enc <= 0 || len(data) != 96+(48+enc)*n {
			return fail(i+1, "sharesData of %d bytes for %d operators", len(data), n)
		}
		if s.Data.OwnerNonce == nil || s.Data.OwnerAddress == "" {
			return fail(i+1, "no data.ownerAddress and data.ownerNonce: want a keyshares file as ssv-keys or SSV DKG writes it")
		}
		msg, err := ownerMessage(s.Data.OwnerAddress, *s.Data.OwnerNonce)
		if err != nil {
			return fail(i+1, "%v", err)
		}
		if !core.Verify(s.Payload.PublicKey, msg, cloud.Signature(data[:96])) {
			return fail(i+1, "the signature in sharesData is not the validator key's over owner %s and nonce %d: an SSV node would skip this registration",
				s.Data.OwnerAddress, *s.Data.OwnerNonce)
		}
		pubs := make([]cloud.Pubkey, n)
		for j := range pubs {
			copy(pubs[j][:], data[96+48*j:])
		}
		comm, err := groupCommitments(s.Payload.PublicKey, ids, pubs, int(sf.T))
		if err != nil {
			return fail(i+1, "%v", err)
		}
		v := splitValidator{Pubkey: s.Payload.PublicKey, Commitments: comm, ids: ids}
		if pos >= 0 {
			v.sharePub, v.enc = pubs[pos], data[96+48*n+enc*pos:96+48*n+enc*(pos+1)]
		}
		sf.Validators = append(sf.Validators, v)
	}
	if len(sf.Validators) == 0 {
		return nil, fmt.Errorf("%s: no validator of operator %d", path, opID)
	}
	return sf, nil
}

// ssvShares are the shares of operator opID in the keyshares file at
// path, as import sends them to an ssv_share runner: each named by its
// validator key, with its own key, under which the runner lists it, and
// the secret still encrypted to the operator key.
func ssvShares(path string, opID uint64) ([]share, error) {
	sf, err := ssvSplit(path, opID)
	if err != nil {
		return nil, err
	}
	out := make([]share, len(sf.Validators))
	for i, v := range sf.Validators {
		out[i] = share{line: i + 1, pubkey: v.Pubkey, index: cloud.IndexUnknown, sharePub: v.sharePub, markKey: v.sharePub, enc: v.enc}
	}
	return out, nil
}

func cmdSSVSplit(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("ssv-split", flag.ContinueOnError)
	ksPath := fs.String("keyshares", "", "the keyshares file (ssv-keys or SSV DKG output)")
	opID := fs.Uint64("operator-id", 0, "this operator's SSV operator ID")
	target := fs.String("signer", "", "the ssv_share signer of cluster.json that takes this operator's shares")
	outPath := fs.String("out", "split.json", "the split file to write, for import-draft and import")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *ksPath == "" || *opID == 0 || *target == "" {
		return errors.New("usage: signer-admin ssv-split -keyshares FILE -operator-id ID -signer NAME [-out split.json]")
	}
	sf, err := ssvSplit(*ksPath, *opID)
	if err != nil {
		return err
	}
	sf.Shares = map[string]uint64{*target: *opID}
	js, err := json.MarshalIndent(sf, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(*outPath, append(js, '\n'), 0o644); err != nil {
		return err
	}
	fprintf(out, "ssv-split %s: %d validators of operator %d, %d of %d; every share key agrees with the commitments, every owner signature is the validator key's\nwrote %s (no secret: the shares stay encrypted in the keyshares file, for import -keyshares)\n",
		*ksPath, len(sf.Validators), *opID, sf.T, sf.N, *outPath)
	return nil
}
