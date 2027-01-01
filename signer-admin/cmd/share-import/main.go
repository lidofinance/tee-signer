// Command share-import is the dealer side of the sealed share import: it
// asks a runner for its attested identity, checks it, encrypts one share to
// the runner's import key (HPKE, ML-KEM-768-X25519) and sends it. The share
// is read from a file of mode 0600 or stricter or from stdin, never from the
// command line, after core dumps are turned off.
//
//	share-import -addr tcp:127.0.0.1:7100 -pubkey 0x... -index 9 -share-file share.hex -verifier dev
//
// The identity is checked with the verifier of package runnerclient, the
// one the signing client uses:
//
//	-verifier dev        the dev platform's unsigned document, for a runner
//	                     on this machine only: -addr tcp to 127.0.0.0/8, ::1
//	                     or localhost, unix:, or vsock CID 1. Refused for
//	                     any other address, with -mainnet, and for a runner
//	                     whose certificate names a prod chain
//	-verifier azure-maa  an Azure MAA token: -maa-host, -cce-policy-sha256
//	                     and, if not the ACI default, -compliance-status
//	-verifier aws-nitro  an AWS Nitro NSM document: -nitro-pcr INDEX=HEX,
//	                     repeated, with PCR0, PCR1 and PCR2 required, and
//	                     optionally -nitro-root-sha256
//	-verifier gcp-cs     a Confidential Space token: -gcp-image-digest,
//	                     -gcp-audience and -gcp-hwmodel (repeated), and
//	                     optionally -gcp-issuer, -gcp-jwks-file and
//	                     -gcp-service-account
//
// -verifier has no default and there is no way to skip the check. A setting
// of one verifier is refused with another. Any verifier but dev needs
// -setup, the runner's setup file, and takes -updates, the folder of the
// cluster's signed updates: the image the flags pin must be on the
// approvers' list, and the trust anchor must be the setup's
// (signer-admin/cluster.CheckConn). It also needs -order, an import order
// for that setup, so a runner of another setup refuses the share. A
// -updates folder that does not exist is refused. A -setup of a
// single-node (1 of 1) Azure signer needs -allow-azure-unsafe-single-key
// (signer-admin/singlekey). With -tls-cert and -tls-key the
// tool also connects over mutual TLS and binds the connection to the
// verified identity; -tls-key-pin adds a pin of the runner's TLS key.
// A runner with a setup takes a share only under an import order that k
// of its approvers signed (package importorder): -order names the file
// with the signed order (binary, as signer-admin assemble writes it), and
// -commitments the file with the validator's t public commitments of the
// split, one 0x-hex G1 point per line, commitment 0 first (the validator
// key). t, n and the share index come from the order.
//
// Without them it checks the identity only, which suits a local runner
// without TLS. Every cloud runner serves mutual TLS, so use them there. A
// Nitro runner listens on vsock with TLS that ends inside the enclave, so
// the address is the TCP port of the forwarder on the parent instance
// (-addr tcp:HOST:7100). The share leaves the tool sealed to the key in the
// verified identity, so the forwarder and the parent see ciphertext only.
package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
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
	"github.com/lidofinance/tee-signer/signer-protocol"
	"github.com/lidofinance/tee-signer/signer-protocol/remote"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "share-import:", err)
		os.Exit(1)
	}
}

// readSecret turns core dumps off and locks memory first, then reads the
// share. A share file must be readable by its owner only.
func readSecret(path string) ([32]byte, error) {
	var sk [32]byte
	if err := lockdown.Secrets(os.Stderr); err != nil {
		return sk, err
	}
	var r io.Reader = os.Stdin
	if path != "-" {
		if err := adminapprover.CheckPrivateFile(path); err != nil {
			return sk, err
		}
		f, err := os.Open(path)
		if err != nil {
			return sk, err
		}
		defer f.Close()
		r = f
	}
	b, err := io.ReadAll(io.LimitReader(r, 4096))
	if err != nil {
		return sk, err
	}
	defer clear(b)
	// Trimmed in place: no string copy of the secret.
	s := bytes.TrimPrefix(bytes.TrimSpace(b), []byte("0x"))
	if len(s) != 64 {
		return sk, errors.New("share file: want 32 bytes as hex")
	}
	if _, err := hex.Decode(sk[:], s); err != nil {
		clear(sk[:])
		return sk, errors.New("share file: not hex")
	}
	return sk, nil
}

func run() error {
	var (
		addr       = flag.String("addr", "", "runner address (tcp:, unix:, vsock:)")
		pubkeyHex  = flag.String("pubkey", "", "validator public key (0x...)")
		index      = flag.Int64("index", -1, "validator index; -1 = unbound")
		shareFile  = flag.String("share-file", "", "file with the share secret as hex, or - for stdin")
		certFile   = flag.String("tls-cert", "", "client certificate (PEM) for a runner with mutual TLS")
		keyFile    = flag.String("tls-key", "", "client key (PEM)")
		keyPin     = flag.String("tls-key-pin", "", "sha256 of the runner's TLS key as hex, checked in addition to the attested identity (needs -tls-cert)")
		orderFile  = flag.String("order", "", "signed import order (binary); a runner with a setup needs one")
		commFile   = flag.String("commitments", "", "the validator's public commitments, one 0x-hex point per line (with -order)")
		chainBuild = flag.String("allow-chain-build", "", "accept a runner of the non-prod build of this chain: hoodi, devnet or ci-test (governance time locks in minutes, that chain only; needs -tls-cert)")
	)
	setupFile := flag.String("setup", "", "the runner's setup file; required for any verifier but dev")
	updatesDir := flag.String("updates", "", "with -setup: the folder of the cluster's signed updates, whose locked updates extend the approved image list")
	allowAzureSingle := flag.Bool(singlekey.AzureFlag, false, "confirm an import to a single-node (1 of 1) Azure signer; UNSAFE: "+singlekey.AzureWarning)
	att := runnerclient.Flags(flag.CommandLine)
	flag.Parse()
	if *addr == "" || *pubkeyHex == "" || *shareFile == "" {
		return errors.New("-addr, -pubkey and -share-file are required")
	}
	var pk backend.Pubkey
	if err := pk.UnmarshalText([]byte(*pubkeyHex)); err != nil {
		return fmt.Errorf("-pubkey: %w", err)
	}
	if *commFile != "" && *orderFile == "" {
		return errors.New("-commitments needs -order")
	}
	extra := &backend.SealedImportRequest{}
	var o *importorder.Order
	if *orderFile != "" {
		raw, err := os.ReadFile(*orderFile)
		if err != nil {
			return err
		}
		o, err = importorder.Decode(raw)
		if err != nil {
			return fmt.Errorf("-order: %w", err)
		}
		if *commFile == "" {
			return errors.New("-order needs -commitments")
		}
		b, err := os.ReadFile(*commFile)
		if err != nil {
			return err
		}
		for _, line := range strings.Fields(string(b)) {
			var c backend.Pubkey
			if err := c.UnmarshalText([]byte(line)); err != nil {
				return fmt.Errorf("-commitments: %w", err)
			}
			extra.Commitments = append(extra.Commitments, c)
		}
		if len(extra.Commitments) != int(o.Body.T) {
			return fmt.Errorf("-commitments: %d points, the order's threshold is %d", len(extra.Commitments), o.Body.T)
		}
		extra.Order, extra.T, extra.N, extra.ShareIndex = raw, o.Body.T, o.Body.N, o.Body.ShareIndex
	}

	// The verifier and the client come first: a wrong setting stops the tool
	// before it reads the share.
	if *updatesDir != "" && *setupFile == "" {
		return errors.New("-updates needs -setup")
	}
	if *setupFile != "" {
		raw, err := os.ReadFile(*setupFile)
		if err != nil {
			return err
		}
		s, err := setupwire.DecodeSetup(raw)
		if err != nil {
			return fmt.Errorf("-setup: %w", err)
		}
		// A whole key goes to an Azure signer only on the operator's
		// acceptance (signer-admin/singlekey).
		if err := singlekey.CheckOrder(s, s.SignerName, *allowAzureSingle); err != nil {
			return err
		}
		if singlekey.OnAzure(s) {
			fmt.Println(singlekey.WarningLine(s.SignerName))
		}
		if *updatesDir != "" {
			if _, err := os.Stat(*updatesDir); err != nil {
				return fmt.Errorf("-updates: %w", err)
			}
		}
		// CheckConn also pins the setup's hash when -setup-sha256 is unset.
		conn := runnerclient.Connection{Attestation: *att}
		v, err := admincluster.CheckConn(&conn, s, *updatesDir, time.Now())
		if err != nil {
			return err
		}
		*att = conn.Attestation
		// The order binds the share to the setup: a runner of another setup
		// refuses it.
		if att.Verifier != runnerclient.VerifierDev {
			h, err := s.Hash()
			if err != nil {
				return err
			}
			switch {
			case o == nil:
				return fmt.Errorf("verifier %s needs -order, an import order for the -setup file (refusing)", att.Verifier)
			case o.Body.Target != h || o.Body.ClusterID != s.ClusterID:
				return fmt.Errorf("-order is an import order for setup %x, -setup is setup %x (refusing)", o.Body.Target[:4], h[:4])
			}
			if *updatesDir == "" {
				fmt.Println("checked against the setup's own list, locked version 0 (no -updates)")
			} else {
				fmt.Printf("image pin on the approved list of locked version %d\n", v)
			}
		}
	} else if att.Verifier != runnerclient.VerifierDev {
		return fmt.Errorf("verifier %s needs -setup, the runner's setup file, to check the pinned image against the approvers' list (refusing)", att.Verifier)
	}
	verify, err := att.NewVerifier()
	if err != nil {
		return err
	}
	var c *remote.Client
	if *certFile != "" || *keyFile != "" {
		conn := runnerclient.Connection{Address: *addr, ClientCert: *certFile, ClientKey: *keyFile, TLSKeyPin: *keyPin, Attestation: *att,
			AllowChainBuild: *chainBuild}
		rc, err := conn.New()
		if err != nil {
			return err
		}
		c, verify = rc.Client, rc.Verify
	} else {
		if *keyPin != "" {
			return errors.New("-tls-key-pin needs -tls-cert and -tls-key")
		}
		if *chainBuild != "" {
			return errors.New("-allow-chain-build needs -tls-cert and -tls-key")
		}
		// No Connection on this path, so its address rule runs here: the
		// dev verifier reaches a runner on this machine only.
		if err := runnerclient.DevLocalOnly(att, *addr); err != nil {
			return err
		}
		if c, err = remote.New(*addr); err != nil {
			return err
		}
	}
	defer c.Close()

	sk, err := readSecret(*shareFile)
	if err != nil {
		return err
	}
	defer clear(sk[:])
	sharePk, err := core.PubkeyOf(&sk)
	if err != nil {
		return errors.New("share is not a valid BLS secret key")
	}
	idx := backend.IndexUnknown
	if *index >= 0 {
		idx = uint64(*index)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	k, err := remoteadmin.Wrap(c).ImportShareSealedWith(ctx, &backend.ImportShareRequest{Pubkey: pk, Secret: sk, Index: idx}, sharePk, verify, extra)
	if err != nil {
		// A refusal tells what this request did, not what the runner
		// holds: the key can be in the runner from an earlier request. Its
		// key list says whether it is loaded.
		what := fmt.Sprintf("refused, this request stored nothing: %v", err)
		if remoteadmin.OutcomeUnknown(err) {
			what = "maybe imported: " + remoteadmin.UnknownWhy(err, "share")
		}
		// The ban on other signers has no end: the ways to finish both
		// mean that this runner holds the key.
		const rule = " Keep the share. This share belongs to this signer only: give it to no other signer and start no other signer that holds it." +
			" To finish here: remove the reason the runner gave, restart the runner if the result is maybe imported, and send the share again." +
			" It is done when the runner takes the share or its key list shows the key." +
			" The other signers of a threshold cluster still take their own shares of the key." +
			` If this share must go to another signer after all, follow "Shares that must go to another signer" in signer-admin/README.md first.`
		lctx, lcancel := context.WithTimeout(context.Background(), 30*time.Second)
		keys, lerr := c.PublicKeys(lctx)
		lcancel()
		if lerr != nil {
			return fmt.Errorf("%s. The runner's key list (PUBLIC_KEYS) could not be read (%v): whether the runner holds the key loaded is not known.%s", what, lerr, rule)
		}
		for _, k := range keys {
			// A dv_share runner lists the share under its own key.
			if k.Pubkey == pk || k.Pubkey == sharePk {
				return fmt.Errorf("%s. The runner's key list holds the key: it is loaded in this runner.", what)
			}
		}
		return fmt.Errorf("%s. The runner's key list does not hold the key. A stored record can be missing from the list until a start of the runner loads it, so the key is not proven absent.%s", what, rule)
	}
	fmt.Printf("imported pubkey=%s share_pubkey=%s index=%d (sealed to the runner's attested ML-KEM-768-X25519 key, identity checked with the %s verifier)\n",
		k.Pubkey, k.SharePubkey, k.Index, att.Verifier)
	return nil
}
