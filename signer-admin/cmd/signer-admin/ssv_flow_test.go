package main

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	"github.com/lidofinance/tee-signer/signer-core/software"
	cloud "github.com/lidofinance/tee-signer/signer-protocol"
)

// The SSV track with a dev runner, at operator IDs as on a live network
// (above n and above 255): ssv-split for operator 1043, import-draft
// -keyshares, the approvers' order, import, ssv-operator-key. The signing
// client gets the operator's public key and signatures, and the runner
// lists the shares under their own keys. Each validator's exit: the
// runner's partial with those of operators 1041 and 1042.
func TestSSVDevRunner(t *testing.T) {
	d := startDevRun(t, "ssv_share")
	noSecretChecks(t, d.dir)
	c := newSSVCluster(t, 2, 1041, 1042, 1043, 1044)
	ks := c.keyshares(t, filepath.Join(d.dir, "keyshares.json"), nil)
	opKey := c.opKeyFile(t, filepath.Join(d.dir, "op1043.key"), 2)
	splitPath, sharesPath := filepath.Join(d.dir, "split.json"), filepath.Join(d.dir, "ssv-shares.txt")
	mustTool(t, "ssv-split", "-keyshares", ks, "-operator-id", "1043", "-operator-key", opKey, "-signer", "d1", "-out", splitPath, "-shares", sharesPath)
	body := filepath.Join(d.dir, "import.bin")
	mustTool(t, "import-draft", "-cluster", d.cl, "-signer", "d1", "-split", splitPath, "-keyshares", ks, "-yes", "-out", body)
	out := mustTool(t, "import", "-cluster", d.cl, "-signer", "d1", "-order", d.approve(t, body), "-shares", sharesPath, "-commitments", splitPath)
	t.Logf("import\n%s", out)
	wantIn(t, out, "imported 2 shares")

	pubDER, err := x509.MarshalPKIXPublicKey(&c.ops[2].PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	wantIn(t, mustTool(t, "ssv-operator-key", "-cluster", d.cl, "-signer", "d1", "-operator-key", opKey),
		"d1 holds the SSV operator key (2048 bits)", operatorPublicText(pubDER))
	wantIn(t, failTool(t, "ssv-operator-key", "-cluster", d.cl, "-signer", "d1", "-operator-key", c.opKeyFile(t, filepath.Join(d.dir, "op1044.key"), 3)),
		"holds an SSV operator key already")

	lane, ctx := d.lane(t), context.Background()
	if got, err := lane.OperatorIdentity(ctx); err != nil || string(got) != string(pubDER) {
		t.Fatalf("OPERATOR_IDENTITY: %v", err)
	}
	digest := sha256.Sum256([]byte("a QBFT message"))
	if sig, err := lane.OperatorSign(ctx, digest); err != nil || rsa.VerifyPKCS1v15(&c.ops[2].PublicKey, crypto.SHA256, digest[:], sig) != nil {
		t.Fatalf("OPERATOR_SIGN: %v", err)
	}
	held, err := lane.PublicKeys(ctx)
	if err != nil || len(held) != 2 {
		t.Fatalf("PUBLIC_KEYS: %v, %v", held, err)
	}
	for v := range c.groups {
		sp := c.sharePub(t, v, 2)
		if !slices.ContainsFunc(held, func(k cloud.ValidatorKey) bool { return k.Pubkey == sp && k.SharePubkey == sp }) {
			t.Fatalf("validator %d: share %s is not listed under its own key", v, sp)
		}
	}

	// The exits take the route of a threshold split: exit -partial-out
	// with this operator's split file, the partials of operators 1041 and
	// 1042 from their own signers, and exit-combine with a split file that
	// names the three.
	ch := &d.setup.Chain
	cfg := software.DevConfig(uint64(genesisTime()), secondsPerSlot, slotsPerEpoch)
	cfg.GenesisValidatorsRoot, cfg.VoluntaryExitForkVersion = ch.GenesisValidatorsRoot, ch.VoluntaryExitForkVersion
	combined := allOperators(t, splitPath, filepath.Join(d.dir, "all.json"), map[string]uint64{"op1041": 1041, "op1042": 1042, "d1": 1043})
	for v, g := range c.groups {
		index := uint64(200 + v)
		mine := filepath.Join(d.dir, "d1-"+g.String()+".json")
		mustTool(t, "exit", "-cluster", d.cl, "-signers", "d1", "-split", splitPath, "-pubkey", g.String(), "-index", strconv.FormatUint(index, 10),
			"-epoch", "1", "-partial-out", mine)
		files := append([]string{mine}, ssvPartials(t, cfg, c, d.dir, v, index, 1, 0, 1)...)
		out := filepath.Join(d.dir, "exit-"+g.String()+".json")
		wantIn(t, mustTool(t, append([]string{"exit-combine", "-split", combined, "-out", out}, files...)...), "the signature verifies")
		checkExit(t, out, g, 1, index, ch.VoluntaryExitForkVersion, ch.GenesisValidatorsRoot)
	}
}
