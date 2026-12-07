package main

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	"github.com/lidofinance/tee-signer/signer-core/software"
	cloud "github.com/lidofinance/tee-signer/signer-protocol"
)

// The SSV track with a dev runner, at operator IDs as on a live network
// (above n and above 255): ssv-split for operator 1043, import-draft
// -keyshares, the approvers' order, ssv-operator-key, import -keyshares.
// No tool decrypts a share: the runner opens each with the operator key,
// so it takes none before the key, and none that is not the order's. The
// signing client gets the operator's public key and signatures, and the
// runner lists the shares under their own keys. Each validator's exit:
// the runner's partial with those of operators 1041 and 1042.
func TestSSVDevRunner(t *testing.T) {
	d := startDevRun(t, "ssv_share")
	c := newSSVCluster(t, 2, 1041, 1042, 1043, 1044)
	ks := c.keyshares(t, filepath.Join(d.dir, "keyshares.json"), nil)
	opKey, pw := c.opKeystoreFile(t, filepath.Join(d.dir, "op1043.json"), 2)
	splitPath := filepath.Join(d.dir, "split.json")
	mustTool(t, "ssv-split", "-keyshares", ks, "-operator-id", "1043", "-signer", "d1", "-out", splitPath)
	body := filepath.Join(d.dir, "import.bin")
	mustTool(t, "import-draft", "-cluster", d.cl, "-signer", "d1", "-split", splitPath, "-keyshares", ks, "-yes", "-out", body)
	order := d.approve(t, body)
	imp := []string{"import", "-cluster", d.cl, "-signer", "d1", "-order", order, "-commitments", splitPath}

	// A shares file is for the other modes, and the operator key goes in
	// before the shares it opens.
	plain := writeFile(t, filepath.Join(d.dir, "plain.txt"), fmt.Sprintf("%s - 0x%x\n", c.groups[0], c.secrets[0][2]))
	if err := os.Chmod(plain, 0o600); err != nil {
		t.Fatal(err)
	}
	wantIn(t, failTool(t, append(imp, "-shares", plain)...), "d1 is an ssv_share signer", "-keyshares FILE, not -shares")
	wantIn(t, failTool(t, append(imp, "-keyshares", ks)...), "no SSV operator key", "ssv-operator-key")

	pubDER, err := x509.MarshalPKIXPublicKey(&c.ops[2].PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	wantIn(t, mustTool(t, "ssv-operator-key", "-cluster", d.cl, "-signer", "d1", "-operator-key", opKey, "-password-file", pw),
		"d1 holds the SSV operator key (2048 bits)", operatorPublicText(pubDER))
	wantIn(t, failTool(t, "ssv-operator-key", "-cluster", d.cl, "-signer", "d1", "-operator-key", c.opKeyFile(t, filepath.Join(d.dir, "op1044.key"), 3)),
		"holds an SSV operator key already")

	// A keyshares file whose ciphertext for this operator holds another
	// secret than its share key's, or one for another operator's key: the
	// file's public side is the order's, and the runner refuses the share
	// after it decrypts, both with one answer.
	slot := func(data []byte) []byte { return data[96+48*4+2*256 : 96+48*4+3*256] }
	wrong := c.keyshares(t, filepath.Join(d.dir, "wrong.json"), func(data []byte) {
		copy(slot(data), c.encrypt(t, 2, fmt.Appendf(nil, "0x%x", c.secrets[0][0])))
	})
	foreign := c.keyshares(t, filepath.Join(d.dir, "foreign.json"), func(data []byte) { copy(slot(data), data[96+48*4+3*256:]) })
	for _, f := range []string{wrong, foreign} {
		wantIn(t, failTool(t, append(imp, "-keyshares", f)...), "decrypted share does not match share_pubkey", "imported 0 shares")
	}
	// The keyshares file of another cluster is not the order's.
	other := newSSVCluster(t, 2, 1041, 1042, 1043, 1044).keyshares(t, filepath.Join(d.dir, "other.json"), nil)
	wantIn(t, failTool(t, append(imp, "-keyshares", other)...), "not in the split file, not sent")

	out := mustTool(t, append(imp, "-keyshares", ks)...)
	t.Logf("import\n%s", out)
	wantIn(t, out, "imported 2 shares", "encrypted to the operator key, as in the keyshares file")
	wantIn(t, mustTool(t, append(imp, "-keyshares", ks, "-skip-loaded")...), "imported 0 shares, skipped 2 already held")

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
