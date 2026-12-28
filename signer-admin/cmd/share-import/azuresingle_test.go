package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lidofinance/tee-signer/governance/setupwire"
)

// share-import sends a share to a single-node (1 of 1) Azure signer only
// with -allow-azure-unsafe-single-key, and stops before it reaches the
// runner without it. A threshold-mode Azure setup needs no flag.
func TestShareImportSingleAzureNeedsFlag(t *testing.T) {
	const flag = "-allow-azure-unsafe-single-key"
	golden := filepath.Join("..", "..", "..", "governance", "setupwire", "testdata", "setup-azure.bin")
	raw, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	s, err := setupwire.DecodeSetup(raw)
	if err != nil {
		t.Fatal(err)
	}
	if s.SigningMode != setupwire.SigningModeThreshold {
		t.Fatalf("the golden Azure setup says signing_mode = %s", s.SigningMode)
	}
	s.SigningMode = setupwire.SigningModeSingle
	enc, err := s.Encode()
	if err != nil {
		t.Fatal(err)
	}
	single := filepath.Join(t.TempDir(), "single.setup")
	if err := os.WriteFile(single, enc, 0o600); err != nil {
		t.Fatal(err)
	}
	f := startPlainFake(t, flagPathState())
	base := []string{"-addr", f.addr(), "-pubkey", testPubkey, "-share-file", shareFile(t), "-verifier", "azure-maa",
		"-maa-host", "sharedeus.eus.attest.azure.net", "-cce-policy-sha256", strings.Repeat("aa", 32)}
	out, err := tool(t, append(base, "-setup", single)...)
	if err == nil || !strings.Contains(out, "a 1 of 1 order to an Azure signer") || !strings.Contains(out, flag+" confirms it") {
		t.Fatalf("a single-mode Azure setup without the flag: %v\n%s", err, out)
	}
	for _, args := range [][]string{{"-setup", single, flag}, {"-setup", golden}} {
		out, err := tool(t, append(base, args...)...)
		if err == nil || strings.Contains(out, flag+" confirms it") || !strings.Contains(out, "needs -order") {
			t.Fatalf("%v: %v, want the run to go on to the order check\n%s", args, err, out)
		}
	}
}
