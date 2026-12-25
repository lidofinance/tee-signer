package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const azureSample = "../../../governance/setuptext/testdata/setup-azure.conf"

const azureSingleFlag = "-allow-azure-unsafe-single-key"

// encode and check take a single-mode Azure setup only with
// -allow-azure-unsafe-single-key, on a test chain and on mainnet, and
// name the flag and the rule when they refuse. The setup carries no
// acceptance: the flag is the operator's, on the command line. A
// threshold-mode Azure setup needs no flag, and the flag is refused for
// it. show prints a single-mode Azure setup without the flag.
func TestAzureSingleNeedsFlag(t *testing.T) {
	text, err := os.ReadFile(azureSample)
	if err != nil {
		t.Fatal(err)
	}
	threshold := string(text)
	single := strings.Replace(threshold, "\nsigning_mode = threshold\n", "\nsigning_mode = single\n", 1)
	if single == threshold {
		t.Fatal("the sample changed its signing_mode line")
	}
	dir := t.TempDir()
	write := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	refused := func(what string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "signing_mode = single on azure") || !strings.Contains(err.Error(), azureSingleFlag) ||
			!strings.Contains(err.Error(), "under one cloud account") {
			t.Fatalf("%s: %v, want the refusal naming %s", what, err, azureSingleFlag)
		}
	}
	for chain, conf := range map[string]string{"test": single, "mainnet": mainnetChain(t, single)} {
		human, out := write(chain+".conf", conf), filepath.Join(dir, chain+".setup")
		refused(chain+" encode", run([]string{"encode", human, out}))
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Fatalf("%s: encode wrote the refused setup (stat: %v)", chain, err)
		}
		if err := run([]string{"encode", azureSingleFlag, human, out}); err != nil {
			t.Fatalf("%s: encode with the flag: %v", chain, err)
		}
		s, err := read(out)
		if err != nil {
			t.Fatal(err)
		}
		if k := s.Platform.SealingKeyRelease; k.UnsafeSingleKeyAccepted || k.NoLockAccepted {
			t.Fatalf("%s: the flag wrote an acceptance into the setup", chain)
		}
		refused(chain+" check", run([]string{"check", out}))
		refused(chain+" check -platform", run([]string{"check", "-platform", "azure", out}))
		if err := run([]string{"check", azureSingleFlag, "-platform", "azure", out}); err != nil {
			t.Fatalf("%s: check with the flag: %v", chain, err)
		}
		if err := run([]string{"show", out}); err != nil {
			t.Fatalf("%s: show of a single-mode Azure setup: %v", chain, err)
		}
	}
	human, out := write("threshold.conf", threshold), filepath.Join(dir, "threshold.setup")
	if err := run([]string{"encode", human, out}); err != nil {
		t.Fatalf("encode of a threshold Azure setup: %v", err)
	}
	if err := run([]string{"check", "-platform", "azure", out}); err != nil {
		t.Fatalf("check of a threshold Azure setup: %v", err)
	}
	for _, args := range [][]string{{"encode", azureSingleFlag, human, filepath.Join(dir, "flag.setup")}, {"check", azureSingleFlag, out}} {
		if err := run(args); err == nil || !strings.Contains(err.Error(), azureSingleFlag+": the setup says signing_mode = threshold") {
			t.Fatalf("%v: %v, want the flag refused for a threshold setup", args, err)
		}
	}
}
