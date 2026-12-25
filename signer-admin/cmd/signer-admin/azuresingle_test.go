package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lidofinance/tee-signer/governance/importorder"
	"github.com/lidofinance/tee-signer/governance/setupwire"
)

const azureSingleFlag = "-allow-azure-unsafe-single-key"

// azureSingleConf writes a cluster file of the one Azure signer of
// cloudSetupText, with the given signing_mode and approvers.
func azureSingleConf(t *testing.T, dir, mode string, keys []approver) string {
	t.Helper()
	shared, section := signerSection(t, cloudSetupTextKeys(t, 6, mode, "", "", keys), "gsigner-1")
	return writeFile(t, filepath.Join(dir, mode+".conf"), shared+"\n[signer gsigner-1]"+section)
}

// signer-admin setup makes the single-mode setup of a one-signer Azure
// cluster only with -allow-azure-unsafe-single-key, on a test chain and
// on mainnet, as it does for GCP. The refusal names the flag and the
// rule. The acceptance is the operator's, on the command line: the setup
// it writes carries no acceptance, so a runner reads it as before. The
// flag is refused for a threshold file and for a signer that is not on
// Azure. A threshold cluster with an Azure signer needs no flag.
func TestSetupSingleAzureNeedsFlag(t *testing.T) {
	const name = "gsigner-1"
	dir := t.TempDir()
	keys := approvers(t, dir, 3)
	file := azureSingleConf(t, dir, "single", keys)
	for chain, conf := range map[string]string{"test": file,
		"mainnet": writeFile(t, filepath.Join(dir, "mainnet.conf"), onMainnet(t, string(mustRead(t, file))))} {
		out := filepath.Join(dir, "setups-"+chain)
		wantIn(t, failTool(t, "setup", "-out", out, conf), "signer "+name, "signing_mode = single on azure", azureSingleFlag,
			"under one cloud account", "threshold setup")
		if _, err := os.Stat(filepath.Join(out, name+".setup")); err == nil {
			t.Fatalf("%s: the refused run wrote the setup", chain)
		}
		wantIn(t, mustTool(t, "setup", azureSingleFlag, "-out", out, conf), name+" setup_sha256", "signing_mode single",
			"WARNING signer "+name+": 1 of 1 on Azure", "under one cloud account")
		if k := keyReleaseOf(t, filepath.Join(out, name+".setup")); k.UnsafeSingleKeyAccepted || k.NoLockAccepted {
			t.Fatalf("%s: the flag wrote an acceptance into the setup, which an Azure runner refuses", chain)
		}
	}
	// The GCP flag is no acceptance for Azure.
	wantIn(t, failTool(t, "setup", "-allow-gcp-unsafe-single-key", "-out", filepath.Join(dir, "gcpflag"), file), "not on GCP")

	three := writeFile(t, filepath.Join(dir, "three.conf"), cloudSetupText(t, 6, "threshold", "", ""))
	wantIn(t, failTool(t, "setup", azureSingleFlag, "-out", filepath.Join(dir, "three"), three),
		azureSingleFlag+": the setup says signing_mode = threshold")
	if out := mustTool(t, "setup", "-out", filepath.Join(dir, "three"), three); strings.Contains(out, "on Azure") {
		t.Fatalf("a threshold cluster with an Azure signer warns:\n%s", out)
	}
	shared, section := signerSection(t, cloudSetupText(t, 6, "single", "", ""), "gsigner-2")
	nitro := writeFile(t, filepath.Join(dir, "nitro.conf"), shared+"\n[signer gsigner-2]"+section)
	wantIn(t, failTool(t, "setup", azureSingleFlag, "-out", filepath.Join(dir, "nitro"), nitro), azureSingleFlag+": signer gsigner-2 is on", "not on Azure")
	// -client-ca-days 0: the test root lives a day, and its warning is not
	// the one this test is about.
	if out := mustTool(t, "setup", "-client-ca-days", "0", "-out", filepath.Join(dir, "nitro"), nitro); strings.Contains(out, "WARNING") {
		t.Fatalf("a single-mode Nitro setup warns:\n%s", out)
	}
}

// A dv_share signer on Azure holds one share of each validator, never a
// whole key, so its setup needs no flag and gets no warning, as on GCP.
func TestSetupDVShareAzureNeedsNoFlag(t *testing.T) {
	dir := t.TempDir()
	file := azureSingleConf(t, dir, "dv_share", approvers(t, dir, 3))
	// -client-ca-days 0, as in TestSetupSingleAzureNeedsFlag.
	if out := mustTool(t, "setup", "-client-ca-days", "0", "-out", filepath.Join(dir, "setups"), file); strings.Contains(out, "WARNING") {
		t.Fatalf("a dv_share Azure setup warns:\n%s", out)
	}
	wantIn(t, failTool(t, "setup", azureSingleFlag, "-out", filepath.Join(dir, "flag"), file), azureSingleFlag+": the setup says signing_mode = dv_share")
}

// A 1 of 1 import order to an Azure signer: import-draft, assemble and
// import each go on only with -allow-azure-unsafe-single-key; show and
// sign print the WARNING line and work without it.
func TestImportOrderSingleAzure(t *testing.T) {
	const name = "gsigner-1"
	dir := t.TempDir()
	keys := approvers(t, dir, 3)
	file := azureSingleConf(t, dir, "single", keys)
	mustTool(t, "setup", azureSingleFlag, "-out", filepath.Join(dir, "setups"), file)
	raw := mustRead(t, filepath.Join(dir, "setups", name+".setup"))
	cl := fakeClusterOf(t, filepath.Join(dir, "cl"), name, raw)
	_, _, splitPath := split(t, dir, 1, 1, []string{name})
	body := filepath.Join(dir, "import.bin")
	draft := []string{"import-draft", "-cluster", cl, "-signer", name, "-split", splitPath, "-out", body}
	wantIn(t, failTool(t, draft...), name+": a 1 of 1 order to an Azure signer", "under one cloud account", azureSingleFlag+" confirms it")
	if _, err := os.Stat(body); err == nil {
		t.Fatal("the refused draft wrote the order")
	}
	// With the flag the draft goes on to the target's attested state, where
	// the dev verifier of the fake cluster is refused for an Azure setup.
	wantIn(t, failTool(t, append(draft, azureSingleFlag)...), "on the azure platform")

	// The order as import-draft builds it, with its active values.
	s, err := setupwire.DecodeSetup(raw)
	if err != nil {
		t.Fatal(err)
	}
	target, err := setupwire.SetupHash(raw)
	if err != nil {
		t.Fatal(err)
	}
	sf, err := readSplit(splitPath)
	if err != nil {
		t.Fatal(err)
	}
	ob := &importorder.Body{ClusterID: s.ClusterID, ChainHash: s.Chain.Hash(), Target: target, T: 1, N: 1, ShareIndex: 1,
		NotAfter: uint64(time.Now().Add(time.Hour).Unix())}
	for _, v := range sf.Validators {
		ob.Validators = append(ob.Validators, importorder.Entry{Pubkey: v.Pubkey, CommitmentsHash: importorder.CommitmentsHash(v.Commitments)})
	}
	enc, err := ob.Encode()
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, body, string(enc))
	if err := writeActive(body, raw, nil); err != nil {
		t.Fatal(err)
	}
	wantIn(t, mustTool(t, "show", body), "t = 1", "n = 1", "target: "+name, "WARNING "+name+": 1 of 1 on Azure", "under one cloud account")

	var sigs []string
	for i := range 2 {
		out := mustTool(t, "sign", "-key", keys[i].file, "-expect-sha256", expectOf(t, body), body)
		wantIn(t, out, "WARNING "+name+": 1 of 1 on Azure")
		sigs = append(sigs, fmt.Sprintf("%s.%s.sig", body, keys[i].pub[2:10]))
	}
	signed := filepath.Join(dir, "import.signed")
	wantIn(t, failTool(t, append([]string{"assemble", "-out", signed, body}, sigs...)...), name+": a 1 of 1 order to an Azure signer", azureSingleFlag+" confirms it")
	if _, err := os.Stat(signed); err == nil {
		t.Fatal("the refused assemble wrote the signed order")
	}
	wantIn(t, mustTool(t, append([]string{"assemble", azureSingleFlag, "-out", signed, body}, sigs...)...), "2 approvers", "WARNING "+name+": 1 of 1 on Azure")

	shares := writeFile(t, filepath.Join(dir, "shares.txt"), "")
	imp := []string{"import", "-cluster", cl, "-signer", name, "-order", signed, "-commitments", splitPath, "-shares", shares}
	wantIn(t, failTool(t, imp...), name+": a 1 of 1 order to an Azure signer", azureSingleFlag+" confirms it")
	if out := failTool(t, append(imp, azureSingleFlag)...); strings.Contains(out, azureSingleFlag+" confirms it") {
		t.Fatalf("import with the flag is still refused by the rule:\n%s", out)
	}

	// import -conn -setup, for a runner outside a cluster.json, reads the
	// same setup and holds the same rule.
	conn := []string{"import", "-conn", filepath.Join(dir, "cl", name, "cloud.json"), "-setup", filepath.Join(dir, "cl", name+".setup"), "-shares", shares}
	wantIn(t, failTool(t, conn...), name+": a 1 of 1 order to an Azure signer", azureSingleFlag+" confirms it")
	if out := failTool(t, append(conn, azureSingleFlag)...); strings.Contains(out, azureSingleFlag+" confirms it") || !strings.Contains(out, "WARNING "+name+": 1 of 1 on Azure") {
		t.Fatalf("import -conn with the flag:\n%s", out)
	}
}

// What a signer that already runs 1 of 1 on Azure needs keeps working
// without the flag: status of its cluster reads its setup as before.
func TestSingleAzureReadOnlyNeedsNoFlag(t *testing.T) {
	const name = "gsigner-1"
	dir := t.TempDir()
	file := azureSingleConf(t, dir, "single", approvers(t, dir, 3))
	mustTool(t, "setup", azureSingleFlag, "-out", filepath.Join(dir, "setups"), file)
	cl := fakeClusterOf(t, filepath.Join(dir, "cl"), name, mustRead(t, filepath.Join(dir, "setups", name+".setup")))
	// The fake cluster's dev verifier is refused for an Azure setup at the
	// connection, which is past every check of the tool itself.
	out, _ := tool(t, "status", "-cluster", cl)
	if strings.Contains(out, azureSingleFlag) {
		t.Fatalf("status asks for the flag:\n%s", out)
	}
}
