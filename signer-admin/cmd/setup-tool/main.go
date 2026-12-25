// Command setup-tool makes and checks the binary setup of a signer for the
// cloud scripts in this repo. It uses the runner's decoder (governance/setupwire,
// platform/setup), so what it accepts is what the runner accepts. signer-admin
// is the operator's tool (cluster ids, n setups, pins); this
// one covers one file at a time.
//
//	setup-tool encode [-allow-azure-unsafe-single-key] HUMAN OUT
//	    Read a human setup file ("key = value"), write the binary setup to
//	    OUT (mode 0644) and print its setup_sha256. A file without salts
//	    gets fresh random ones: the policy salts of this signer alone (a
//	    cluster whose signers share one policy_root comes from
//	    signer-admin setup) and its platform salt. A GCP setup with
//	    sealing_key_release.unsafe_single_key_accepted gets a WARNING
//	    on stderr (setupwire.UnsafeSingleKeyWarning); encode and check.
//	    On mainnet such a setup also needs
//	    sealing_key_release.no_lock_accepted, or encode refuses it
//	    (setupwire.CheckSingleKeyProd), as signer-admin setup does. A
//	    chain no runner build starts on is refused too
//	    (runnerchain.CheckAnyBuild): a public network's fork version
//	    with another root, a prod chain other than mainnet, mainnet's
//	    values with other times. A prod chain setup with
//	    slashing_log_min_lock_days below 7 is refused
//	    (setupwire.CheckMinLockDays). A single-mode Azure setup (one
//	    signer that holds whole keys) is refused without
//	    -allow-azure-unsafe-single-key, by encode and by check, and gets
//	    a WARNING on stderr with it (signer-admin/singlekey); the flag
//	    changes nothing in the setup, and show needs none.
//	    encode prints each allowed_client_ca root with its dates on
//	    stderr. A runner takes a root only between them, and no update
//	    changes the roots of a setup: when the roots do not cover the
//	    next 730 days without a gap, by this machine's clock, encode
//	    prints a WARNING on stderr; check does when they cover less than
//	    180 days. Both pass.
//	setup-tool check [-platform P] [-chain CHAIN_JSON [-has-fork-update]] [-allow-azure-unsafe-single-key] FILE
//	    Decode FILE strictly and print setup_sha256, platform, signer,
//	    signing_mode, policy_root and platform_commitment. Refuse a setup
//	    whose allowed_image_measurements lists no image of its platform
//	    (setupwire.CheckOwnImageListed), as encode and signer-admin setup
//	    do. A prod chain setup with slashing_log_min_lock_days below 7
//	    gets a WARNING on stderr and passes: a running signer keeps it.
//	    With -platform, refuse a setup for another platform. With
//	    -chain, refuse
//	    a setup whose chain or first fork schedule differs from the runner
//	    chain.json (governance/chains/chain.sh picks that file by chain name).
//	    A setup made before chain.json got its latest forks lacks them:
//	    the signer needs an open update with each such fork (and with
//	    gloas_fork_epoch, when chain.json sets it at that fork's epoch) in
//	    force before epoch fork - max_sign_epochs_ahead_of_clock - 1.
//	    Before that epoch, by this host's clock and the setup's slot
//	    times, the fork gets a WARNING on stderr and the setup passes.
//	    From that epoch on check refuses the setup: a signer without the
//	    update cannot take it any more and needs a new setup. With
//	    -has-fork-update (the running signer took the update in time) the
//	    fork gets a WARNING and the setup passes.
//	setup-tool show FILE
//	    Print the human form of a binary setup.
//	setup-tool chain-lines CHAIN_JSON
//	    Print the chain, safety, open and locked lines a chain.json gives,
//	    to start a human setup file from.
//
// Built without cgo (scripts/build-runner.sh), like the host agent.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/lidofinance/tee-signer/governance/runnerchain"
	"github.com/lidofinance/tee-signer/governance/setuptext"
	"github.com/lidofinance/tee-signer/governance/setupwire"
	"github.com/lidofinance/tee-signer/platform/setup"
	"github.com/lidofinance/tee-signer/signer-admin/internal/setupcheck"
	"github.com/lidofinance/tee-signer/signer-admin/singlekey"
)

// now is the clock of check -chain and of the client root warning; a test
// sets it.
var now = time.Now

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "setup-tool:", err)
		os.Exit(1)
	}
}

func usage() error {
	return errors.New("usage: setup-tool encode [-allow-azure-unsafe-single-key] HUMAN OUT | check [-platform P] [-chain CHAIN_JSON [-has-fork-update]] [-allow-azure-unsafe-single-key] FILE | show FILE | chain-lines CHAIN_JSON")
}

func run(args []string) error {
	if len(args) == 0 {
		return usage()
	}
	switch cmd, rest := args[0], args[1:]; cmd {
	case "encode":
		fs := flag.NewFlagSet("encode", flag.ContinueOnError)
		allowAzureSingle := fs.Bool(singlekey.AzureFlag, false, singlekey.AzureFlagUsage)
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() != 2 {
			return usage()
		}
		return encode(fs.Arg(0), fs.Arg(1), *allowAzureSingle)
	case "check":
		return check(rest)
	case "show":
		if len(rest) != 1 {
			return usage()
		}
		s, err := read(rest[0])
		if err != nil {
			return err
		}
		text, err := setuptext.FormatSetup(s)
		if err != nil {
			return err
		}
		_, err = os.Stdout.Write(text)
		return err
	case "chain-lines":
		if len(rest) != 1 {
			return usage()
		}
		c, err := readChain(rest[0])
		if err != nil {
			return err
		}
		lines, err := setup.ChainLines(c)
		if err != nil {
			return err
		}
		fmt.Print(lines)
		return nil
	}
	return usage()
}

func encode(human, out string, allowAzureSingle bool) error {
	text, err := os.ReadFile(human)
	if err != nil {
		return err
	}
	s, err := setuptext.ParseSetup(human, text)
	if err != nil {
		return err
	}
	// Every runner refuses at start a setup of a chain its build does not
	// run on, so a chain no build runs on is refused here, first.
	if err := runnerchain.CheckAnyBuild(&s.Chain); err != nil {
		return fmt.Errorf("%s: no runner starts on this chain: %w", human, err)
	}
	if err := setupwire.CheckSingleKeyProd(&s.Platform, &s.Chain); err != nil {
		return err
	}
	// A single-mode Azure setup is made only on the operator's acceptance
	// (package singlekey). The setup itself carries none.
	if err := singlekey.CheckSetup(s, allowAzureSingle); err != nil {
		return fmt.Errorf("%s: %w", human, err)
	}
	// A new setup takes no change delay below the chain's floor; the
	// decoder does not check it, so a stored setup from before the floor
	// still reads.
	if err := s.Locked.CheckChangeDelay(&s.Chain); err != nil {
		return fmt.Errorf("%s: %w", human, err)
	}
	if err := s.CheckOwnImageListed(); err != nil {
		return fmt.Errorf("%s: %w", human, err)
	}
	if !s.Salted() {
		p, err := setupwire.NewPolicySalts(rand.Reader)
		if err != nil {
			return err
		}
		if err := s.DrawSalts(p, rand.Reader); err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, "setup-tool: the file has no salts; drew random policy salts for this signer alone and a platform salt")
	}
	raw, err := s.Encode()
	if err != nil {
		return err
	}
	if err := os.WriteFile(out, raw, 0o644); err != nil {
		return err
	}
	h, err := s.Hash()
	if err != nil {
		return err
	}
	fmt.Printf("setup_sha256 %x\n", h)
	warnSingleKey(s)
	return warnClientRoots(s, setupcheck.NewSetupRootDays, true)
}

// warnClientRoots warns on stderr when the client roots of s do not cover
// the next days days (setupcheck.ExpiryWarning): past them the runner takes
// no client, and no update changes the roots of a setup. With list it
// prints each root and its dates first. The setup passes either way.
func warnClientRoots(s *setupwire.Setup, days int, list bool) error {
	roots, err := setupcheck.ClientRoots(s)
	if err != nil {
		return err
	}
	for _, r := range roots {
		if list {
			fmt.Fprintf(os.Stderr, "setup-tool: %s\n", r)
		}
	}
	if w := setupcheck.ExpiryWarning(roots, now(), days); w != "" {
		fmt.Fprintf(os.Stderr, "setup-tool: WARNING: %s\n", w)
	}
	return nil
}

// warnSingleKey prints the single-key warning for a setup that accepts a
// key held alone on GCP, so the operator sees it when the setup is made and
// when it is checked, not only in the file. A single-mode Azure setup,
// which passed here on the operator's flag, gets its own.
func warnSingleKey(s *setupwire.Setup) {
	if singlekey.OnAzure(s) {
		fmt.Fprintf(os.Stderr, "setup-tool: %s\n", singlekey.WarningLine(s.SignerName))
	}
	if s.Platform.SealingKeyRelease.UnsafeSingleKeyAccepted {
		fmt.Fprintf(os.Stderr, "setup-tool: WARNING: the setup accepts a key held alone on GCP (sealing_key_release.unsafe_single_key_accepted): %s\n", setupwire.UnsafeSingleKeyWarning)
	}
}

func read(path string) (*setupwire.Setup, error) {
	raw, err := setup.File{Path: path}.Read(context.Background())
	if err != nil {
		return nil, err
	}
	s, err := setupwire.DecodeSetup(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

func readChain(path string) (*setup.ChainFile, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, err := setup.ParseChainFile(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

func check(args []string) error {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	platform := fs.String("platform", "", "refuse a setup for another platform (nitro, azure, gcp, dev)")
	chain := fs.String("chain", "", "refuse a setup of another chain than this runner chain.json")
	hasForkUpdate := fs.Bool("has-fork-update", false, "with -chain: the running signer already took the open update with the forks the setup lacks")
	allowAzureSingle := fs.Bool(singlekey.AzureFlag, false, singlekey.AzureFlagUsage)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usage()
	}
	raw, err := setup.File{Path: fs.Arg(0)}.Read(context.Background())
	if err != nil {
		return err
	}
	var s *setupwire.Setup
	if *platform != "" {
		st, err := setup.Load(raw, *platform)
		if err != nil {
			return fmt.Errorf("%s: %w", fs.Arg(0), err)
		}
		s = st.Wire
	} else if s, err = setupwire.DecodeSetup(raw); err != nil {
		return fmt.Errorf("%s: %w", fs.Arg(0), err)
	}
	if err := s.CheckOwnImageListed(); err != nil {
		return fmt.Errorf("%s: %w", fs.Arg(0), err)
	}
	// The deploy scripts run check before they deploy, so this is where a
	// single-mode Azure setup made by another tool stops without the
	// operator's acceptance (package singlekey). A signer that already
	// runs 1 of 1 on Azure passes with the flag; its setup needs no change.
	if err := singlekey.CheckSetup(s, *allowAzureSingle); err != nil {
		return fmt.Errorf("%s: %w", fs.Arg(0), err)
	}
	// The deploy scripts check the setup of a running signer at every
	// deploy, so a setup encoded before the lock days rule only warns.
	if err := s.CheckMinLockDays(); err != nil {
		fmt.Fprintf(os.Stderr, "setup-tool: WARNING: %s: %v; the runner keeps serving it, a new setup needs %d days or more\n", fs.Arg(0), err, setupwire.MinLockDaysProd)
	}
	if *chain != "" {
		c, err := readChain(*chain)
		if err != nil {
			return err
		}
		lacks, err := setup.CompareChain(s, c)
		if err != nil {
			return fmt.Errorf("%s: %w", fs.Arg(0), err)
		}
		// A setup made before the chain file got a fork passes while the
		// open update that adds the fork can still come into force: the
		// deploy scripts check a running signer's setup at every deploy.
		// Later it passes only on -has-fork-update.
		warnings, err := setup.CheckLackingForks(s, lacks, now(), *hasForkUpdate)
		for _, w := range warnings {
			fmt.Fprintf(os.Stderr, "setup-tool: WARNING: %s: %s\n", fs.Arg(0), w)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", fs.Arg(0), err)
		}
	}
	h, err := s.Hash()
	if err != nil {
		return err
	}
	pr, _ := s.PolicyRoot()
	pc, _ := s.PlatformCommitment()
	fmt.Printf("setup_sha256 %x\nplatform %s\nsigner %s\nsigning_mode %s\npolicy_root %x\nplatform_commitment %x\n", h, s.Platform.Platform, s.SignerName, s.SigningMode, pr, pc)
	warnSingleKey(s)
	return warnClientRoots(s, setupcheck.RunningRootDays, false)
}
