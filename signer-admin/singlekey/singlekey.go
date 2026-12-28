// Package singlekey is the operator tools' rule for a single-node (1 of 1)
// signer on Azure: the tools make its setup, draft, assemble and send an
// import order to it, and deploy it, only when the operator accepts the
// risk on the command line. The tools ask for the same acceptance as for
// GCP; on Azure the runner does not enforce it.
//
// The rule is in the tools, not in the setup. A setup holds no acceptance
// for Azure, and a runner applies no rule of this kind there: it takes
// whole keys under any single-mode Azure setup. So the flag changes no
// setup and no order, and a signer that already runs 1 of 1 on Azure
// keeps running. The commands that only read (show, status, pin, probe,
// the proof commands), config updates and exits need no flag. A new
// setup, a new deploy and every new import order, a re-import or a key
// rotation included, need it.
//
// A threshold signer and a dv_share signer hold shares, never a whole
// key, so the rule does not apply to them. It applies on every chain,
// test chains included.
package singlekey

import (
	"fmt"

	"github.com/lidofinance/tee-signer/governance/setupwire"
)

// AzureFlag is the name of the flag that accepts the risk, without the
// dash. AzureEnv is the same acceptance for platform-azure/deploy/deploy.sh.
const (
	AzureFlag = "allow-azure-unsafe-single-key"
	AzureEnv  = "ALLOW_AZURE_UNSAFE_SINGLE_KEY"
)

// AzureWarning says why a key held alone by an Azure signer needs the
// operator's acceptance.
const AzureWarning = "a single-node (1 of 1) signer on Azure puts the whole validator key under one cloud account; " +
	"use a threshold setup whose signers have separate administrators, or accept it with the flag"

// AzureFlagUsage is the usage text of the flag in every tool.
const AzureFlagUsage = "accept that an Azure signer holds keys alone (1 of 1); the operator tools ask for it, the runner does not enforce it; UNSAFE: " + AzureWarning

// OnAzure reports whether s is the setup of a single-node Azure signer.
func OnAzure(s *setupwire.Setup) bool {
	return s.SigningMode == setupwire.SigningModeSingle && s.Platform.Platform == setupwire.PlatformAzure
}

// CheckSetup is the rule for a tool that makes, checks or deploys the
// setup s: a single-mode Azure setup needs accepted, and accepted is
// refused for any other setup, so a stray flag does not pass unseen.
func CheckSetup(s *setupwire.Setup, accepted bool) error {
	switch {
	case OnAzure(s) && !accepted:
		return fmt.Errorf("signing_mode = single on azure needs -%s (platform-azure/deploy/deploy.sh: %s=yes): %s", AzureFlag, AzureEnv, AzureWarning)
	case accepted && s.SigningMode != setupwire.SigningModeSingle:
		return fmt.Errorf("-%s: the setup says signing_mode = %s; the acceptance is for a single-mode setup (signing_mode = single)", AzureFlag, s.SigningMode)
	case accepted && s.Platform.Platform != setupwire.PlatformAzure:
		return fmt.Errorf("-%s: signer %s is on %s, not on Azure", AzureFlag, s.SignerName, s.Platform.Platform)
	}
	return nil
}

// CheckOrder is the rule for a tool that drafts, assembles or sends an
// import order to the signer with setup s, called name in the message. A
// single-mode signer takes 1 of 1 orders only, so the setup decides.
func CheckOrder(s *setupwire.Setup, name string, accepted bool) error {
	if OnAzure(s) && !accepted {
		return fmt.Errorf("%s: a 1 of 1 order to an Azure signer: %s; -%s confirms it", name, AzureWarning, AzureFlag)
	}
	return nil
}

// WarningLine is the WARNING line the tools print for the signer name
// when OnAzure says so.
func WarningLine(name string) string {
	return fmt.Sprintf("WARNING %s: 1 of 1 on Azure: %s", name, AzureWarning)
}
