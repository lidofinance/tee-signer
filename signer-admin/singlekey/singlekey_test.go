package singlekey

import (
	"strings"
	"testing"

	"github.com/lidofinance/tee-signer/governance/setupwire"
)

// The rule applies to a single-mode Azure setup only: threshold and
// dv_share signers hold shares, and the other platforms have their own
// rules. The flag without such a setup is refused.
func TestRule(t *testing.T) {
	modes := []setupwire.SigningMode{setupwire.SigningModeThreshold, setupwire.SigningModeSingle, setupwire.SigningModeDVShare}
	platforms := []setupwire.Platform{setupwire.PlatformNitro, setupwire.PlatformAzure, setupwire.PlatformGCP, setupwire.PlatformDev}
	for _, m := range modes {
		for _, p := range platforms {
			s := &setupwire.Setup{SignerName: "s1", SigningMode: m}
			s.Platform.Platform = p
			applies := m == setupwire.SigningModeSingle && p == setupwire.PlatformAzure
			if OnAzure(s) != applies {
				t.Fatalf("%s on %s: OnAzure %v", m, p, !applies)
			}
			if err := CheckSetup(s, false); (err != nil) != applies {
				t.Fatalf("%s on %s without the flag: %v", m, p, err)
			}
			if err := CheckSetup(s, true); (err == nil) != applies {
				t.Fatalf("%s on %s with the flag: %v", m, p, err)
			}
			if err := CheckOrder(s, "s1", false); (err != nil) != applies {
				t.Fatalf("%s on %s, order without the flag: %v", m, p, err)
			}
			if err := CheckOrder(s, "s1", true); err != nil {
				t.Fatalf("%s on %s, order with the flag: %v", m, p, err)
			}
		}
	}
}

// The text states the reason and the two ways on.
func TestWarningText(t *testing.T) {
	for _, want := range []string{"1 of 1", "under one cloud account", "threshold setup", "separate administrators", "accept it with the flag"} {
		if !strings.Contains(AzureWarning, want) {
			t.Fatalf("the warning lacks %q", want)
		}
	}
}
