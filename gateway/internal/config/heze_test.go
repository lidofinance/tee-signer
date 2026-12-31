package config

import (
	"fmt"
	"strings"
	"testing"
)

// chain.heze_fork_epoch, for a chain whose Heze shares the Gloas epoch,
// must be the epoch of a fork and not before chain.gloas_fork_epoch.
func TestHezeForkEpochConfig(t *testing.T) {
	root := "  genesis_validators_root: \"0x" + strings.Repeat("00", 32) + "\"\n"
	forks := "  forks:\n    - {epoch: 0, version: \"0x07000000\"}\n    - {epoch: 0, version: \"0x08000000\"}\n    - {epoch: 50, version: \"0x09000000\"}\n"
	c, err := load(t, "chain:\n"+root+forks+"  gloas_fork_epoch: 0\n  heze_fork_epoch: 0\n")
	if err != nil {
		t.Fatal(err)
	}
	if h := c.HezeEpoch(); h == nil || *h != 0 {
		t.Fatalf("heze_fork_epoch %v", h)
	}
	for name, extra := range map[string]string{
		"not a fork epoch": "  gloas_fork_epoch: 0\n  heze_fork_epoch: 7\n",
		"absent":           "  gloas_fork_epoch: 0\n",
		"before Gloas":     "  gloas_fork_epoch: 50\n  heze_fork_epoch: 0\n",
		"without Gloas":    "  heze_fork_epoch: 0\n",
	} {
		if _, err := load(t, "chain:\n"+root+forks+extra); err == nil || !strings.Contains(err.Error(), "heze_fork_epoch") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A heze_fork_epoch the schedule contradicts is a load error: the Gloas
// epoch with one version there, the epoch of a repeated Gloas version, or
// the fork after Heze. The envelope would hash with the wrong container.
func TestHezeForkEpochContradicted(t *testing.T) {
	root := "  genesis_validators_root: \"0x" + strings.Repeat("00", 32) + "\"\n"
	sched := "  forks:\n    - {epoch: 10, version: \"0x07000000\"}\n    - {epoch: 15, version: \"0x07000000\"}\n" +
		"    - {epoch: 20, version: \"0x08000000\"}\n    - {epoch: 30, version: \"0x09000000\"}\n  gloas_fork_epoch: 10\n"
	for _, h := range []int{10, 15, 30} {
		if _, err := load(t, fmt.Sprintf("chain:\n%s%s  heze_fork_epoch: %d\n", root, sched, h)); err == nil || !strings.Contains(err.Error(), "heze_fork_epoch") {
			t.Errorf("heze_fork_epoch %d: %v", h, err)
		}
	}
	c, err := load(t, "chain:\n"+root+sched+"  heze_fork_epoch: 20\n")
	if err != nil || c.HezeEpoch() == nil || *c.HezeEpoch() != 20 {
		t.Fatalf("heze_fork_epoch of the rule's Heze: %v", err)
	}
}

// Two fork versions at the Gloas epoch need heze_fork_epoch. The error says
// what to set, and a config with that value loads.
func TestHezeForkEpochNeeded(t *testing.T) {
	root := "  genesis_validators_root: \"0x" + strings.Repeat("00", 32) + "\"\n"
	shared := "  forks:\n    - {epoch: 0, version: \"0x60000000\"}\n    - {epoch: 0, version: \"0x70000000\"}\n"
	later := "    - {epoch: 20, version: \"0x80000000\"}\n"
	for name, c := range map[string]struct {
		forks string
		says  []string
	}{
		"no later fork": {shared, []string{"0", "18446744073709551615"}},
		"a later fork":  {shared + later, []string{"0", "20"}},
	} {
		chain := "chain:\n" + root + c.forks + "  gloas_fork_epoch: 0\n"
		_, err := load(t, chain)
		if err == nil {
			t.Fatalf("%s: loads without heze_fork_epoch", name)
		}
		for _, epoch := range c.says {
			if !strings.Contains(err.Error(), epoch+" if ") {
				t.Errorf("%s: %q does not offer %s", name, err, epoch)
			}
			if _, err := load(t, chain+"  heze_fork_epoch: "+epoch+"\n"); err != nil {
				t.Errorf("%s: heze_fork_epoch %s: %v", name, epoch, err)
			}
		}
	}
	// One version at the Gloas epoch, as on mainnet, needs no key.
	single := "  forks:\n    - {epoch: 10, version: \"0x70000000\"}\n" + later + "  gloas_fork_epoch: 10\n"
	if c, err := load(t, "chain:\n"+root+single); err != nil || c.HezeEpoch() != nil {
		t.Errorf("one version at the Gloas epoch: %v", err)
	}
}
