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
	if c, err := load(t, "chain:\n"+root+forks+"  gloas_fork_epoch: 0\n"); err != nil || c.HezeEpoch() != nil {
		t.Fatalf("absent heze_fork_epoch: %v %v", c, err)
	}
	for name, extra := range map[string]string{
		"not a fork epoch": "  gloas_fork_epoch: 0\n  heze_fork_epoch: 7\n",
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
