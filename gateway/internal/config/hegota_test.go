package config

import (
	"fmt"
	"strings"
	"testing"

	"github.com/attestantio/go-eth2-client/spec/phase0"
)

// The hegota-devnet-0 config in docs loads, and its schedule gives Gloas
// up to epoch 19 and Heze from epoch 20.
func TestHegotaDevnet0Config(t *testing.T) {
	c, err := Load("../../../docs/hegota-devnet-0/gateway.yaml")
	if err != nil {
		t.Fatal(err)
	}
	gvr, sched, err := c.Schedule()
	if err != nil {
		t.Fatal(err)
	}
	if gvr[0] != 0x6f || gvr[31] != 0xc1 || len(sched) != 9 {
		t.Fatalf("root %#x, %d schedule entries", gvr, len(sched))
	}
	at := func(e phase0.Epoch) phase0.Version {
		var v phase0.Version
		for _, s := range sched {
			if s.Epoch <= e {
				v = s.Version
			}
		}
		return v
	}
	if at(19) != (phase0.Version{0x80, 0x38, 0x95, 0x25}) || at(20) != (phase0.Version{0x90, 0x38, 0x95, 0x25}) {
		t.Fatalf("versions at 19 and 20: %#x %#x", at(19), at(20))
	}
	if g := c.GloasEpoch(); g == nil || *g != 0 {
		t.Fatalf("gloas_fork_epoch %v", g)
	}
	// No heze_fork_epoch: the fork after Gloas (epoch 20) is Heze.
	if h := c.HezeEpoch(); h != nil {
		t.Fatalf("heze_fork_epoch %v", h)
	}
	if c.Access != AccessMTLS {
		t.Fatalf("access %s", c.Access)
	}
}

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
