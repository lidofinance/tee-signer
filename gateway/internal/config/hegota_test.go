package config

import (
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
	if c.Access != AccessMTLS {
		t.Fatalf("access %s", c.Access)
	}
}
