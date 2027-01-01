package main

import (
	"fmt"
	"testing"
	"time"

	"github.com/lidofinance/tee-signer/governance/setupwire"
)

// The latest draft times docs/upgrade.md gives for Gloas on mainnet, and
// those of a Heze 225 epochs (one day) later. That Heze epoch is a test
// value: mainnet has none yet. A draft at the listed second is refused, one
// second earlier it passes. The Gloas time holds for the Gloas line alone and
// for an update with both lines. The Heze time holds for the second update,
// drafted once the first is in force, and for a signer that missed Gloas.
func TestForkDayDraftTimes(t *testing.T) {
	const gloas, heze = 505600, 505600 + 225
	margin := 10 * time.Minute // the default of draft -margin
	fork := func(e uint64, v byte) setupwire.Fork { return setupwire.Fork{Epoch: e, Version: [4]byte{v}} }
	g := uint64(gloas)
	fulu := &setupwire.Open{ForkSchedule: []setupwire.Fork{fork(411392, 6)}}
	first := &setupwire.Open{ForkSchedule: []setupwire.Fork{fork(411392, 6), fork(gloas, 7)}, GloasForkEpoch: &g}
	both := &setupwire.Open{ForkSchedule: []setupwire.Fork{fork(411392, 6), fork(gloas, 7), fork(heze, 8)}, GloasForkEpoch: &g}
	h := uint64(heze)
	missed := &setupwire.Open{ForkSchedule: []setupwire.Fork{fork(411392, 6), fork(heze, 8)}, GloasForkEpoch: &h}
	for _, c := range []struct {
		ahead     uint64
		timeOfDay string
	}{{1, "14:17:35"}, {2, "14:11:11"}, {16, "12:41:35"}} {
		s := &setupwire.Setup{Chain: setupwire.Chain{GenesisTime: setupwire.MainnetGenesisTime, SecondsPerSlot: setupwire.MainnetSecondsPerSlot,
			SlotsPerEpoch: setupwire.MainnetSlotsPerEpoch}, Safety: setupwire.Safety{MaxSignEpochsAheadOfClock: c.ahead}}
		for _, u := range []struct {
			name, day string
			old, next *setupwire.Open
			epoch     uint64
		}{
			{"Gloas alone", "2027-01-26", fulu, first, gloas},
			{"Gloas and Heze in one update", "2027-01-26", fulu, both, gloas},
			{"Heze after Gloas", "2027-01-27", first, both, heze},
			{"Heze without Gloas", "2027-01-27", fulu, missed, heze},
		} {
			t.Run(fmt.Sprintf("%s, ahead %d", u.name, c.ahead), func(t *testing.T) {
				late, err := time.Parse(time.DateTime, u.day+" "+c.timeOfDay)
				if err != nil {
					t.Fatal(err)
				}
				at := uint64(late.Add(margin).Unix())
				lists := [][]setupwire.SlotTimeChange{nil}
				if e, _, clash := forkClash(s, lists, u.old, u.next, at); !clash || e != u.epoch {
					t.Fatalf("a draft at %s passes (epoch %d)", late, e)
				}
				if e, limit, clash := forkClash(s, lists, u.old, u.next, at-1); clash {
					t.Fatalf("a draft one second before %s: epoch %d is not above %d", late, e, limit)
				}
			})
		}
	}
}
