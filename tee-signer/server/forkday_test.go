//go:build !debugimport

package server

import (
	"fmt"
	"testing"

	"github.com/lidofinance/tee-signer/governance/setupwire"
	"github.com/lidofinance/tee-signer/signer-core/core"
	"github.com/lidofinance/tee-signer/signer-protocol"
	wireadmin "github.com/lidofinance/tee-signer/signer-protocol/wire/admin"
)

// Two forks one day (225 mainnet epochs) apart, as Gloas and Heze are
// planned. The epochs are test values.
const (
	dayGloas = startEpoch + 30
	dayHeze  = dayGloas + 225
)

var (
	dayGloasFork = setupwire.Fork{Epoch: dayGloas, Version: gloasVersion}
	dayHezeFork  = setupwire.Fork{Epoch: dayHeze, Version: hezeVersion}
)

// newForkDayEnv is a runner whose setup was made before Gloas was scheduled,
// with max_sign_epochs_ahead_of_clock ahead.
func newForkDayEnv(t *testing.T, ahead uint64) *env {
	t.Helper()
	if dvtBuild() {
		t.Skip("dv_share: the group's proofs come from the cluster")
	}
	return newEnvWith(t, nil, func(s *setupwire.Setup) {
		s.Open.ForkSchedule, s.Open.GloasForkEpoch = s.Open.ForkSchedule[:2], nil
		s.Safety.MaxSignEpochsAheadOfClock = ahead
	})
}

// clockAt sets the clock to the start of epoch.
func (e *env) clockAt(epoch uint64) { e.clock.add(testGenesis + epoch*testEpoch - e.now()) }

// openForks is an open update to version v on prev that adds forks and sets
// gloas_fork_epoch.
func (e *env) openForks(v uint64, prev [32]byte, at uint64, forks ...setupwire.Fork) *setupwire.UpdateBody {
	b := e.body(open, v, prev, at)
	b.Open.ForkSchedule = append(b.Open.ForkSchedule, forks...)
	b.Open.GloasForkEpoch = u64(dayGloas)
	return b
}

// checkDuties sends every duty of epoch to the runner with the domains of a
// client that knows both forks. Each must sign, or with want set be refused
// with want. A registration's domain follows no fork: it signs always.
func (e *env) checkDuties(epoch uint64, want backend.Status) {
	e.t.Helper()
	e.clockAt(epoch)
	e.clock.add(e.setup.Chain.SecondsPerSlot) // the block is in slot 1
	full := *e.setup
	full.Open.ForkSchedule = append(append([]setupwire.Fork(nil), full.Open.ForkSchedule...), dayGloasFork, dayHezeFork)
	full.Open.GloasForkEpoch = u64(dayGloas)
	cfg := baseConfig(&full)
	version := setupVersionAt(&full, epoch)
	dutiesAt(e.t, &full, e.pk, 7, epoch, e.now(), epoch >= dayGloas, func(what string, m backend.Message, dt backend.DomainType) backend.Signature {
		e.t.Helper()
		d, wantHere := backend.ComputeDomain(dt, version, full.Chain.GenesisValidatorsRoot), want
		if dt == backend.DomainApplicationBuilder {
			d, wantHere = backend.ComputeDomain(dt, full.Chain.GenesisForkVersion, backend.Root{}), 0
		}
		sig, err := signOver(e.t, e.srv, e.pk, m, d)
		if wantHere != 0 {
			if backend.StatusOf(err) != wantHere {
				e.t.Errorf("epoch %d %s: %v, want %v", epoch, what, err, wantHere)
			}
			return backend.Signature{1}
		}
		if err != nil {
			e.t.Fatalf("epoch %d %s: %v", epoch, what, err)
		}
		root, err := cfg.SigningRoot(m)
		if err != nil {
			e.t.Fatal(err)
		}
		if !core.Verify(e.pk, root, sig) {
			e.t.Fatalf("epoch %d %s: the signature does not verify", epoch, what)
		}
		return sig
	})
}

// Gloas and Heze one day apart, by approver-signed open updates on a running
// runner: both forks in one update, or Heze in a second one between the
// forks. Every duty signs on both sides of both forks, also after a restart
// between them.
func TestForkDayUpdates(t *testing.T) {
	for _, ahead := range []uint64{1, 2, 16} {
		for _, updates := range []int{1, 2} {
			t.Run(fmt.Sprintf("ahead %d, %d updates", ahead, updates), func(t *testing.T) {
				e := newForkDayEnv(t, ahead)
				forks := []setupwire.Fork{dayGloasFork}
				if updates == 1 {
					forks = append(forks, dayHezeFork)
				}
				b := e.openForks(1, e.groupHash(open), e.now(), forks...)
				e.mustSend(signed(t, b, first2, nil), wireadmin.ConfigAccepted)
				e.checkDuties(dayGloas-1, 0)
				e.checkDuties(dayGloas, 0)

				e.clockAt(dayGloas + 100)
				e.restart()
				if updates == 2 {
					b2 := e.openForks(2, hashOf(t, b), e.now()+testEpoch, dayGloasFork, dayHezeFork)
					e.mustSend(signed(t, b2, first2, nil), wireadmin.ConfigAccepted)
					e.restart() // pending
				}
				e.checkDuties(dayHeze-1, 0)
				e.checkDuties(dayHeze, 0)
			})
		}
	}
}

// The latest effective time of each update: the last second before epoch
// fork - max_sign_epochs_ahead_of_clock - 1. The Gloas line sets the time of
// an update with both. Between the forks the runner takes the Heze line, and
// a corrected one, until Heze's own time.
func TestForkDayDeadlines(t *testing.T) {
	for _, ahead := range []uint64{1, 2, 16} {
		t.Run(fmt.Sprint("ahead ", ahead), func(t *testing.T) {
			e := newForkDayEnv(t, ahead)
			refused := func(what string, b *setupwire.UpdateBody) {
				t.Helper()
				_, _, err := e.send(signed(t, b, first2, nil))
				if backend.StatusOf(err) != backend.StatusSchedule {
					t.Fatalf("%s: %v, want the fork rule", what, err)
				}
			}
			start := func(epoch uint64) uint64 { return testGenesis + epoch*testEpoch }

			gloasBy := start(dayGloas - ahead - 1)
			e.clock.add(gloasBy - 1 - e.now())
			v0 := e.groupHash(open)
			refused("Gloas too late", e.openForks(1, v0, gloasBy, dayGloasFork))
			refused("both too late for Gloas", e.openForks(1, v0, gloasBy, dayGloasFork, dayHezeFork))
			both := e.openForks(1, v0, gloasBy-1, dayGloasFork, dayHezeFork)
			e.mustSend(signed(t, both, first2, nil), wireadmin.ConfigAccepted)

			// Heze moves to another epoch, then back.
			e.clockAt(dayGloas + 1)
			moved := e.openForks(2, hashOf(t, both), e.now(), dayGloasFork, setupwire.Fork{Epoch: dayHeze + 40, Version: hezeVersion})
			e.mustSend(signed(t, moved, first2, nil), wireadmin.ConfigAccepted)
			hezeBy := start(dayHeze - ahead - 1)
			e.clock.add(hezeBy - 1 - e.now())
			refused("Heze too late", e.openForks(3, hashOf(t, moved), hezeBy, dayGloasFork, dayHezeFork))
			back := e.openForks(3, hashOf(t, moved), hezeBy-1, dayGloasFork, dayHezeFork)
			e.mustSend(signed(t, back, first2, nil), wireadmin.ConfigAccepted)
			if cfg := e.signer.Config(); cfg.ForkVersionAt(dayHeze) != hezeVersion || cfg.ForkVersionAt(dayHeze-1) != gloasVersion {
				t.Fatal("the core does not hold the last schedule")
			}
		})
	}
}

// A runner that missed Gloas takes, before Heze's own time, an update with
// the Heze line alone and gloas_fork_epoch at Heze. It signs nothing of the
// day between the forks and every duty from Heze on.
func TestForkDayMissedGloas(t *testing.T) {
	e := newForkDayEnv(t, 2)
	e.checkDuties(dayGloas, backend.StatusDomainMismatch)
	b := e.openForks(1, e.groupHash(open), e.now(), dayHezeFork)
	b.Open.GloasForkEpoch = u64(dayHeze)
	e.mustSend(signed(t, b, first2, nil), wireadmin.ConfigAccepted)
	e.checkDuties(dayHeze-1, backend.StatusDomainMismatch)
	e.checkDuties(dayHeze, 0)
}

// A runner that missed the Heze line signs every Gloas duty up to Heze and
// refuses every duty from Heze on with DOMAIN_MISMATCH. It takes the line no
// more, also not after a restart.
func TestForkDayMissedHeze(t *testing.T) {
	e := newForkDayEnv(t, 2)
	b := e.openForks(1, e.groupHash(open), e.now(), dayGloasFork)
	e.mustSend(signed(t, b, first2, nil), wireadmin.ConfigAccepted)
	e.checkDuties(dayGloas, 0)
	e.checkDuties(dayHeze-1, 0)
	e.checkDuties(dayHeze, backend.StatusDomainMismatch)
	e.restart()
	_, _, err := e.send(signed(t, e.openForks(2, hashOf(t, b), e.now(), dayGloasFork, dayHezeFork), first2, nil))
	wantCode(t, err, backend.StatusSchedule, "fork rule")
	e.checkDuties(dayHeze+5, backend.StatusDomainMismatch)
}
