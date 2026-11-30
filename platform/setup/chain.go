package setup

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/lidofinance/tee-signer/governance/setupwire"
	"github.com/lidofinance/tee-signer/signer-protocol"
)

// ChainFile is a runner chain.json (core.Config's file form, governance/chains):
// what the images held before the setup. The deploy scripts still pick a
// chain by name (governance/chains/chain.sh), so they compare the setup with it.
type ChainFile struct {
	GenesisValidatorsRoot    backend.Root    `json:"genesis_validators_root"`
	GenesisForkVersion       backend.Version `json:"genesis_fork_version"`
	Forks                    []chainFork     `json:"forks"`
	VoluntaryExitForkVersion backend.Version `json:"voluntary_exit_fork_version"`
	GenesisTime              uint64          `json:"genesis_time"`
	SecondsPerSlot           uint64          `json:"seconds_per_slot"`
	SlotsPerEpoch            uint64          `json:"slots_per_epoch"`

	MaxEpochsAhead               uint64            `json:"max_epochs_ahead"`
	FeeRecipients                []backend.Address `json:"fee_recipients"`
	GasLimitMin                  uint64            `json:"gas_limit_min"`
	GasLimitMax                  uint64            `json:"gas_limit_max"`
	RegistrationMaxFutureSeconds uint64            `json:"registration_max_future_seconds"`
	CommitAhead                  struct {
		BlockSlots   uint64 `json:"block_slots"`
		SourceEpochs uint64 `json:"source_epochs"`
		TargetEpochs uint64 `json:"target_epochs"`
	} `json:"commit_ahead"`
	AllowUnverifiedNonslashable bool    `json:"allow_unverified_nonslashable"`
	Preset                      string  `json:"preset,omitempty"`
	GloasForkEpoch              *uint64 `json:"gloas_fork_epoch,omitempty"`
}

type chainFork struct {
	Epoch   uint64          `json:"epoch"`
	Version backend.Version `json:"version"`
}

// ParseChainFile reads a runner chain.json strictly.
func ParseChainFile(b []byte) (*ChainFile, error) {
	var c ChainFile
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("chain.json: %w", err)
	}
	if c.SecondsPerSlot == 0 || c.SlotsPerEpoch == 0 {
		return nil, errors.New("chain.json: seconds_per_slot and slots_per_epoch must be non-zero")
	}
	if err := checkPreset(c.Preset); err != nil {
		return nil, err
	}
	return &c, nil
}

// checkPreset accepts the presets core.Config accepts: mainnet, minimal, or
// none (the preset then follows slots_per_epoch).
func checkPreset(p string) error {
	switch p {
	case "", "mainnet", "minimal":
		return nil
	}
	return fmt.Errorf("chain.json: preset %q, want mainnet or minimal", p)
}

// preset is the preset in force, as core.Config.PresetName decides it.
func (c *ChainFile) preset() string {
	switch {
	case c.Preset != "":
		return c.Preset
	case c.SlotsPerEpoch == 8:
		return "minimal"
	}
	return "mainnet"
}

// Schedule is the file's fork schedule as a setup holds it: one fork per
// epoch. Where the file lists several forks at one epoch (Hoodi starts at
// epoch 0 with four), the last one is in force from that epoch, so it is
// the one kept: the signer computes the same domain for every epoch.
func (c *ChainFile) Schedule() ([]setupwire.Fork, error) {
	var out []setupwire.Fork
	for i, f := range c.Forks {
		if i > 0 && f.Epoch < c.Forks[i-1].Epoch {
			return nil, errors.New("chain.json: forks must be in ascending epoch order")
		}
		if n := len(out); n > 0 && out[n-1].Epoch == f.Epoch {
			out[n-1].Version = f.Version
			continue
		}
		out = append(out, setupwire.Fork{Epoch: f.Epoch, Version: f.Version})
	}
	return out, nil
}

// LackingFork is a fork of the chain file that a setup made before it lacks.
// Gloas says the file's gloas_fork_epoch is this fork's epoch and the setup
// has none, so the open update that adds the fork must set gloas_fork_epoch
// to that epoch too.
type LackingFork struct {
	setupwire.Fork
	Gloas bool
}

// CompareChain refuses a setup whose chain identity or first fork schedule
// differs from the chain file's: the fields governance/chains/chain.sh calls
// chain fields, with the forks as Schedule gives them.
//
// One difference passes: a setup made before the file got its latest forks.
// Its schedule is then the start of the file's (the same fork at every
// position, the file's other forks all later than the setup's last one), and
// its gloas_fork_epoch is the file's, or absent when the file's is the epoch
// of one of those later forks. CompareChain returns the forks such a setup
// lacks: the signer gets them by an open update, and the caller warns or
// refuses by the clock (CheckLackingForks).
func CompareChain(s *setupwire.Setup, c *ChainFile) (lacks []LackingFork, err error) {
	sched, err := c.Schedule()
	if err != nil {
		return nil, err
	}
	fileGloas := c.GloasForkEpoch
	if have := s.Open.ForkSchedule; len(have) > 0 && len(have) < len(sched) &&
		slices.Equal(have, sched[:len(have)]) && sched[len(have)].Epoch > have[len(have)-1].Epoch {
		for _, f := range sched[len(have):] {
			gloas := s.Open.GloasForkEpoch == nil && c.GloasForkEpoch != nil && f.Epoch == *c.GloasForkEpoch
			if gloas {
				fileGloas = nil
			}
			lacks = append(lacks, LackingFork{Fork: f, Gloas: gloas})
		}
		sched = sched[:len(have)]
	}
	ch := &s.Chain
	var diffs []string
	diff := func(name string, setup, file any) {
		if fmt.Sprint(setup) != fmt.Sprint(file) {
			diffs = append(diffs, fmt.Sprintf("%s: setup %v, chain.json %v", name, setup, file))
		}
	}
	forks := func(fs []setupwire.Fork) string {
		parts := make([]string, len(fs))
		for i, f := range fs {
			parts[i] = fmt.Sprintf("%d:%#x", f.Epoch, f.Version[:])
		}
		return "[" + strings.Join(parts, " ") + "]"
	}
	diff("genesis_validators_root", fmt.Sprintf("%#x", ch.GenesisValidatorsRoot[:]), fmt.Sprintf("%#x", c.GenesisValidatorsRoot[:]))
	diff("genesis_fork_version", fmt.Sprintf("%#x", ch.GenesisForkVersion[:]), fmt.Sprintf("%#x", c.GenesisForkVersion[:]))
	diff("genesis_time", ch.GenesisTime, c.GenesisTime)
	diff("seconds_per_slot", ch.SecondsPerSlot, c.SecondsPerSlot)
	diff("slots_per_epoch", ch.SlotsPerEpoch, c.SlotsPerEpoch)
	diff("preset", ch.Preset, c.preset())
	diff("voluntary_exit_fork_version", fmt.Sprintf("%#x", ch.VoluntaryExitForkVersion[:]), fmt.Sprintf("%#x", c.VoluntaryExitForkVersion[:]))
	diff("fork_schedule", forks(s.Open.ForkSchedule), forks(sched))
	gloas := func(p *uint64) string {
		if p == nil {
			return "none"
		}
		return fmt.Sprint(*p)
	}
	diff("gloas_fork_epoch", gloas(s.Open.GloasForkEpoch), gloas(fileGloas))
	if len(diffs) > 0 {
		return nil, fmt.Errorf("the setup is not of this chain: %s", strings.Join(diffs, "; "))
	}
	return lacks, nil
}

// CheckLackingForks decides, at time now, what the forks a setup lacks
// (CompareChain) mean for its signer. The core takes a schedule change only
// before the deadline epoch fork - max_sign_epochs_ahead_of_clock - 1
// starts. The current epoch comes from the setup's genesis time, slot time
// and slot time changes.
//
// Before the deadline epoch the fork gets a warning: the open update can
// still come into force. From the deadline epoch on the fork is an error: a
// signer made from this setup signs under the old fork version for good.
// hasUpdate is the operator's word that the running signer already took the
// open update; the fork then gets a warning instead.
func CheckLackingForks(s *setupwire.Setup, lacks []LackingFork, now time.Time, hasUpdate bool) (warnings []string, err error) {
	var t uint64
	if u := now.Unix(); u > 0 {
		t = uint64(u)
	}
	epoch := setupwire.NewSlotClock(&s.Chain, s.Locked.SlotTimeChanges).EpochAt(t)
	var late []string
	for _, f := range lacks {
		deadline := uint64(0)
		if m := s.Safety.MaxSignEpochsAheadOfClock + 1; f.Epoch > m {
			deadline = f.Epoch - m
		}
		what, it := fmt.Sprintf("fork %d %#x", f.Epoch, f.Version[:]), "it"
		if f.Gloas {
			what, it = fmt.Sprintf("%s and gloas_fork_epoch %d", what, f.Epoch), "them"
		}
		switch {
		case epoch < deadline:
			warnings = append(warnings, fmt.Sprintf("the setup lacks %s: the open update that adds %s must be in force before epoch %d (now epoch %d)", what, it, deadline, epoch))
		case hasUpdate:
			warnings = append(warnings, fmt.Sprintf("the setup lacks %s, and the open update that adds %s had to be in force before epoch %d (now epoch %d): passed on -has-fork-update, the signer must hold that update", what, it, deadline, epoch))
		default:
			late = append(late, fmt.Sprintf("the setup lacks %s, and the open update that adds %s had to be in force before epoch %d (now epoch %d)", what, it, deadline, epoch))
		}
	}
	if len(late) > 0 {
		return warnings, fmt.Errorf("%s: the signer must already hold an open update with every fork named here; a signer without it cannot take it any more and needs a new setup. If the running signer took the update in time, run setup-tool check again with -has-fork-update (the deploy scripts: SETUP_HAS_FORK_UPDATE=1)", strings.Join(late, "; "))
	}
	return warnings, nil
}

// ChainLines writes the chain, safety and open parts of a human setup file
// from a chain file, and the locked values the file holds, for an operator
// who builds a setup for a chain (platform-azure/deploy/chain-from-devnet.sh writes
// a devnet's chain.json). The rest of the setup (names, platform,
// approvers) is the operator's.
func ChainLines(c *ChainFile) (string, error) {
	sched, err := c.Schedule()
	if err != nil {
		return "", err
	}
	if err := checkPreset(c.Preset); err != nil {
		return "", err
	}
	var b strings.Builder
	// kv writes one "key = value" line. A value with a byte outside
	// printable ASCII (a newline would start another line) is refused.
	var bad error
	kv := func(k string, v any) {
		s := fmt.Sprint(v)
		for i := 0; i < len(s); i++ {
			if s[i] < 0x20 || s[i] > 0x7e {
				if bad == nil {
					bad = fmt.Errorf("chain.json: %s %q has a byte outside printable ASCII", k, s)
				}
				return
			}
		}
		fmt.Fprintf(&b, "%s = %s\n", k, s)
	}
	hex := func(p []byte) string { return fmt.Sprintf("0x%x", p) }
	b.WriteString("# chain: fixed for the life of the signer\n")
	kv("genesis_validators_root", hex(c.GenesisValidatorsRoot[:]))
	kv("genesis_fork_version", hex(c.GenesisForkVersion[:]))
	kv("genesis_time", c.GenesisTime)
	kv("seconds_per_slot", c.SecondsPerSlot)
	kv("slots_per_epoch", c.SlotsPerEpoch)
	kv("preset", c.preset())
	kv("voluntary_exit_fork_version", hex(c.VoluntaryExitForkVersion[:]))
	b.WriteString("\n# safety: fixed; the floor margin is max_sign_epochs_ahead_of_clock + 1\n")
	kv("max_sign_epochs_ahead_of_clock", c.MaxEpochsAhead)
	kv("slashing_mark_prewrite.block_slots", c.CommitAhead.BlockSlots)
	kv("slashing_mark_prewrite.source_epochs", c.CommitAhead.SourceEpochs)
	kv("slashing_mark_prewrite.target_epochs", c.CommitAhead.TargetEpochs)
	b.WriteString("\n# locked: the values chain.json holds; add the others\n")
	for _, a := range c.FeeRecipients {
		kv("allowed_fee_recipients", hex(a[:]))
	}
	kv("builder_gas_limit_min", c.GasLimitMin)
	kv("builder_gas_limit_max", c.GasLimitMax)
	kv("builder_registration_max_future_seconds", c.RegistrationMaxFutureSeconds)
	kv("allow_unverified_nonslashable_signing", c.AllowUnverifiedNonslashable)
	b.WriteString("\n# open: the fork schedule, one fork per epoch\n")
	for _, f := range sched {
		kv("fork_schedule", fmt.Sprintf("%d %s", f.Epoch, hex(f.Version[:])))
	}
	if c.GloasForkEpoch != nil {
		kv("gloas_fork_epoch", *c.GloasForkEpoch)
	}
	if bad != nil {
		return "", bad
	}
	return b.String(), nil
}
