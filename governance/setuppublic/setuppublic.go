// Package setuppublic is the public form of a setup: every leaf of the
// policy tree with its salt, and platform_commitment in place of the
// private part. A reader gets the setup_hash from it, as from the setup,
// and every public value, and learns nothing of the signer's name, its
// client CA, its stores or its key release: those are behind the
// commitment, a salted hash.
//
// Only tools use the form: an operator hands it to someone who checks an
// attestation (signer-admin attest-proof and proof-verify). No runner
// reads it, and no program of a release image links this package, so it
// lives outside package setupwire: a file added there changes the bytes
// of every binary that links setupwire, and with them the image
// measurements.
//
// It builds on setupwire's exported functions only. The public part has 17
// leaves of fixed size, which this package writes and reads itself
// (publicLayout); Of holds them to setupwire's own leaves, so a format
// this package does not know is refused, not misread. The locked and the
// open group travel each as the body of a config update (setupwire's
// UpdateBody, its strict codec), with fixed header values that mean
// nothing: version 1, no prev_hash, no activate_at.
//
//	public setup = 'P' {value of each public leaf} {salt[32] of each public leaf}
//	               locked_len:u32 locked_body open_len:u32 open_body
//	               platform_commitment[32]
//
// setup_hash is SetupHashOf(policy_root, platform_commitment), with
// policy_root over the three group roots, as in setupwire (policy.go).
package setuppublic

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"

	"github.com/lidofinance/tee-signer/governance/setupwire"
)

const kind = 'P'

// Setup is a setup without its private part.
type Setup struct {
	ClusterID              [32]byte
	HandoverGeneration     uint64
	Chain                  setupwire.Chain
	Safety                 setupwire.Safety
	MaxKeys                uint32
	SlashingLogMinLockDays uint32
	SigningMode            setupwire.SigningMode
	Locked                 setupwire.Locked
	Open                   setupwire.Open
	PolicySalts            setupwire.PolicySalts
	// PlatformCommitment is the setup's platform_commitment.
	PlatformCommitment [32]byte
}

// publicLayout is the public part: each leaf's name, the size of its value
// and how it is written and read. The order and names are setupwire's
// (LeafNames); init checks that.
var publicLayout = []struct {
	name  string
	size  int
	write func(p *Setup, b []byte)
	read  func(p *Setup, b []byte)
}{
	{"setup_format_version", 1, func(_ *Setup, b []byte) { b[0] = setupwire.FormatVersion }, func(*Setup, []byte) {}},
	{"cluster_id", 32, func(p *Setup, b []byte) { copy(b, p.ClusterID[:]) }, func(p *Setup, b []byte) { copy(p.ClusterID[:], b) }},
	{"handover_generation", 8, func(p *Setup, b []byte) { be.PutUint64(b, p.HandoverGeneration) }, func(p *Setup, b []byte) { p.HandoverGeneration = be.Uint64(b) }},
	{"genesis_validators_root", 32, func(p *Setup, b []byte) { copy(b, p.Chain.GenesisValidatorsRoot[:]) }, func(p *Setup, b []byte) { copy(p.Chain.GenesisValidatorsRoot[:], b) }},
	{"genesis_fork_version", 4, func(p *Setup, b []byte) { copy(b, p.Chain.GenesisForkVersion[:]) }, func(p *Setup, b []byte) { copy(p.Chain.GenesisForkVersion[:], b) }},
	{"genesis_time", 8, func(p *Setup, b []byte) { be.PutUint64(b, p.Chain.GenesisTime) }, func(p *Setup, b []byte) { p.Chain.GenesisTime = be.Uint64(b) }},
	{"seconds_per_slot", 8, func(p *Setup, b []byte) { be.PutUint64(b, p.Chain.SecondsPerSlot) }, func(p *Setup, b []byte) { p.Chain.SecondsPerSlot = be.Uint64(b) }},
	{"slots_per_epoch", 8, func(p *Setup, b []byte) { be.PutUint64(b, p.Chain.SlotsPerEpoch) }, func(p *Setup, b []byte) { p.Chain.SlotsPerEpoch = be.Uint64(b) }},
	{"preset", 1, func(p *Setup, b []byte) { b[0] = uint8(p.Chain.Preset) }, func(p *Setup, b []byte) { p.Chain.Preset = setupwire.Preset(b[0]) }},
	{"voluntary_exit_fork_version", 4, func(p *Setup, b []byte) { copy(b, p.Chain.VoluntaryExitForkVersion[:]) }, func(p *Setup, b []byte) { copy(p.Chain.VoluntaryExitForkVersion[:], b) }},
	{"max_sign_epochs_ahead_of_clock", 8, func(p *Setup, b []byte) { be.PutUint64(b, p.Safety.MaxSignEpochsAheadOfClock) }, func(p *Setup, b []byte) { p.Safety.MaxSignEpochsAheadOfClock = be.Uint64(b) }},
	{"slashing_mark_prewrite.block_slots", 8, func(p *Setup, b []byte) { be.PutUint64(b, p.Safety.SlashingMarkPrewrite.BlockSlots) }, func(p *Setup, b []byte) { p.Safety.SlashingMarkPrewrite.BlockSlots = be.Uint64(b) }},
	{"slashing_mark_prewrite.source_epochs", 8, func(p *Setup, b []byte) { be.PutUint64(b, p.Safety.SlashingMarkPrewrite.SourceEpochs) }, func(p *Setup, b []byte) { p.Safety.SlashingMarkPrewrite.SourceEpochs = be.Uint64(b) }},
	{"slashing_mark_prewrite.target_epochs", 8, func(p *Setup, b []byte) { be.PutUint64(b, p.Safety.SlashingMarkPrewrite.TargetEpochs) }, func(p *Setup, b []byte) { p.Safety.SlashingMarkPrewrite.TargetEpochs = be.Uint64(b) }},
	{"max_keys", 4, func(p *Setup, b []byte) { be.PutUint32(b, p.MaxKeys) }, func(p *Setup, b []byte) { p.MaxKeys = be.Uint32(b) }},
	{"slashing_log_min_lock_days", 4, func(p *Setup, b []byte) { be.PutUint32(b, p.SlashingLogMinLockDays) }, func(p *Setup, b []byte) { p.SlashingLogMinLockDays = be.Uint32(b) }},
	{"signing_mode", 1, func(p *Setup, b []byte) { b[0] = uint8(p.SigningMode) }, func(p *Setup, b []byte) { p.SigningMode = setupwire.SigningMode(b[0]) }},
}

var be = binary.BigEndian

// layoutErr is set when setupwire's public leaves are not the ones this
// package knows. Every function then fails with it.
var layoutErr = func() error {
	names, _, _ := setupwire.LeafNames()
	if len(names) != len(publicLayout) || len(names) != setupwire.NumPublicLeaves {
		return fmt.Errorf("setuppublic: setupwire has %d public leaves, this package knows %d", len(names), len(publicLayout))
	}
	for i, n := range names {
		if publicLayout[i].name != n {
			return fmt.Errorf("setuppublic: public leaf %d is %q in setupwire, %q here", i, n, publicLayout[i].name)
		}
	}
	return nil
}()

// Of is the public form of s. It refuses a setup whose public leaves, as
// setupwire makes them, differ from the ones this package writes.
func Of(s *setupwire.Setup) (*Setup, error) {
	pc, err := s.PlatformCommitment()
	if err != nil {
		return nil, err
	}
	p := &Setup{
		ClusterID: s.ClusterID, HandoverGeneration: s.HandoverGeneration, Chain: s.Chain, Safety: s.Safety,
		MaxKeys: s.MaxKeys, SlashingLogMinLockDays: s.SlashingLogMinLockDays, SigningMode: s.SigningMode,
		Locked: s.Locked, Open: s.Open, PolicySalts: s.PolicySalts, PlatformCommitment: pc,
	}
	mine, err := p.publicLeaves()
	if err != nil {
		return nil, err
	}
	theirs, err := s.PublicLeaves()
	if err != nil {
		return nil, err
	}
	same := slices.EqualFunc(mine, theirs, func(a, b setupwire.Leaf) bool {
		return a.Name == b.Name && bytes.Equal(a.Value, b.Value) && a.Salt == b.Salt
	})
	h, err := p.Hash()
	if err != nil {
		return nil, err
	}
	want, err := s.Hash()
	if err != nil {
		return nil, err
	}
	if !same || h != want {
		return nil, errors.New("setuppublic: the public form does not give the setup's leaves and setup_hash; this tool does not know the setup's format")
	}
	return p, nil
}

// Check applies the value rules of the public part and of both groups, and
// checks the salts and the commitment. The rules that read the private
// part (the platform's, signing_mode = single on GCP) are not here: the
// runner applied them to the setup the commitment stands for.
func (p *Setup) Check() error {
	if layoutErr != nil {
		return layoutErr
	}
	switch {
	case p.ClusterID == ([32]byte{}):
		return errors.New("public setup: cluster_id is zero")
	case p.HandoverGeneration == 0:
		return errors.New("public setup: handover_generation is 0, want 1 or more")
	case p.MaxKeys == 0 || p.MaxKeys > setupwire.MaxKeysCap:
		return fmt.Errorf("public setup: max_keys %d, want 1 to %d", p.MaxKeys, setupwire.MaxKeysCap)
	case p.SlashingLogMinLockDays == 0 || p.SlashingLogMinLockDays > setupwire.MaxLockDays:
		return fmt.Errorf("public setup: slashing_log_min_lock_days %d, want 1 to %d", p.SlashingLogMinLockDays, setupwire.MaxLockDays)
	case !slices.Contains(setupwire.SigningModeNames(), p.SigningMode.String()) || p.SigningMode.String() == "":
		return fmt.Errorf("public setup: signing_mode %d", p.SigningMode)
	case p.PlatformCommitment == ([32]byte{}):
		return errors.New("public setup: platform_commitment is zero")
	}
	if err := p.Chain.Check(); err != nil {
		return err
	}
	if err := p.Safety.Check(); err != nil {
		return err
	}
	if len(p.PolicySalts.Public) != len(publicLayout) {
		return fmt.Errorf("public setup: %d public salts, want %d", len(p.PolicySalts.Public), len(publicLayout))
	}
	for i, s := range p.PolicySalts.Public {
		if s == ([32]byte{}) {
			return fmt.Errorf("public setup: public salt %d is zero", i)
		}
	}
	// Leaves checks the group's values and its salts.
	if _, err := p.Locked.Leaves(p.PolicySalts.Locked); err != nil {
		return err
	}
	if err := setupwire.CheckSlotTimes(&p.Chain, p.Locked.SlotTimeChanges); err != nil {
		return fmt.Errorf("locked: %w", err)
	}
	if _, err := p.Open.Leaves(p.PolicySalts.Open); err != nil {
		return err
	}
	return nil
}

// publicLeaves are the leaves of the public part, as Setup.PublicLeaves of
// setupwire gives them.
func (p *Setup) publicLeaves() ([]setupwire.Leaf, error) {
	if err := p.Check(); err != nil {
		return nil, err
	}
	out := make([]setupwire.Leaf, len(publicLayout))
	for i, f := range publicLayout {
		v := make([]byte, f.size)
		f.write(p, v)
		out[i] = setupwire.Leaf{Name: f.name, Value: v, Salt: p.PolicySalts.Public[i]}
	}
	return out, nil
}

// body wraps a group as a config update body, the form setupwire's codec
// carries a group and its salts in. Version 1, no prev_hash and no
// activate_at: the header is a fixed frame, not an update.
func (p *Setup) body(g setupwire.Group) *setupwire.UpdateBody {
	b := &setupwire.UpdateBody{ClusterID: p.ClusterID, ChainHash: p.Chain.Hash(), Group: g, Version: 1}
	if g == setupwire.GroupLocked {
		l := p.Locked
		b.Locked, b.Salts = &l, p.PolicySalts.Locked
	} else {
		o := p.Open
		b.Open, b.Salts = &o, p.PolicySalts.Open
	}
	return b
}

// Encode checks the public form and returns its bytes.
func (p *Setup) Encode() ([]byte, error) {
	leaves, err := p.publicLeaves()
	if err != nil {
		return nil, err
	}
	out := []byte{kind}
	for _, l := range leaves {
		out = append(out, l.Value...)
	}
	for _, l := range leaves {
		out = append(out, l.Salt[:]...)
	}
	for _, g := range []setupwire.Group{setupwire.GroupLocked, setupwire.GroupOpen} {
		b, err := p.body(g).Encode()
		if err != nil {
			return nil, err
		}
		out = be.AppendUint32(out, uint32(len(b)))
		out = append(out, b...)
	}
	out = append(out, p.PlatformCommitment[:]...)
	if len(out) > setupwire.MaxSetup {
		return nil, fmt.Errorf("public setup: %d bytes, at most %d", len(out), setupwire.MaxSetup)
	}
	return out, nil
}

// Decode reads a public form strictly: a kind or format it does not know,
// a short or long input, a value the checks refuse, a zero salt and
// anything that does not encode back to the same bytes are refused.
func Decode(raw []byte) (*Setup, error) {
	if layoutErr != nil {
		return nil, layoutErr
	}
	if len(raw) > setupwire.MaxSetup {
		return nil, fmt.Errorf("setuppublic: public setup is %d bytes, at most %d", len(raw), setupwire.MaxSetup)
	}
	short := errors.New("setuppublic: public setup too short")
	b := raw
	take := func(n int) []byte {
		if b == nil || n > len(b) {
			b = nil
			return nil
		}
		v := b[:n]
		b = b[n:]
		return v
	}
	if k := take(1); k == nil {
		return nil, short
	} else if k[0] != kind {
		return nil, fmt.Errorf("setuppublic: not a public setup (kind byte %#02x, want %#02x)", k[0], kind)
	}
	p := &Setup{}
	for _, f := range publicLayout {
		v := take(f.size)
		if v == nil {
			return nil, short
		}
		if f.name == "setup_format_version" && v[0] != setupwire.FormatVersion {
			return nil, fmt.Errorf("setuppublic: setup format %d, want %d", v[0], setupwire.FormatVersion)
		}
		f.read(p, v)
	}
	for range publicLayout {
		v := take(32)
		if v == nil {
			return nil, short
		}
		p.PolicySalts.Public = append(p.PolicySalts.Public, [32]byte(v))
	}
	for _, g := range []setupwire.Group{setupwire.GroupLocked, setupwire.GroupOpen} {
		n := take(4)
		if n == nil {
			return nil, short
		}
		enc := take(int(be.Uint32(n)))
		if enc == nil {
			return nil, short
		}
		body, err := setupwire.DecodeUpdateBody(enc)
		if err != nil {
			return nil, fmt.Errorf("setuppublic: %s group: %w", g, err)
		}
		switch {
		case body.Group != g:
			return nil, fmt.Errorf("setuppublic: the %s group holds a %s group", g, body.Group)
		case g == setupwire.GroupLocked:
			p.Locked, p.PolicySalts.Locked = *body.Locked, body.Salts
		default:
			p.Open, p.PolicySalts.Open = *body.Open, body.Salts
		}
	}
	c := take(32)
	if c == nil {
		return nil, short
	}
	p.PlatformCommitment = [32]byte(c)
	if len(b) != 0 {
		return nil, fmt.Errorf("setuppublic: %d trailing bytes", len(b))
	}
	// The frame of each group (cluster, chain hash, version) is checked
	// here: another frame encodes to other bytes.
	again, err := p.Encode()
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(again, raw) {
		return nil, errors.New("setuppublic: public setup does not encode back to the same bytes")
	}
	return p, nil
}

// GroupHash is the hash of a group at version 0, as Setup.GroupHash of
// setupwire.
func (p *Setup) GroupHash(g setupwire.Group) ([32]byte, error) {
	if err := p.Check(); err != nil {
		return [32]byte{}, err
	}
	switch g {
	case setupwire.GroupLocked:
		return p.Locked.Root(p.PolicySalts.Locked)
	case setupwire.GroupOpen:
		return p.Open.Root(p.PolicySalts.Open)
	}
	return [32]byte{}, fmt.Errorf("unknown group %d", g)
}

// PolicyRoot is policy_root, as Setup.PolicyRoot of setupwire.
func (p *Setup) PolicyRoot() ([32]byte, error) {
	pub, err := p.publicLeaves()
	if err != nil {
		return [32]byte{}, err
	}
	lr, err := p.Locked.Root(p.PolicySalts.Locked)
	if err != nil {
		return [32]byte{}, err
	}
	or, err := p.Open.Root(p.PolicySalts.Open)
	if err != nil {
		return [32]byte{}, err
	}
	return setupwire.PolicyRootOf(setupwire.GroupRoot(pub), lr, or), nil
}

// Hash is the setup_hash of the setup the public form stands for:
// SetupHashOf over its policy_root and the commitment.
func (p *Setup) Hash() ([32]byte, error) {
	pr, err := p.PolicyRoot()
	if err != nil {
		return [32]byte{}, err
	}
	return setupwire.SetupHashOf(pr, p.PlatformCommitment), nil
}
