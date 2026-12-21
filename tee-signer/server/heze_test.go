//go:build !debugimport

package server

import (
	"encoding/binary"
	"testing"

	"github.com/lidofinance/tee-signer/governance/setupwire"
	"github.com/lidofinance/tee-signer/signer-core/core"
	"github.com/lidofinance/tee-signer/signer-protocol"
	"github.com/lidofinance/tee-signer/signer-protocol/wire"
)

// hezeEpoch and hezeVersion add a Heze fork (the Hegota CL fork) to the
// dev sample chain, which has Gloas at epoch 20 (version 0x03000010).
// Validators sign with BLS at Heze under the same domain types; only the
// fork version changes.
const hezeEpoch = startEpoch + 10

var (
	gloasVersion = backend.Version{0x03, 0, 0, 0x10}
	hezeVersion  = backend.Version{0x0a, 0, 0, 0x10}
)

func withHeze(s *setupwire.Setup) {
	s.Open.ForkSchedule = append(s.Open.ForkSchedule, setupwire.Fork{Epoch: hezeEpoch, Version: hezeVersion})
}

// signWith sends SIGN for m under domain d, as a client that computes the
// domain itself (Eplix), and returns the signature.
func (e *tgtEnv) signWith(pk backend.Pubkey, m backend.Message, d backend.Root) (backend.Signature, error) {
	e.t.Helper()
	var sig backend.Signature
	p, err := wire.EncodeSign(backend.SignRequest{Pubkey: pk, Message: m, Domain: d})
	if err != nil {
		e.t.Fatal(err)
	}
	out, err := e.srv.dispatch(ctx, wire.Frame{Type: wire.TypeSign, Payload: p})
	if err == nil {
		if len(out) != len(sig) {
			e.t.Fatalf("%v: %d signature bytes", m.Kind(), len(out))
		}
		copy(sig[:], out)
	}
	return sig, err
}

// hezeAggregate is a Gloas-form AggregateAndProof (minimal preset) for
// validator index 9 at slot.
func hezeAggregate(t *testing.T, slot, epoch uint64, proof backend.Signature) *backend.AggregateAndProof {
	t.Helper()
	le := binary.LittleEndian
	b := le.AppendUint64(nil, 9)
	b = le.AppendUint32(b, 108)
	b = append(b, proof[:]...)
	b = le.AppendUint32(b, 4+128+96+1)
	data, err := backend.EncodeSSZ(&backend.AttestationData{Slot: slot, BeaconBlockRoot: backend.Root{0xbb},
		Source: backend.Checkpoint{Epoch: epoch - 1, Root: backend.Root{5}}, Target: backend.Checkpoint{Epoch: epoch, Root: backend.Root{7}}})
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, data...)
	b = append(b, make([]byte, 96)...)
	b = append(b, 0x01, 0x03) // committee_bits, aggregation_bits
	return &backend.AggregateAndProof{Form: backend.AggregateGloas, SSZ: b}
}

// The SIGN requests a validator client that talks to the runner directly
// (Eplix: key, kind, its own domain, the message) sends at Heze. The
// runner signs every duty kind under the Heze fork version with the
// domain types of Gloas, and each signature verifies against the signing
// root from compute_domain(type, HEZE_FORK_VERSION, genesis_validators_root).
// A client that does not know Heze computes the domain with the Gloas
// version and gets DOMAIN_MISMATCH, never a signature.
func TestHezeSignRequests(t *testing.T) {
	e := newTgtEnv(t, "dev", withHeze)
	cfg := e.signer.Config()
	if cfg.GloasForkEpoch == nil || *cfg.GloasForkEpoch != 20 {
		t.Fatalf("the dev sample setup no longer schedules Gloas at epoch 20: %v", cfg.GloasForkEpoch)
	}
	if got := cfg.ForkVersionAt(hezeEpoch); got != hezeVersion {
		t.Fatalf("fork version at Heze %#x", got)
	}
	sk, pk := newKey(t)
	if err := e.importSealed(pk, sk, 9, nil); err != nil {
		t.Fatal(err)
	}
	gvr := e.setup.Chain.GenesisValidatorsRoot
	spe := cfg.SlotsPerEpoch

	// Before Heze (Gloas in force): an attestation under the Gloas version,
	// above the fresh key's floor.
	f := e.floorOf()
	if f+2 >= hezeEpoch {
		t.Fatalf("floor %d too close to the Heze epoch", f)
	}
	e.clock.add((f + 2 - startEpoch) * testEpoch)
	pre := vote(f+1, f+2)
	if _, err := e.signWith(pk, pre, backend.ComputeDomain(backend.DomainBeaconAttester, gloasVersion, gvr)); err != nil {
		t.Fatalf("Gloas attestation before Heze: %v", err)
	}

	e.clock.add((hezeEpoch - f - 2) * testEpoch)
	E := uint64(hezeEpoch)
	slot := E * spe
	signed := func(what string, m backend.Message, dt backend.DomainType, version backend.Version) backend.Signature {
		t.Helper()
		d := backend.ComputeDomain(dt, version, gvr)
		if dt == backend.DomainApplicationBuilder {
			d = backend.ComputeDomain(dt, version, backend.Root{})
		}
		if cd, err := cfg.MessageDomain(m); err != nil || cd != d {
			t.Fatalf("%s: the runner config gives domain %#x (%v), want %#x", what, cd, err, d)
		}
		sig, err := e.signWith(pk, m, d)
		if err != nil {
			t.Fatalf("%s at Heze: %v", what, err)
		}
		root, err := cfg.SigningRoot(m)
		if err != nil {
			t.Fatal(err)
		}
		if !core.Verify(pk, root, sig) {
			t.Fatalf("%s at Heze: the signature does not verify", what)
		}
		return sig
	}
	att := vote(E-1, E)
	signed("attestation", att, backend.DomainBeaconAttester, hezeVersion)
	blk := &backend.BeaconBlockHeader{Slot: slot + 1, ProposerIndex: 9, ParentRoot: backend.Root{0xa1}, StateRoot: backend.Root{0xa2}, BodyRoot: backend.Root{0xa3}}
	signed("block", blk, backend.DomainBeaconProposer, hezeVersion)
	signed("RANDAO reveal", &backend.RootMessage{Type: backend.RootRandaoReveal, Epoch: E, ObjectRoot: backend.HashTreeRootUint64(E),
		Domain: backend.ComputeDomain(backend.DomainRandao, hezeVersion, gvr)}, backend.DomainRandao, hezeVersion)
	proof := signed("selection proof", &backend.SelectionProof{Slot: slot}, backend.DomainSelectionProof, hezeVersion)
	signed("aggregate (Gloas form)", hezeAggregate(t, slot, E, proof), backend.DomainAggregateAndProof, hezeVersion)
	signed("sync committee message", &backend.SyncCommitteeMessage{Slot: slot, BeaconBlockRoot: backend.Root{0x4d}}, backend.DomainSyncCommittee, hezeVersion)
	signed("sync selection proof", &backend.SyncSelectionProof{Slot: slot, SubcommitteeIndex: 1}, backend.DomainSyncCommitteeSelectionProof, hezeVersion)
	signed("PTC vote", &backend.PayloadAttestationData{BeaconBlockRoot: backend.Root{0xc1}, Slot: slot, PayloadPresent: true},
		backend.DomainPTCAttester, hezeVersion)
	fee := e.setup.Locked.AllowedFeeRecipients[0]
	signed("proposer preferences", &backend.ProposerPreferences{ProposalSlot: slot + 9, ValidatorIndex: 9, FeeRecipient: fee,
		TargetGasLimit: e.setup.Locked.BuilderGasLimitMin}, backend.DomainProposerPreferences, hezeVersion)
	blkRoot, err := backend.HashTreeRoot(blk)
	if err != nil {
		t.Fatal(err)
	}
	env := &backend.PayloadEnvelope{BuilderIndex: backend.BuilderIndexSelfBuild, BeaconBlockRoot: blkRoot, ParentBeaconBlockRoot: blk.ParentRoot}
	env.Payload.SlotNumber, env.Payload.FeeRecipient = blk.Slot, fee
	signed("payload envelope", env, backend.DomainBeaconBuilder, hezeVersion)
	signed("validator registration", &backend.ValidatorRegistration{FeeRecipient: fee, GasLimit: e.setup.Locked.BuilderGasLimitMin,
		Timestamp: e.now(), Pubkey: pk}, backend.DomainApplicationBuilder, e.setup.Chain.GenesisForkVersion)

	// A client without Heze in its fork schedule: the Gloas version.
	for _, m := range []backend.Message{vote(E, E+1), &backend.SelectionProof{Slot: slot + 3}} {
		dt := backend.DomainBeaconAttester
		if _, ok := m.(*backend.SelectionProof); ok {
			dt = backend.DomainSelectionProof
		}
		_, err := e.signWith(pk, m, backend.ComputeDomain(dt, gloasVersion, gvr))
		if backend.StatusOf(err) != backend.StatusDomainMismatch {
			t.Fatalf("%v under the Gloas version at Heze: %v, want DOMAIN_MISMATCH", m.Kind(), err)
		}
	}
	// The Electra aggregate form stays refused after Gloas.
	ea := hezeAggregate(t, slot, E, proof)
	ea.Form = backend.AggregateElectra
	if _, err := e.signWith(pk, ea, backend.ComputeDomain(backend.DomainAggregateAndProof, hezeVersion, gvr)); backend.StatusOf(err) != backend.StatusPolicyFork {
		t.Fatalf("Electra aggregate at Heze: %v, want SC_ERR_POLICY_FORK", err)
	}
}
