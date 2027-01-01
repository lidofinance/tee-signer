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

// hezeEpoch and hezeVersion add a Heze fork to the dev sample chain, which
// has Gloas at epoch 20 (version 0x03000010).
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

// signOver sends SIGN for m under domain d to srv, as a client that computes
// the domain itself, and returns the signature.
func signOver(t *testing.T, srv *Server, pk backend.Pubkey, m backend.Message, d backend.Root) (backend.Signature, error) {
	t.Helper()
	var sig backend.Signature
	p, err := wire.EncodeSign(backend.SignRequest{Pubkey: pk, Message: m, Domain: d})
	if err != nil {
		t.Fatal(err)
	}
	out, err := srv.dispatch(ctx, wire.Frame{Type: wire.TypeSign, Payload: p})
	if err == nil {
		if len(out) != len(sig) {
			t.Fatalf("%v: %d signature bytes", m.Kind(), len(out))
		}
		copy(sig[:], out)
	}
	return sig, err
}

// setupVersionAt is the fork version of s's open group at epoch.
func setupVersionAt(s *setupwire.Setup, epoch uint64) backend.Version {
	cfg := baseConfig(s)
	return cfg.ForkVersionAt(epoch)
}

// hezeAggregate is a Gloas-form AggregateAndProof (minimal preset) for
// validator index at slot.
func hezeAggregate(t *testing.T, index, slot, epoch uint64, proof backend.Signature) *backend.AggregateAndProof {
	t.Helper()
	le := binary.LittleEndian
	b := le.AppendUint64(nil, index)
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

// dutiesAt sends every duty of validator index at the first slot of epoch
// through sign, which returns the signature. Aggregates take the form of the
// epoch, and the Gloas duties come only with gloas.
func dutiesAt(t *testing.T, s *setupwire.Setup, pk backend.Pubkey, index, epoch, now uint64, gloas bool,
	sign func(what string, m backend.Message, dt backend.DomainType) backend.Signature) {
	t.Helper()
	slot, fee := epoch*s.Chain.SlotsPerEpoch, s.Locked.AllowedFeeRecipients[0]
	sign("attestation", vote(epoch-1, epoch), backend.DomainBeaconAttester)
	blk := &backend.BeaconBlockHeader{Slot: slot + 1, ProposerIndex: index, ParentRoot: backend.Root{0xa1}, StateRoot: backend.Root{0xa2}, BodyRoot: backend.Root{0xa3}}
	sign("block", blk, backend.DomainBeaconProposer)
	version := setupVersionAt(s, epoch)
	sign("RANDAO reveal", &backend.RootMessage{Type: backend.RootRandaoReveal, Epoch: epoch, ObjectRoot: backend.HashTreeRootUint64(epoch),
		Domain: backend.ComputeDomain(backend.DomainRandao, version, s.Chain.GenesisValidatorsRoot)}, backend.DomainRandao)
	proof := sign("selection proof", &backend.SelectionProof{Slot: slot}, backend.DomainSelectionProof)
	agg := hezeAggregate(t, index, slot, epoch, proof)
	if !gloas {
		agg.Form = backend.AggregateElectra
	}
	sign("aggregate", agg, backend.DomainAggregateAndProof)
	sign("sync committee message", &backend.SyncCommitteeMessage{Slot: slot, BeaconBlockRoot: backend.Root{0x4d}}, backend.DomainSyncCommittee)
	sign("sync selection proof", &backend.SyncSelectionProof{Slot: slot, SubcommitteeIndex: 1}, backend.DomainSyncCommitteeSelectionProof)
	sign("validator registration", &backend.ValidatorRegistration{FeeRecipient: fee, GasLimit: s.Locked.BuilderGasLimitMin,
		Timestamp: now, Pubkey: pk}, backend.DomainApplicationBuilder)
	if !gloas {
		return
	}
	sign("PTC vote", &backend.PayloadAttestationData{BeaconBlockRoot: backend.Root{0xc1}, Slot: slot, PayloadPresent: true}, backend.DomainPTCAttester)
	sign("proposer preferences", &backend.ProposerPreferences{ProposalSlot: slot + 3, ValidatorIndex: index, FeeRecipient: fee,
		TargetGasLimit: s.Locked.BuilderGasLimitMin}, backend.DomainProposerPreferences)
	blkRoot, err := backend.HashTreeRoot(blk)
	if err != nil {
		t.Fatal(err)
	}
	env := &backend.PayloadEnvelope{BuilderIndex: backend.BuilderIndexSelfBuild, BeaconBlockRoot: blkRoot, ParentBeaconBlockRoot: blk.ParentRoot}
	env.Payload.SlotNumber, env.Payload.FeeRecipient = blk.Slot, fee
	sign("payload envelope", env, backend.DomainBeaconBuilder)
}

// The SIGN requests a validator client that talks to the runner directly
// (key, kind, its own domain, the message) sends at Heze. The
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
	if _, err := signOver(t, e.srv, pk, pre, backend.ComputeDomain(backend.DomainBeaconAttester, gloasVersion, gvr)); err != nil {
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
		sig, err := signOver(t, e.srv, pk, m, d)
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
	var proof backend.Signature
	dutiesAt(t, e.setup, pk, 9, E, e.now(), true, func(what string, m backend.Message, dt backend.DomainType) backend.Signature {
		t.Helper()
		version := hezeVersion
		if dt == backend.DomainApplicationBuilder {
			version = e.setup.Chain.GenesisForkVersion
		}
		sig := signed(what, m, dt, version)
		if dt == backend.DomainSelectionProof {
			proof = sig
		}
		return sig
	})

	// A client without Heze in its fork schedule: the Gloas version.
	for _, m := range []backend.Message{vote(E, E+1), &backend.SelectionProof{Slot: slot + 3}} {
		dt := backend.DomainBeaconAttester
		if _, ok := m.(*backend.SelectionProof); ok {
			dt = backend.DomainSelectionProof
		}
		_, err := signOver(t, e.srv, pk, m, backend.ComputeDomain(dt, gloasVersion, gvr))
		if backend.StatusOf(err) != backend.StatusDomainMismatch {
			t.Fatalf("%v under the Gloas version at Heze: %v, want DOMAIN_MISMATCH", m.Kind(), err)
		}
	}
	// The Electra aggregate form stays refused after Gloas.
	ea := hezeAggregate(t, 9, slot, E, proof)
	ea.Form = backend.AggregateElectra
	if _, err := signOver(t, e.srv, pk, ea, backend.ComputeDomain(backend.DomainAggregateAndProof, hezeVersion, gvr)); backend.StatusOf(err) != backend.StatusPolicyFork {
		t.Fatalf("Electra aggregate at Heze: %v, want SC_ERR_POLICY_FORK", err)
	}
}
