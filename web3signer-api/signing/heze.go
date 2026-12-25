package signing

// Heze, the consensus fork of the Hegota upgrade (consensus-specs v1.7.3
// specs/heze). Validators sign the Gloas messages under the same domain
// types; clients tag versioned objects HEZE. Heze changes one container a
// validator signs: ExecutionRequests, in the envelope of a self-built
// payload, gets two lists of PQ registration requests (EIP-8483), so its
// root differs from the Gloas one even when both lists are empty.
// go-eth2-client v0.30.3 has no Heze types; these are the ones the
// envelope root needs.

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/attestantio/go-eth2-client/spec/electra"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	"github.com/attestantio/go-eth2-client/spec/phase0"

	"github.com/lidofinance/tee-signer/web3signer-api/eth2"
)

// ValidatorPQRegistrationRequest is the Heze container of that name.
type ValidatorPQRegistrationRequest struct {
	SourceAddress   [20]byte
	ValidatorPubkey [48]byte
	PQData          [80]byte
	SweepThreshold  uint16
}

// BuilderPQRegistrationRequest is the Heze container of that name.
type BuilderPQRegistrationRequest struct {
	SourceAddress [20]byte
	BuilderPubkey [48]byte
	PQData        [40]byte
}

// hezeExecutionRequests is the Heze ExecutionRequests: the Gloas
// ProgressiveContainer with two more progressive lists.
type hezeExecutionRequests struct {
	Deposits                 []*electra.DepositRequest         `ssz-index:"0" ssz-type:"progressive-list"`
	Withdrawals              []*electra.WithdrawalRequest      `ssz-index:"1" ssz-type:"progressive-list"`
	Consolidations           []*electra.ConsolidationRequest   `ssz-index:"2" ssz-type:"progressive-list"`
	BuilderDeposits          []*gloas.BuilderDepositRequest    `ssz-index:"3" ssz-type:"progressive-list"`
	BuilderExits             []*gloas.BuilderExitRequest       `ssz-index:"4" ssz-type:"progressive-list"`
	ValidatorPQRegistrations []*ValidatorPQRegistrationRequest `ssz-index:"5" ssz-type:"progressive-list"`
	BuilderPQRegistrations   []*BuilderPQRegistrationRequest   `ssz-index:"6" ssz-type:"progressive-list"`
}

// hezeEnvelope is the Gloas ExecutionPayloadEnvelope with the Heze
// ExecutionRequests.
type hezeEnvelope struct {
	Payload               *gloas.ExecutionPayload `ssz-index:"0"`
	ExecutionRequests     *hezeExecutionRequests  `ssz-index:"1"`
	BuilderIndex          gloas.BuilderIndex      `ssz-index:"2"`
	BeaconBlockRoot       phase0.Root             `ssz-index:"3" ssz-size:"32"`
	ParentBeaconBlockRoot phase0.Root             `ssz-index:"4" ssz-size:"32"`
}

// hezeForkEpoch is the epoch of Heze, the fork after Gloas: HezeForkEpoch
// when set (the gateway config checks it with CheckHezeForkEpoch), else
// what scheduleHeze finds in the pinned schedule. ok is false without a
// pin, without Gloas, or without a fork after it.
func (c Chain) hezeForkEpoch() (phase0.Epoch, bool) {
	if c.Pin == nil || c.GloasForkEpoch == nil {
		return 0, false
	}
	if c.HezeForkEpoch != nil {
		return *c.HezeForkEpoch, true
	}

	return scheduleHeze(c.Pin.Forks, *c.GloasForkEpoch)
}

// scheduleHeze is the default rule for the Heze epoch: the first entry of
// forks after the Gloas epoch whose version is not Gloas's (the version in
// force at the Gloas epoch). The rule cannot tell a Heze at the Gloas
// epoch from Gloas: it then finds no Heze, or takes a later fork for Heze.
// Such a chain needs HezeForkEpoch.
func scheduleHeze(forks []ForkEpoch, gloas phase0.Epoch) (phase0.Epoch, bool) {
	var gloasVersion phase0.Version
	for _, f := range forks {
		if f.Epoch <= gloas {
			gloasVersion = f.Version
		}
	}
	for _, f := range forks {
		if f.Epoch > gloas && f.Version != gloasVersion {
			return f.Epoch, true
		}
	}

	return 0, false
}

// CheckHezeForkEpoch reports whether heze is a Heze epoch the schedule
// forks (the forks after genesis) allows with Gloas at gloas: the epoch
// scheduleHeze finds, or the Gloas epoch itself when entries with two
// versions sit there. Any other epoch would make an envelope hash with the
// wrong container.
func CheckHezeForkEpoch(forks []ForkEpoch, gloas, heze phase0.Epoch) error {
	switch {
	case heze < gloas:
		return fmt.Errorf("epoch %d is before the Gloas fork epoch %d", heze, gloas)
	case heze == gloas:
		var versions []phase0.Version
		for _, f := range forks {
			if f.Epoch == gloas && !slices.Contains(versions, f.Version) {
				versions = append(versions, f.Version)
			}
		}
		if len(versions) < 2 {
			return fmt.Errorf("epoch %d is the Gloas fork epoch, but the schedule has no second fork version there", heze)
		}
	default:
		if e, ok := scheduleHeze(forks, gloas); !ok || e != heze {
			return fmt.Errorf("epoch %d is not the first fork after Gloas with another version in the schedule", heze)
		}
	}

	return nil
}

// envelopeHeze reports whether the envelope of slot takes the Heze
// containers. With a pin, the slot's fork decides: a version tag that
// names the other fork is a 400 (hashed as the tag says, the signature
// would not verify on the chain), and an untagged envelope (Grandine)
// takes the container of its slot. Without a pin there is no schedule and
// the tag decides.
//
// Heze has no end here: a slot of a fork after Heze still takes the Heze
// container. That is right only while the later fork keeps the envelope;
// when one changes it, bound Heze by that fork's epoch.
func envelopeHeze(chain Chain, version string, slot phase0.Slot) (bool, error) {
	if chain.Pin == nil {
		return version == "HEZE", nil
	}
	e, ok := chain.hezeForkEpoch()
	heze := ok && eth2.EpochAtSlot(slot, chain.SlotsPerEpoch) >= e
	switch {
	case version == "HEZE" && !ok:
		return false, badRequest("execution_payload_envelope version HEZE for slot %d, but the pinned fork schedule has no Heze fork after Gloas (a Heze at the Gloas epoch needs chain.heze_fork_epoch)", slot)
	case version == "HEZE" && !heze:
		return false, badRequest("execution_payload_envelope version HEZE for slot %d, before the Heze fork (epoch %d)", slot, e)
	case version == "GLOAS" && heze:
		return false, badRequest("execution_payload_envelope version GLOAS for slot %d, after the Heze fork (epoch %d)", slot, e)
	}

	return heze, nil
}

// versionedParts is the upper-case version tag of the object raw and its
// data object, or "" and raw itself for an untagged object.
func versionedParts(raw json.RawMessage) (string, json.RawMessage) {
	var w struct {
		Version *string         `json:"version"`
		Data    json.RawMessage `json:"data"`
	}
	if json.Unmarshal(raw, &w) != nil || w.Version == nil {
		return "", raw
	}

	return strings.ToUpper(*w.Version), w.Data
}

type pqRequestJSON struct {
	SourceAddress   string          `json:"source_address"`
	ValidatorPubkey string          `json:"validator_pubkey"`
	BuilderPubkey   string          `json:"builder_pubkey"`
	PQData          string          `json:"pq_data"`
	SweepThreshold  json.RawMessage `json:"sweep_threshold"`
}

// hezeRequests is env's execution requests with the PQ registration
// requests of data, the envelope's JSON object. A list the body leaves out
// is empty (Prysm's hegota-devnet branches send the Gloas fields only).
func hezeRequests(data json.RawMessage, env *gloas.ExecutionPayloadEnvelope) (*hezeExecutionRequests, error) {
	var w struct {
		ExecutionRequests struct {
			Validator []pqRequestJSON `json:"validator_pq_registrations"`
			Builder   []pqRequestJSON `json:"builder_pq_registrations"`
		} `json:"execution_requests"`
	}
	if err := json.Unmarshal(data, &w); err != nil {
		return nil, badRequest("execution_payload_envelope: %v", err)
	}
	r := env.ExecutionRequests
	out := &hezeExecutionRequests{Deposits: r.Deposits, Withdrawals: r.Withdrawals, Consolidations: r.Consolidations,
		BuilderDeposits: r.BuilderDeposits, BuilderExits: r.BuilderExits}
	for i, j := range w.ExecutionRequests.Validator {
		name := fmt.Sprintf("execution_requests.validator_pq_registrations[%d]", i)
		v := &ValidatorPQRegistrationRequest{}
		if err := fixedHex(name+".source_address", j.SourceAddress, v.SourceAddress[:]); err != nil {
			return nil, err
		}
		if err := fixedHex(name+".validator_pubkey", j.ValidatorPubkey, v.ValidatorPubkey[:]); err != nil {
			return nil, err
		}
		if err := fixedHex(name+".pq_data", j.PQData, v.PQData[:]); err != nil {
			return nil, err
		}
		// A JSON number (Lighthouse's u16) or a decimal string.
		n, err := strconv.ParseUint(strings.Trim(string(j.SweepThreshold), `"`), 10, 16)
		if err != nil {
			return nil, badRequest("%s.sweep_threshold: %v", name, err)
		}
		v.SweepThreshold = uint16(n)
		out.ValidatorPQRegistrations = append(out.ValidatorPQRegistrations, v)
	}
	for i, j := range w.ExecutionRequests.Builder {
		name := fmt.Sprintf("execution_requests.builder_pq_registrations[%d]", i)
		b := &BuilderPQRegistrationRequest{}
		if err := fixedHex(name+".source_address", j.SourceAddress, b.SourceAddress[:]); err != nil {
			return nil, err
		}
		if err := fixedHex(name+".builder_pubkey", j.BuilderPubkey, b.BuilderPubkey[:]); err != nil {
			return nil, err
		}
		if err := fixedHex(name+".pq_data", j.PQData, b.PQData[:]); err != nil {
			return nil, err
		}
		out.BuilderPQRegistrations = append(out.BuilderPQRegistrations, b)
	}

	return out, nil
}

// fixedHex decodes the 0x hex string s of exactly len(dst) bytes into dst.
func fixedHex(name, s string, dst []byte) error {
	b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if err != nil {
		return badRequest("%s: invalid hex: %v", name, err)
	}
	if len(b) != len(dst) {
		return badRequest("%s: want %d bytes, got %d", name, len(dst), len(b))
	}
	copy(dst, b)

	return nil
}
