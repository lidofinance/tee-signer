package signing

// Heze, the consensus fork of the Hegota upgrade (consensus-specs v1.7.0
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
	"strconv"
	"strings"

	"github.com/attestantio/go-eth2-client/spec/electra"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	"github.com/attestantio/go-eth2-client/spec/phase0"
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

// isHeze reports whether raw is a {"version":"HEZE",...} object.
func isHeze(raw json.RawMessage) bool {
	var w struct {
		Version string `json:"version"`
	}

	return json.Unmarshal(raw, &w) == nil && strings.EqualFold(w.Version, "HEZE")
}

type pqRequestJSON struct {
	SourceAddress   string          `json:"source_address"`
	ValidatorPubkey string          `json:"validator_pubkey"`
	BuilderPubkey   string          `json:"builder_pubkey"`
	PQData          string          `json:"pq_data"`
	SweepThreshold  json.RawMessage `json:"sweep_threshold"`
}

// hezeRequests is env's execution requests with the PQ registration
// requests of the HEZE envelope raw. A list the body leaves out is empty
// (Prysm's hegota-devnet branches send the Gloas fields only).
func hezeRequests(raw json.RawMessage, env *gloas.ExecutionPayloadEnvelope) (*hezeExecutionRequests, error) {
	var w struct {
		Data struct {
			ExecutionRequests struct {
				Validator []pqRequestJSON `json:"validator_pq_registrations"`
				Builder   []pqRequestJSON `json:"builder_pq_registrations"`
			} `json:"execution_requests"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &w); err != nil {
		return nil, badRequest("execution_payload_envelope: %v", err)
	}
	r := env.ExecutionRequests
	out := &hezeExecutionRequests{Deposits: r.Deposits, Withdrawals: r.Withdrawals, Consolidations: r.Consolidations,
		BuilderDeposits: r.BuilderDeposits, BuilderExits: r.BuilderExits}
	for i, j := range w.Data.ExecutionRequests.Validator {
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
	for i, j := range w.Data.ExecutionRequests.Builder {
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
