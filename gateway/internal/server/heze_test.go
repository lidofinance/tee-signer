package server

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/attestantio/go-eth2-client/spec/bellatrix"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/holiman/uint256"

	"github.com/lidofinance/tee-signer/gateway/internal/backend"
	"github.com/lidofinance/tee-signer/gateway/internal/policy"
	proto "github.com/lidofinance/tee-signer/signer-protocol"
	"github.com/lidofinance/tee-signer/web3signer-api/eth2"
	"github.com/lidofinance/tee-signer/web3signer-api/signing"
)

// hegota-devnet-0 (ethpandaops/hegota-devnets network-configs/devnet-0):
// genesis fork 0x10389525, Altair to Gloas at epoch 0, Heze (0x90389525)
// at epoch 20.
const (
	hegotaGVR       = "0x6f6eb007bdee560cf5b6e71cc10e6f82a5609de5d86f00289eb095878a8807c1"
	hegotaGloas     = "0x80389525"
	hegotaHeze      = "0x90389525"
	hegotaHezeEpoch = 20
)

func newHegotaServer(t *testing.T) (*httptest.Server, *fakeSigner) {
	t.Helper()
	pk, _ := parsePubkey(pubHex)
	f := &fakeSigner{key: pk}
	pol, err := policy.New([]string{allowedFeeRecipient})
	if err != nil {
		t.Fatal(err)
	}
	h, err := eth2.NewHasher("mainnet")
	if err != nil {
		t.Fatal(err)
	}
	var root phase0.Root
	if err := root.UnmarshalJSON([]byte(strconv.Quote(hegotaGVR))); err != nil {
		t.Fatal(err)
	}
	pin := &signing.Pin{GenesisValidatorsRoot: root}
	for v := byte(0x10); v <= 0x80; v += 0x10 {
		pin.Forks = append(pin.Forks, signing.ForkEpoch{Epoch: 0, Version: phase0.Version{v, 0x38, 0x95, 0x25}})
	}
	pin.Forks = append(pin.Forks, signing.ForkEpoch{Epoch: hegotaHezeEpoch, Version: phase0.Version{0x90, 0x38, 0x95, 0x25}})
	zero := phase0.Epoch(0)
	chain := signing.Chain{Hasher: h, SlotsPerEpoch: 32, GenesisForkVersion: phase0.Version{0x10, 0x38, 0x95, 0x25}, Pin: pin, GloasForkEpoch: &zero}
	srv := httptest.NewServer(New(f, pol, chain, slog.New(slog.NewTextHandler(io.Discard, nil)), 0).Handler())
	t.Cleanup(srv.Close)

	return srv, f
}

func hegotaDomain(t *testing.T, dt phase0.DomainType, version string) phase0.Domain {
	t.Helper()
	var v phase0.Version
	var root phase0.Root
	b, err := hex.DecodeString(strings.TrimPrefix(version, "0x"))
	if err != nil || copy(v[:], b) != 4 {
		t.Fatalf("version %s", version)
	}
	if err := root.UnmarshalJSON([]byte(strconv.Quote(hegotaGVR))); err != nil {
		t.Fatal(err)
	}
	d, err := eth2.ComputeDomain(dt, v, root)
	if err != nil {
		t.Fatal(err)
	}

	return d
}

// The Web3Signer requests the validator clients of the hegota-devnet-0
// and -1 images send at Heze, epoch 30 of hegota-devnet-0:
//
//   - Lighthouse (sigp/lighthouse hegota-devnet-1 7d26fd3e,
//     validator_client/signing_method/src/web3signer.rs): BLOCK_V2 HEZE with
//     the header; AGGREGATE_AND_PROOF unwrapped; PAYLOAD_ATTESTATION_MESSAGE
//     and PROPOSER_PREFERENCES still tagged GLOAS; fork_info epoch 20.
//   - Lodestar (ChainSafe/lodestar hegota-devnet-1 6badbc13,
//     packages/validator/src/util/externalSignerClient.ts): every version
//     HEZE, AGGREGATE_AND_PROOF_V2; fork_info epoch is the signing epoch.
//   - Prysm (OffchainLabs/prysm hegota-devnet-1 71dfc32e,
//     validator/keymanager/remote-web3signer): every version HEZE,
//     AGGREGATE_AND_PROOF_V2; fork_info epoch 20.
//   - Teku (Consensys/teku hegota-devnet-1 3a5c0f1b, ExternalSigner.java):
//     BLOCK_V2 HEZE, AGGREGATE_AND_PROOF unwrapped, Gloas types HEZE.
//
// Each tags EXECUTION_PAYLOAD_ENVELOPE with the fork of the envelope's
// slot (Teku: of fork_info), so HEZE at Heze; Lighthouse, Lodestar and
// Teku send the PQ registration lists, Prysm leaves them out. Each signs
// under the Heze fork version, aggregates in the Gloas form.
func TestHezeClientRequests(t *testing.T) {
	const epoch = 30
	slot := epoch*32 + 3
	fi := func(forkEpoch int) string {
		return fmt.Sprintf(`"fork_info":{"fork":{"previous_version":"%s","current_version":"%s","epoch":"%d"},"genesis_validators_root":"%s"}`,
			hegotaGloas, hegotaHeze, forkEpoch, hegotaGVR)
	}
	att := fmt.Sprintf(`{"slot":"%d","index":"0","beacon_block_root":"0x%064x","source":{"epoch":"%d","root":"0x%064x"},"target":{"epoch":"%d","root":"0x%064x"}}`,
		slot, 0xa1, epoch-1, 0xa2, epoch, 0xa3)
	header := fmt.Sprintf(`{"slot":"%d","proposer_index":"9","parent_root":"0x%064x","state_root":"0x%064x","body_root":"0x%064x"}`, slot, 1, 2, 3)
	aggregate := fmt.Sprintf(`{"aggregator_index":"9","aggregate":{"aggregation_bits":"0x03","data":%s,"signature":"0x%0192x","committee_bits":"0x0100000000000000"},"selection_proof":"0x%0192x"}`,
		att, 7, 8)
	ptc := fmt.Sprintf(`{"beacon_block_root":"0x%064x","slot":"%d","payload_present":true,"blob_data_available":true}`, 0xc1, slot)
	pref := fmt.Sprintf(`{"dependent_root":"0x%064x","proposal_slot":"%d","validator_index":"9","fee_recipient":"%s","target_gas_limit":"60000000"}`,
		0xd1, slot+32, allowedFeeRecipient)

	// The envelope of a self-built payload, with the Heze PQ registration
	// lists or without them (Prysm).
	envelope := func(pq bool) string {
		env := &gloas.ExecutionPayloadEnvelope{Payload: &gloas.ExecutionPayload{FeeRecipient: bellatrix.ExecutionAddress{2},
			GasLimit: 45_000_000, BaseFeePerGas: uint256.NewInt(7), BlockHash: phase0.Hash32{3}, SlotNumber: uint64(slot)},
			ExecutionRequests: &gloas.ExecutionRequests{}, BuilderIndex: gloas.BuilderIndexSelfBuild, BeaconBlockRoot: phase0.Root{8}}
		b, err := json.Marshal(env)
		if err != nil {
			t.Fatal(err)
		}
		if pq {
			b = []byte(strings.Replace(string(b), `"execution_requests":{`, `"execution_requests":{"validator_pq_registrations":[],"builder_pq_registrations":[],`, 1))
		}

		return string(b)
	}
	envBody := func(forkEpoch int, data string) string {
		return `{"type":"EXECUTION_PAYLOAD_ENVELOPE",` + fi(forkEpoch) + `,"execution_payload_envelope":` + data + `}`
	}

	type req struct {
		name, body, call string
		dt               phase0.DomainType
	}
	clients := map[string][]req{
		"Lighthouse": {
			{"envelope", envBody(20, `{"version":"HEZE","data":`+envelope(true)+`}`), "payload_envelope", eth2.DomainBeaconBuilder},
			{"attestation", `{"type":"ATTESTATION",` + fi(20) + `,"attestation":` + att + `}`, "attestation", eth2.DomainBeaconAttester},
			{"block", `{"type":"BLOCK_V2",` + fi(20) + `,"beacon_block":{"version":"HEZE","block_header":` + header + `}}`, "block", eth2.DomainBeaconProposer},
			{"aggregate", `{"type":"AGGREGATE_AND_PROOF",` + fi(20) + `,"aggregate_and_proof":` + aggregate + `}`, "aggregate_and_proof", eth2.DomainAggregateAndProof},
			{"PTC", `{"type":"PAYLOAD_ATTESTATION_MESSAGE",` + fi(20) + `,"payload_attestation_message":{"version":"GLOAS","data":` + ptc + `}}`, "payload_attestation", eth2.DomainPTCAttester},
			{"preferences", `{"type":"PROPOSER_PREFERENCES",` + fi(20) + `,"proposer_preferences":{"version":"GLOAS","data":` + pref + `}}`, "proposer_preferences", eth2.DomainProposerPreferences},
		},
		"Lodestar": {
			{"envelope", envBody(epoch, `{"version":"HEZE","data":`+envelope(true)+`}`), "payload_envelope", eth2.DomainBeaconBuilder},
			{"attestation", `{"type":"ATTESTATION",` + fi(epoch) + `,"attestation":` + att + `}`, "attestation", eth2.DomainBeaconAttester},
			{"block", `{"type":"BLOCK_V2",` + fi(epoch) + `,"beacon_block":{"version":"HEZE","block_header":` + header + `}}`, "block", eth2.DomainBeaconProposer},
			{"aggregate", `{"type":"AGGREGATE_AND_PROOF_V2",` + fi(epoch) + `,"aggregate_and_proof":{"version":"HEZE","data":` + aggregate + `}}`, "aggregate_and_proof", eth2.DomainAggregateAndProof},
			{"PTC", `{"type":"PAYLOAD_ATTESTATION_MESSAGE",` + fi(epoch) + `,"payload_attestation_message":{"version":"HEZE","data":` + ptc + `}}`, "payload_attestation", eth2.DomainPTCAttester},
			{"preferences", `{"type":"PROPOSER_PREFERENCES",` + fi(epoch) + `,"proposer_preferences":{"version":"HEZE","data":` + pref + `}}`, "proposer_preferences", eth2.DomainProposerPreferences},
			{"RANDAO", `{"type":"RANDAO_REVEAL",` + fi(epoch) + `,"randao_reveal":{"epoch":"30"}}`, "root", eth2.DomainRandao},
		},
		"Prysm": {
			{"envelope", envBody(20, `{"version":"HEZE","data":`+envelope(false)+`}`), "payload_envelope", eth2.DomainBeaconBuilder},
			{"block", `{"type":"BLOCK_V2",` + fi(20) + `,"beacon_block":{"version":"HEZE","block_header":` + header + `}}`, "block", eth2.DomainBeaconProposer},
			{"aggregate", `{"type":"AGGREGATE_AND_PROOF_V2",` + fi(20) + `,"aggregate_and_proof":{"version":"HEZE","data":` + aggregate + `}}`, "aggregate_and_proof", eth2.DomainAggregateAndProof},
			{"PTC", `{"type":"PAYLOAD_ATTESTATION_MESSAGE",` + fi(20) + `,"payload_attestation_message":{"version":"HEZE","data":` + ptc + `}}`, "payload_attestation", eth2.DomainPTCAttester},
		},
		"Teku": {
			{"envelope", envBody(20, `{"version":"HEZE","data":`+envelope(true)+`}`), "payload_envelope", eth2.DomainBeaconBuilder},
			{"block", `{"type":"BLOCK_V2",` + fi(20) + `,"beacon_block":{"version":"HEZE","block_header":` + header + `}}`, "block", eth2.DomainBeaconProposer},
			{"aggregate", `{"type":"AGGREGATE_AND_PROOF",` + fi(20) + `,"aggregate_and_proof":` + aggregate + `}`, "aggregate_and_proof", eth2.DomainAggregateAndProof},
			{"PTC", `{"type":"PAYLOAD_ATTESTATION_MESSAGE",` + fi(20) + `,"payload_attestation_message":{"version":"HEZE","data":` + ptc + `}}`, "payload_attestation", eth2.DomainPTCAttester},
		},
	}
	for client, reqs := range clients {
		for _, r := range reqs {
			t.Run(client+"/"+r.name, func(t *testing.T) {
				srv, f := newHegotaServer(t)
				code, _, out := post(t, srv, pubHex, "application/json", r.body)
				if code != http.StatusOK || len(f.calls) != 1 || f.calls[0] != r.call {
					t.Fatalf("%d %s, calls %v", code, out, f.calls)
				}
				if want := hegotaDomain(t, r.dt, hegotaHeze); f.domain != want {
					t.Fatalf("domain %#x, want Heze's %#x", f.domain, want)
				}
				msg, err := backend.Message(f.job)
				if err != nil {
					t.Fatal(err)
				}
				if a, ok := msg.(*proto.AggregateAndProof); ok && a.Form != proto.AggregateGloas {
					t.Fatalf("aggregate form %d, want Gloas", a.Form)
				}
			})
		}
	}

	// An envelope tagged GLOAS for a Heze slot would hash as the Gloas
	// container: 400. Untagged (Grandine), it takes the Heze container.
	srv, f := newHegotaServer(t)
	if code, _, out := post(t, srv, pubHex, "application/json", envBody(20, `{"version":"GLOAS","data":`+envelope(true)+`}`)); code != http.StatusBadRequest || len(f.calls) != 0 {
		t.Fatalf("GLOAS envelope at Heze: %d %s", code, out)
	}
	if code, _, out := post(t, srv, pubHex, "application/json", envBody(20, `{"version":"HEZE","data":`+envelope(false)+`}`)); code != http.StatusOK {
		t.Fatalf("HEZE envelope: %d %s", code, out)
	}
	tagged := f.job.ObjectRoot
	if code, _, out := post(t, srv, pubHex, "application/json", envBody(20, envelope(false))); code != http.StatusOK || f.job.ObjectRoot != tagged {
		t.Fatalf("untagged envelope at Heze: %d %s, root %#x want %#x", code, out, f.job.ObjectRoot, tagged)
	}

	// The Gloas fork_info for an epoch of Heze names the wrong version: 400.
	srv, f = newHegotaServer(t)
	gloasFI := fmt.Sprintf(`"fork_info":{"fork":{"previous_version":"%s","current_version":"%s","epoch":"0"},"genesis_validators_root":"%s"}`,
		hegotaGloas, hegotaGloas, hegotaGVR)
	if code, _, out := post(t, srv, pubHex, "application/json", `{"type":"ATTESTATION",`+gloasFI+`,"attestation":`+att+`}`); code != http.StatusBadRequest || len(f.calls) != 0 {
		t.Fatalf("Gloas fork_info at Heze: %d %s", code, out)
	}
}
