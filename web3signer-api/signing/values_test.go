package signing

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/OffchainLabs/go-bitfield"
	"github.com/attestantio/go-eth2-client/spec/altair"
	"github.com/attestantio/go-eth2-client/spec/phase0"
)

func TestCountValues(t *testing.T) {
	for in, want := range map[string]int{
		`{}`: 1, `[1,2]`: 2, `{"a":"x,y","b":[1,"\",",{"c":3}]}`: 4, `"\\",1`: 2,
	} {
		if got := countValues([]byte(in)); got != want {
			t.Errorf("%s: %d values, want %d", in, got, want)
		}
	}
}

// The largest PHASE0 and ALTAIR blocks the consensus specs allow, with every
// list at its limit, stay under maxOtherValues.
func TestLargestOldBlocks(t *testing.T) {
	const indices = 2048 // MAX_VALIDATORS_PER_COMMITTEE
	repeat := func(n int, v any) []any {
		out := make([]any, n)
		for i := range out {
			out[i] = v
		}

		return out
	}
	data := &phase0.AttestationData{Source: &phase0.Checkpoint{}, Target: &phase0.Checkpoint{}}
	indexed := &phase0.IndexedAttestation{AttestingIndices: make([]uint64, indices), Data: data}
	header := &phase0.SignedBeaconBlockHeader{Message: &phase0.BeaconBlockHeader{}}
	proof := make([][]byte, 33)
	for i := range proof {
		proof[i] = make([]byte, 32)
	}
	lists := map[string]any{
		"proposer_slashings": repeat(16, &phase0.ProposerSlashing{SignedHeader1: header, SignedHeader2: header}),
		"attester_slashings": repeat(2, &phase0.AttesterSlashing{Attestation1: indexed, Attestation2: indexed}),
		"attestations":       repeat(128, &phase0.Attestation{AggregationBits: bitfield.NewBitlist(indices), Data: data}),
		"deposits":           repeat(16, &phase0.Deposit{Proof: proof, Data: &phase0.DepositData{WithdrawalCredentials: make([]byte, 32)}}),
		"voluntary_exits":    repeat(16, &phase0.SignedVoluntaryExit{Message: &phase0.VoluntaryExit{}}),
	}
	eth1 := &phase0.ETH1Data{BlockHash: make([]byte, 32)}
	for version, block := range map[string]any{
		"PHASE0": &phase0.BeaconBlock{Slot: 1, Body: &phase0.BeaconBlockBody{ETH1Data: eth1}},
		"ALTAIR": &altair.BeaconBlock{Slot: 1, Body: &altair.BeaconBlockBody{ETH1Data: eth1,
			SyncAggregate: &altair.SyncAggregate{SyncCommitteeBits: bitfield.NewBitvector512()}}},
	} {
		body := func(lists map[string]any) []byte {
			return []byte(fmt.Sprintf(`{"type":"BLOCK_V2","fork_info":%s,"beacon_block":{"version":"%s","block":%s}}`,
				hezeForkInfo, version, withLists(t, block, lists)))
		}
		full := body(lists)
		t.Logf("%s: %d values in the largest block", version, countValues(full))
		// Without a pin the test needs no schedule with these forks.
		chain := hezeChain(t)
		chain.Pin = nil
		if job, err := Parse(full, chain); err != nil || job.Method != MethodProposal {
			t.Fatalf("%s: the largest block: %v", version, err)
		}
		// Over the limit: refused, and nothing of the block is decoded.
		_, err := Parse(body(map[string]any{"other": repeat(maxOtherValues, 0)}), chain)
		wantTooManyValues(t, version, err)
	}
}

// withLists is the JSON of block with these lists in its body.
func withLists(t *testing.T, block any, lists map[string]any) []byte {
	t.Helper()
	marshal := func(v any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}

		return b
	}
	var b, body map[string]json.RawMessage
	if err := json.Unmarshal(marshal(block), &b); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b["body"], &body); err != nil {
		t.Fatal(err)
	}
	for k, v := range lists {
		body[k] = marshal(v)
	}
	b["body"] = marshal(body)

	return marshal(b)
}

func wantTooManyValues(t *testing.T, what string, err error) {
	t.Helper()
	if !IsBadRequest(err) || !strings.Contains(err.Error(), "JSON values, at most") {
		t.Errorf("%s: %v, want a 400 for too many values", what, err)
	}
}

// The limit holds for every type, for known and unknown fields.
func TestTooManyValues(t *testing.T) {
	chain := hezeChain(t)
	list := "[" + strings.Repeat("0,", maxOtherValues) + "0]"
	for typ, field := range map[string]string{
		TypeAttestation: "attestation", TypeAggregateAndProof: "aggregate_and_proof", TypeAggregateAndProofV2: "aggregate_and_proof",
		TypeSyncCommitteeContributionAndProof: "contribution_and_proof", TypeValidatorRegistration: "validator_registration",
		TypeProposerPreferences: "proposer_preferences", TypePayloadAttestationMessage: "payload_attestation_message",
	} {
		_, err := Parse([]byte(fmt.Sprintf(`{"type":"%s","fork_info":%s,"%s":{"other":%s}}`, typ, hezeForkInfo, field, list)), chain)
		wantTooManyValues(t, typ, err)
	}

	// An envelope has its own limits: transactions, and all other values.
	env, err := json.Marshal(testEnvelope(hezeEpoch*32 + 3))
	if err != nil {
		t.Fatal(err)
	}
	body := func(n int) []byte {
		data := strings.Replace(string(env), `"payload":{`, `"payload":{"other":[`+strings.Repeat("0,", n)+`0],`, 1)

		return []byte(fmt.Sprintf(`{"type":"EXECUTION_PAYLOAD_ENVELOPE","fork_info":%s,"execution_payload_envelope":{"version":"HEZE","data":%s}}`, hezeForkInfo, data))
	}
	if _, err := Parse(body(maxOtherValues), chain); err != nil {
		t.Errorf("an envelope under its limit: %v", err)
	}
	_, err = Parse(body(maxEnvelopeValues), chain)
	wantTooManyValues(t, "envelope", err)
	// Transactions and deposits at their limits pass the check.
	deposit := `{"pubkey":"","withdrawal_credentials":"","amount":"","signature":"","index":""},`
	full := fmt.Sprintf(`{"payload":{"transactions":[%s]},"execution_requests":{"deposits":[%s]}}`,
		strings.TrimSuffix(strings.Repeat(`"0x",`, int(envelopeLimits.transactions)), ","),
		strings.TrimSuffix(strings.Repeat(deposit, int(envelopeLimits.deposits)), ","))
	if err := checkEnvelopeLists([]byte(full)); err != nil {
		t.Errorf("transactions and deposits at their limits: %v", err)
	}
}
