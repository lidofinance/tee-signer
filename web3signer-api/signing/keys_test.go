package signing

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/attestantio/go-eth2-client/spec/electra"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	"github.com/attestantio/go-eth2-client/spec/phase0"
)

// keyVariants is the JSON of a with one key changed, for every key of every
// object in a: the key comes twice with the value of b first, comes in upper
// case first with the value of b, or comes in upper case only. a and b have
// the same shape. Keys only b has come first in the first two forms.
func keyVariants(t *testing.T, a, b any) map[string]string {
	t.Helper()
	text := func(v any) string {
		out, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}

		return string(out)
	}
	out := map[string]string{}
	switch a := a.(type) {
	case []any:
		if len(a) == 1 && len(b.([]any)) == 1 {
			for name, v := range keyVariants(t, a[0], b.([]any)[0]) {
				out["[0]"+name] = "[" + v + "]"
			}
		}
	case map[string]any:
		b := b.(map[string]any)
		// object is a with the JSON of key k replaced by v.
		object := func(k, v string) string {
			var fields []string
			for name, value := range a {
				if name != k {
					fields = append(fields, fmt.Sprintf("%q:%s", name, text(value)))
				}
			}
			slices.Sort(fields)

			return "{" + strings.Join(append(fields, v), ",") + "}"
		}
		for k, value := range a {
			upper := strings.ToUpper(k)
			out["."+k+" twice"] = object(k, fmt.Sprintf("%q:%s,%q:%s", k, text(b[k]), k, text(value)))
			out["."+k+" after upper case"] = object(k, fmt.Sprintf("%q:%s,%q:%s", upper, text(b[k]), k, text(value)))
			out["."+k+" in upper case"] = object(k, fmt.Sprintf("%q:%s", upper, text(value)))
			for name, v := range keyVariants(t, value, b[k]) {
				out["."+k+name] = object(k, fmt.Sprintf("%q:%s", k, v))
			}
		}
	}

	return out
}

// decoded is v as decoded JSON.
func decoded(t *testing.T, v any) any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}

	return out
}

// keyEnvelope is an envelope with one item in each list and every value from
// b. pq adds the two PQ lists of Heze, with one item each.
func keyEnvelope(t *testing.T, slot uint64, b byte, pq bool) map[string]any {
	t.Helper()
	env := testEnvelope(slot)
	env.BeaconBlockRoot[0], env.Payload.BlockHash[0], env.Payload.GasUsed = b, b, uint64(b)
	env.ExecutionRequests = &gloas.ExecutionRequests{
		Deposits:        []*electra.DepositRequest{{WithdrawalCredentials: make([]byte, 32), Amount: phase0.Gwei(b)}},
		Withdrawals:     []*electra.WithdrawalRequest{{Amount: phase0.Gwei(b)}},
		Consolidations:  []*electra.ConsolidationRequest{{SourceAddress: [20]byte{b}}},
		BuilderDeposits: []*gloas.BuilderDepositRequest{{WithdrawalCredentials: make([]byte, 32), Amount: phase0.Gwei(b)}},
		BuilderExits:    []*gloas.BuilderExitRequest{{SourceAddress: [20]byte{b}}},
	}
	m := decoded(t, env).(map[string]any)
	if pq {
		r := m["execution_requests"].(map[string]any)
		hexOf := func(n int) string { return "0x" + strings.Repeat(fmt.Sprintf("%02x", b), n) }
		r["validator_pq_registrations"] = []any{map[string]any{"source_address": hexOf(20), "validator_pubkey": hexOf(48), "pq_data": hexOf(80), "sweep_threshold": fmt.Sprint(b)}}
		r["builder_pq_registrations"] = []any{map[string]any{"source_address": hexOf(20), "builder_pubkey": hexOf(48), "pq_data": hexOf(40)}}
	}

	return m
}

// A key that comes twice, or in another letter case, never changes what is
// signed: the root is the one of the last value under the exact key, as in
// go-eth2-client, or the request gets 400.
func TestKeysTwiceOrInUpperCase(t *testing.T) {
	const gloasSlot, hezeSlot = (hezeEpoch - 1) * 32, hezeEpoch * 32
	version := func(v string, data any) any { return map[string]any{"version": v, "data": data} }
	root := func(b byte) string { return "0x" + strings.Repeat(fmt.Sprintf("%02x", b), 32) }
	aggregate := func(b byte) any {
		n := fmt.Sprint(b)
		return map[string]any{"aggregator_index": n, "selection_proof": "0x" + strings.Repeat(fmt.Sprintf("%02x", b), 96),
			"aggregate": map[string]any{"aggregation_bits": fmt.Sprintf("0x%02x", b), "signature": "0x" + strings.Repeat(fmt.Sprintf("%02x", b), 96), "committee_bits": fmt.Sprintf("0x%02x00000000000000", b),
				"data": map[string]any{"slot": fmt.Sprint(hezeSlot), "index": "0", "beacon_block_root": root(b),
					"source": map[string]any{"epoch": n, "root": root(b)}, "target": map[string]any{"epoch": fmt.Sprint(hezeEpoch), "root": root(b)}}}}
	}
	ptc := func(b byte) any {
		return map[string]any{"beacon_block_root": root(b), "slot": fmt.Sprint(hezeSlot), "payload_present": b == 3, "blob_data_available": b == 3}
	}
	prefs := func(b byte) any {
		return map[string]any{"dependent_root": root(b), "proposal_slot": fmt.Sprint(hezeSlot), "validator_index": fmt.Sprint(b),
			"fee_recipient": "0x" + strings.Repeat(fmt.Sprintf("%02x", b), 20), "target_gas_limit": fmt.Sprint(b)}
	}
	auth := func(b byte) any {
		return map[string]any{"data": fmt.Sprintf("0x%02x", b), "slot": fmt.Sprint(hezeSlot + int(b))}
	}
	header := func(b byte) any {
		return map[string]any{"version": "HEZE", "block_header": map[string]any{"slot": fmt.Sprint(hezeSlot), "proposer_index": fmt.Sprint(b),
			"parent_root": root(b), "state_root": root(b), "body_root": root(b)}}
	}
	for name, c := range map[string]struct {
		typ, field, forkInfo string
		a, b                 any
	}{
		"Heze envelope":                   {TypeExecutionPayloadEnvelope, "execution_payload_envelope", hezeForkInfo, version("HEZE", keyEnvelope(t, hezeSlot, 3, true)), version("GLOAS", keyEnvelope(t, hezeSlot, 5, true))},
		"Heze envelope without PQ lists":  {TypeExecutionPayloadEnvelope, "execution_payload_envelope", hezeForkInfo, version("HEZE", keyEnvelope(t, hezeSlot, 3, false)), version("GLOAS", keyEnvelope(t, hezeSlot, 5, true))},
		"Heze envelope without a version": {TypeExecutionPayloadEnvelope, "execution_payload_envelope", hezeForkInfo, keyEnvelope(t, hezeSlot, 3, true), keyEnvelope(t, hezeSlot, 5, true)},
		"Gloas envelope":                  {TypeExecutionPayloadEnvelope, "execution_payload_envelope", gloasForkInfo, version("GLOAS", keyEnvelope(t, gloasSlot, 3, false)), version("HEZE", keyEnvelope(t, gloasSlot, 5, true))},
		"aggregate":                       {TypeAggregateAndProofV2, "aggregate_and_proof", hezeForkInfo, version("HEZE", aggregate(3)), version("FULU", aggregate(5))},
		"aggregate without a version":     {TypeAggregateAndProof, "aggregate_and_proof", hezeForkInfo, aggregate(3), aggregate(5)},
		"PTC vote":                        {TypePayloadAttestationMessage, "payload_attestation_message", hezeForkInfo, version("HEZE", ptc(3)), version("GLOAS", ptc(5))},
		"PTC vote without a version":      {TypePayloadAttestation, "payload_attestation", hezeForkInfo, ptc(3), ptc(5)},
		"proposer preferences":            {TypeProposerPreferences, "proposer_preferences", hezeForkInfo, version("HEZE", prefs(3)), version("GLOAS", prefs(5))},
		"builder request auth":            {TypeBuilderRequestAuth, "builder_request_auth", hezeForkInfo, version("HEZE", auth(3)), version("GLOAS", auth(5))},
		"block":                           {TypeBlockV2, "beacon_block", hezeForkInfo, header(3), header(5)},
	} {
		t.Run(name, func(t *testing.T) {
			chain := hezeChain(t)
			body := func(object string) []byte {
				return []byte(fmt.Sprintf(`{"type":"%s","fork_info":%s,"%s":%s}`, c.typ, c.forkInfo, c.field, object))
			}
			plain, err := json.Marshal(c.a)
			if err != nil {
				t.Fatal(err)
			}
			want, err := Parse(body(string(plain)), chain)
			if err != nil || want.Method == MethodNone {
				t.Fatalf("the plain request: %+v %v", want, err)
			}
			signs, variants := 0, keyVariants(t, c.a, c.b)
			for what, object := range variants {
				got, err := Parse(body(object), chain)
				switch {
				case err == nil && got.SigningRoot != want.SigningRoot:
					t.Errorf("%s: another root", what)
				case err != nil && !IsBadRequest(err):
					t.Errorf("%s: %v", what, err)
				case err == nil:
					signs++
				}
			}
			t.Logf("%d requests, %d with the same root, the others 400", len(variants), signs)
			if signs == 0 {
				t.Error("every request got 400")
			}
		})
	}
}

// execution_requests twice: the PQ lists come from the object that
// go-eth2-client takes for the other lists, the last one in any letter case.
func TestExecutionRequestsTwice(t *testing.T) {
	chain := hezeChain(t)
	with := keyEnvelope(t, hezeEpoch*32, 3, true)
	without := keyEnvelope(t, hezeEpoch*32, 5, false)
	text := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}

		return string(b)
	}
	rest := keyEnvelope(t, hezeEpoch*32, 3, false)
	delete(rest, "execution_requests")
	parse := func(requests string) (*Job, error) {
		data := strings.TrimSuffix(text(rest), "}") + "," + requests + "}"

		return Parse([]byte(fmt.Sprintf(`{"type":"EXECUTION_PAYLOAD_ENVELOPE","fork_info":%s,"execution_payload_envelope":{"version":"HEZE","data":%s}}`, hezeForkInfo, data)), chain)
	}
	for _, order := range [][2]any{{with["execution_requests"], without["execution_requests"]}, {without["execution_requests"], with["execution_requests"]}} {
		first, last := text(order[0]), text(order[1])
		want, err := parse(`"execution_requests":` + last)
		if err != nil {
			t.Fatal(err)
		}
		for _, keys := range [][2]string{{"execution_requests", "execution_requests"}, {"EXECUTION_REQUESTS", "execution_requests"}, {"execution_requests", "EXECUTION_REQUESTS"}} {
			got, err := parse(fmt.Sprintf("%q:%s,%q:%s", keys[0], first, keys[1], last))
			if err != nil || got.ObjectRoot != want.ObjectRoot {
				t.Errorf("%v: not the root of the last object (%v)", keys, err)
			}
		}
	}
	// A PQ list under a key in another letter case would be left out of the
	// root without a word. It gets 400.
	for _, name := range []string{"validator_pq_registrations", "builder_pq_registrations"} {
		_, err := parse(`"execution_requests":` + strings.Replace(text(with["execution_requests"]), name, strings.ToUpper(name), 1))
		if !IsBadRequest(err) || !strings.Contains(err.Error(), name) {
			t.Errorf("%s in upper case: %v", name, err)
		}
	}
}

// The message of a bad request stays short, however long the value it
// quotes. The gateway logs it.
func TestLongValuesInErrors(t *testing.T) {
	chain := hezeChain(t)
	long := strings.Repeat("7", 1<<20)
	for name, body := range map[string]string{
		"type":                  `{"type":"` + long + `"}`,
		"type, many values":     `{"type":"` + long + `","x":[` + strings.Repeat("0,", maxOtherValues) + `0]}`,
		"type, large body":      `{"type":"` + long + `","x":"` + strings.Repeat("0", MaxOtherBodyBytes) + `"}`,
		"type, not ASCII":       `{"type":"` + strings.Repeat("\u00e9", 1000) + `"}`,
		"block version":         `{"type":"BLOCK_V2","beacon_block":{"version":"` + long + `"}}`,
		"aggregate version":     `{"type":"AGGREGATE_AND_PROOF_V2","aggregate_and_proof":{"version":"` + long + `","data":{}}}`,
		"envelope version":      `{"type":"EXECUTION_PAYLOAD_ENVELOPE","execution_payload_envelope":{"version":"` + long + `","data":{}}}`,
		"a number for a string": `{"type":"RANDAO_REVEAL","randao_reveal":{"epoch":` + long + `}}`,
		"epoch":                 `{"type":"RANDAO_REVEAL","randao_reveal":{"epoch":"` + long + `"}}`,
		"attestation slot":      `{"type":"ATTESTATION","attestation":{"slot":"` + long + `"}}`,
	} {
		_, err := Parse([]byte(body), chain)
		if !IsBadRequest(err) {
			t.Errorf("%s: %v", name, err)
		} else if n := len(err.Error()); n > maxErrorBytes+3 {
			t.Errorf("%s: a message of %d bytes", name, n)
		}
	}
}
