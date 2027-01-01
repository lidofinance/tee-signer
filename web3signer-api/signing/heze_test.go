package signing

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	bitfield "github.com/OffchainLabs/go-bitfield"
	"github.com/attestantio/go-eth2-client/spec/bellatrix"
	"github.com/attestantio/go-eth2-client/spec/electra"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	"github.com/attestantio/go-eth2-client/spec/phase0"

	"github.com/lidofinance/tee-signer/web3signer-api/eth2"
)

// Heze is the fork after Gloas (consensus-specs v1.7.4 specs/heze).
// Validators sign the same messages under the same domain types; the fork
// version changes, and clients tag their versioned objects HEZE.
const hezeEpoch = 440000

// hezeChain is gloasChain plus a Heze fork (version 0x08000000) at epoch 440000.
func hezeChain(t *testing.T) Chain {
	t.Helper()
	chain := gloasChain(t)
	chain.Pin.Forks = append(chain.Pin.Forks, ForkEpoch{Epoch: hezeEpoch, Version: phase0.Version{8, 0, 0, 0}})

	return chain
}

var hezeForkInfo = pinForkInfo("0x07000000", "0x08000000", hezeEpoch, mainnetGVR)

// versioned is the {"version","data"} object of data.
func versioned(version string, data any) string {
	b, err := json.Marshal(data)
	if err != nil {
		panic(err)
	}

	return fmt.Sprintf(`{"version":"%s","data":%s}`, version, b)
}

// BLOCK_V2 at Heze: the block header under the version name HEZE, signed
// under the Heze fork version.
func TestHezeBlockV2(t *testing.T) {
	chain := hezeChain(t)
	slot := uint64(hezeEpoch*32 + 7)
	body := fmt.Sprintf(`{"type":"BLOCK_V2","fork_info":%s,"beacon_block":{"version":"HEZE","block_header":{"slot":"%d","proposer_index":"9",`+
		`"parent_root":"0x%064x","state_root":"0x%064x","body_root":"0x%064x"}}}`, hezeForkInfo, slot, 1, 2, 3)
	job, err := Parse([]byte(body), chain)
	if err != nil {
		t.Fatal(err)
	}
	h := &phase0.BeaconBlockHeader{Slot: phase0.Slot(slot), ProposerIndex: 9, ParentRoot: phase0.Root{31: 1}, StateRoot: phase0.Root{31: 2}, BodyRoot: phase0.Root{31: 3}}
	root, _ := h.HashTreeRoot()
	if job.Method != MethodProposal || job.ObjectRoot != root || job.Domain != gloasDomain(t, chain, eth2.DomainBeaconProposer, 8) {
		t.Fatalf("job %+v", job)
	}
	// The Gloas fork_info for a Heze slot names the wrong fork version: 400.
	if _, err := Parse([]byte(strings.Replace(body, hezeForkInfo, gloasForkInfo, 1)), chain); !IsBadRequest(err) {
		t.Fatalf("Gloas fork_info for a Heze block: %v", err)
	}
}

// Attestations and RANDAO at Heze take the Heze fork version from the
// pinned schedule; the last Gloas epoch keeps the Gloas version.
func TestHezeForkVersion(t *testing.T) {
	chain := hezeChain(t)
	job, err := Parse([]byte(attestationBody(hezeForkInfo, hezeEpoch+1)), chain)
	if err != nil || job.Domain != gloasDomain(t, chain, eth2.DomainBeaconAttester, 8) {
		t.Fatalf("attestation: %+v %v", job, err)
	}
	for _, forkInfo := range []string{gloasForkInfo, hezeForkInfo} {
		job, err = Parse([]byte(fmt.Sprintf(`{"type":"RANDAO_REVEAL","fork_info":%s,"randao_reveal":{"epoch":"%d"}}`, forkInfo, hezeEpoch-1)), chain)
		if err != nil || job.Domain != gloasDomain(t, chain, eth2.DomainRandao, 7) {
			t.Fatalf("RANDAO before Heze with %s: %+v %v", forkInfo, job, err)
		}
	}
}

// AGGREGATE_AND_PROOF_V2 tagged HEZE is the Gloas aggregate (Heze keeps
// the Gloas Attestation).
func TestHezeAggregate(t *testing.T) {
	chain := hezeChain(t)
	bits := bitfield.NewBitlist(10)
	bits.SetBitAt(3, true)
	cb := bitfield.NewBitvector64()
	cb.SetBitAt(2, true)
	slot := phase0.Slot(hezeEpoch*32 + 1)
	a := &electra.AggregateAndProof{AggregatorIndex: 4, Aggregate: &electra.Attestation{AggregationBits: bits,
		Data:          &phase0.AttestationData{Slot: slot, Source: &phase0.Checkpoint{Epoch: hezeEpoch - 1}, Target: &phase0.Checkpoint{Epoch: hezeEpoch}},
		CommitteeBits: cb}}
	g := &gloas.AggregateAndProof{AggregatorIndex: 4, Aggregate: &gloas.Attestation{AggregationBits: bits, Data: a.Aggregate.Data, CommitteeBits: cb}}
	want, err := chain.Hasher.Root(g)
	if err != nil {
		t.Fatal(err)
	}
	body := `{"type":"AGGREGATE_AND_PROOF_V2","fork_info":` + hezeForkInfo + `,"aggregate_and_proof":` + versioned("HEZE", a) + `}`
	job, err := Parse([]byte(body), chain)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := job.Typed.(*GloasAggregateAndProof); !ok || job.ObjectRoot != want || job.Domain != gloasDomain(t, chain, eth2.DomainAggregateAndProof, 8) {
		t.Fatalf("typed %T, root %#x want %#x, domain %#x", job.Typed, job.ObjectRoot, want, job.Domain)
	}
	// HEZE before the Gloas fork: 400.
	a.Aggregate.Data.Slot = gloasEpoch*32 - 1
	body = `{"type":"AGGREGATE_AND_PROOF_V2","fork_info":` + fuluForkInfo + `,"aggregate_and_proof":` + versioned("HEZE", a) + `}`
	if _, err := Parse([]byte(body), chain); !IsBadRequest(err) {
		t.Fatalf("HEZE before the Gloas fork: %v", err)
	}
}

// The Gloas types at Heze: the same containers, tagged HEZE (or still
// GLOAS), under the Heze fork version. The envelope is the exception: its
// container changed. A GLOAS envelope at Heze is a 400.
func TestHezeGloasTypes(t *testing.T) {
	chain := hezeChain(t)
	ptc := &gloas.PayloadAttestationData{BeaconBlockRoot: phase0.Root{1}, Slot: hezeEpoch*32 + 5, PayloadPresent: true}
	pref := &gloas.ProposerPreferences{DependentRoot: phase0.Root{1}, ProposalSlot: hezeEpoch*32 + 1, ValidatorIndex: 9,
		FeeRecipient: bellatrix.ExecutionAddress{5}, TargetGasLimit: 60_000_000}
	for _, c := range []struct {
		typ, key string
		dt       phase0.DomainType
		data     any
	}{
		{TypePayloadAttestationMessage, "payload_attestation_message", eth2.DomainPTCAttester, ptc},
		{TypeProposerPreferences, "proposer_preferences", eth2.DomainProposerPreferences, pref},
		{TypeExecutionPayloadEnvelope, "execution_payload_envelope", eth2.DomainBeaconBuilder, testEnvelope(hezeEpoch*32 + 3)},
	} {
		for _, version := range []string{"HEZE", "GLOAS"} {
			body := fmt.Sprintf(`{"type":"%s","fork_info":%s,"%s":%s}`, c.typ, hezeForkInfo, c.key, versioned(version, c.data))
			job, err := Parse([]byte(body), chain)
			if c.typ == TypeExecutionPayloadEnvelope && version == "GLOAS" {
				if !IsBadRequest(err) {
					t.Fatalf("GLOAS envelope at Heze: %+v %v", job, err)
				}

				continue
			}
			if err != nil {
				t.Fatalf("%s %s: %v", c.typ, version, err)
			}
			if job.Method != MethodTyped || job.Domain != gloasDomain(t, chain, c.dt, 8) {
				t.Fatalf("%s %s: job %+v", c.typ, version, job)
			}
		}
		// A version of a fork before Gloas is still a 400.
		body := fmt.Sprintf(`{"type":"%s","fork_info":%s,"%s":%s}`, c.typ, hezeForkInfo, c.key, versioned("FULU", c.data))
		if _, err := Parse([]byte(body), chain); !IsBadRequest(err) {
			t.Fatalf("%s FULU: %v", c.typ, err)
		}
	}
	auth := `{"type":"BUILDER_REQUEST_AUTH","builder_request_auth":{"version":"HEZE","data":{"data":"0x6275696c646572","slot":"` +
		fmt.Sprint(hezeEpoch*32+2) + `"}}}`
	if job, err := Parse([]byte(auth), chain); err != nil || job.Method != MethodTyped {
		t.Fatalf("BUILDER_REQUEST_AUTH HEZE: %+v %v", job, err)
	}
}

// hezeEnvelopeBody is a HEZE EXECUTION_PAYLOAD_ENVELOPE request for env,
// with pq as execution_requests.validator_pq_registrations (left out when
// nil, as Prysm sends it).
func hezeEnvelopeBody(t *testing.T, env *gloas.ExecutionPayloadEnvelope, pq []map[string]any) string {
	t.Helper()

	return fmt.Sprintf(`{"type":"EXECUTION_PAYLOAD_ENVELOPE","fork_info":%s,"execution_payload_envelope":%s}`, hezeForkInfo,
		versioned("HEZE", hezeEnvelopeData(t, env, pq)))
}

// hezeEnvelopeData is the JSON object of env with pq as in hezeEnvelopeBody.
func hezeEnvelopeData(t *testing.T, env *gloas.ExecutionPayloadEnvelope, pq []map[string]any) map[string]any {
	t.Helper()
	b, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if pq != nil {
		r := m["execution_requests"].(map[string]any)
		r["validator_pq_registrations"] = pq
		r["builder_pq_registrations"] = []any{}
	}

	return m
}

// The envelope of a self-built payload at Heze: its ExecutionRequests
// has the two PQ registration lists of EIP-8483 (fields 5 and 6 of the
// ProgressiveContainer). The root is not the Gloas one, even with
// both lists empty.
func TestHezeEnvelope(t *testing.T) {
	chain := hezeChain(t)
	h := chain.Hasher
	env := testEnvelope(hezeEpoch*32 + 3)
	r := env.ExecutionRequests

	// The roots of the Gloas fields, one field at a time.
	var fields [][32]byte
	for _, v := range []any{
		&struct {
			V []*electra.DepositRequest `ssz-type:"progressive-list"`
		}{r.Deposits},
		&struct {
			V []*electra.WithdrawalRequest `ssz-type:"progressive-list"`
		}{r.Withdrawals},
		&struct {
			V []*electra.ConsolidationRequest `ssz-type:"progressive-list"`
		}{r.Consolidations},
		&struct {
			V []*gloas.BuilderDepositRequest `ssz-type:"progressive-list"`
		}{r.BuilderDeposits},
		&struct {
			V []*gloas.BuilderExitRequest `ssz-type:"progressive-list"`
		}{r.BuilderExits},
	} {
		root, err := h.Root(v)
		if err != nil {
			t.Fatal(err)
		}
		fields = append(fields, root)
	}
	gloasRoot, _ := h.Root(r)
	if progressiveContainer(fields...) != gloasRoot {
		t.Fatal("the Gloas field roots do not give the Gloas ExecutionRequests root")
	}

	// One validator PQ registration request: source_address, pubkey, 80
	// bytes of pq_data, sweep_threshold 7.
	var addr [20]byte
	var pk [48]byte
	var pqData [80]byte
	addr[0], pk[0], pqData[0], pqData[79] = 0xaa, 0xbb, 0xcc, 0xdd
	item := merkleize([][32]byte{
		addressChunk(addr),
		merkleize([][32]byte{[32]byte(pk[:32]), [32]byte(append(pk[32:], make([]byte, 16)...))}, 2),
		merkleize([][32]byte{[32]byte(pqData[:32]), [32]byte(pqData[32:64]), [32]byte(append(pqData[64:], make([]byte, 16)...))}, 4),
		u64Chunk(7),
	}, 4)
	emptyList := hashPair([32]byte{}, u64Chunk(0))
	oneItem := hashPair(progressive([][32]byte{item}, 1), u64Chunk(1))
	pq := []map[string]any{{"source_address": fmt.Sprintf("%#x", addr), "validator_pubkey": fmt.Sprintf("%#x", pk),
		"pq_data": fmt.Sprintf("%#x", pqData), "sweep_threshold": 7}}

	payloadRoot, err := h.Root(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		pq       []map[string]any
		requests [32]byte
	}{
		"one validator PQ registration": {pq, progressiveContainer(append(fields, oneItem, emptyList)...)},
		"PQ lists left out (Prysm)":     {nil, progressiveContainer(append(fields, emptyList, emptyList)...)},
		"PQ lists empty":                {[]map[string]any{}, progressiveContainer(append(fields, emptyList, emptyList)...)},
	} {
		job, err := Parse([]byte(hezeEnvelopeBody(t, env, c.pq)), chain)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		s, ok := job.Typed.(*PayloadEnvelope)
		if !ok || s.ExecutionRequestsRoot != c.requests || s.ExecutionRequestsRoot == gloasRoot {
			t.Fatalf("%s: execution requests root %#x, want %#x (Gloas %#x)", name, s.ExecutionRequestsRoot, c.requests, gloasRoot)
		}
		want := progressiveContainer(payloadRoot, c.requests, u64Chunk(uint64(env.BuilderIndex)), env.BeaconBlockRoot, env.ParentBeaconBlockRoot)
		if job.ObjectRoot != want || s.Root() != want || job.Domain != gloasDomain(t, chain, eth2.DomainBeaconBuilder, 8) {
			t.Fatalf("%s: object root %#x, want %#x", name, job.ObjectRoot, want)
		}
	}

	// A bad PQ field is a 400.
	pq[0]["pq_data"] = "0x01"
	if _, err := Parse([]byte(hezeEnvelopeBody(t, env, pq)), chain); !IsBadRequest(err) {
		t.Fatalf("40-byte pq_data in a validator request: %v", err)
	}
}

// A client from the time of a wider Heze can send an execution request list
// Heze no longer has (the sweep thresholds of EIP-8148). The gateway hashes
// the lists of consensus-specs v1.7.4 only. The client's signing root covers
// its own list too. A request with it is a 400, not a signature the chain
// refuses.
func TestHezeEnvelopeDroppedList(t *testing.T) {
	chain := hezeChain(t)
	env := testEnvelope(hezeEpoch*32 + 3)
	want, err := Parse([]byte(hezeEnvelopeBody(t, env, nil)), chain)
	if err != nil {
		t.Fatal(err)
	}
	data := hezeEnvelopeData(t, env, nil)
	data["execution_requests"].(map[string]any)["sweep_thresholds"] = []any{map[string]any{"threshold": "1"}}
	body := func(root string) []byte {
		return []byte(fmt.Sprintf(`{"type":"EXECUTION_PAYLOAD_ENVELOPE","fork_info":%s,%s"execution_payload_envelope":%s}`, hezeForkInfo, root, versioned("HEZE", data)))
	}
	if got, err := Parse(body(""), chain); err != nil || got.ObjectRoot != want.ObjectRoot {
		t.Fatalf("a dropped list without a signing root: %+v %v", got, err)
	}
	if _, err := Parse(body(fmt.Sprintf(`"signingRoot":"0x%064x",`, 0xee)), chain); !IsBadRequest(err) {
		t.Fatalf("a signing root over a dropped list: %v", err)
	}
}

// The fork of the envelope's slot decides its container. A version tag
// that names the other fork is a 400: hashed as the tag says, the
// signature would not verify on the chain. A bare envelope (Grandine)
// takes the container of its slot's fork.
func TestHezeEnvelopeFork(t *testing.T) {
	chain := hezeChain(t)
	envelope := func(forkInfo, data string) string {
		return fmt.Sprintf(`{"type":"EXECUTION_PAYLOAD_ENVELOPE","fork_info":%s,"execution_payload_envelope":%s}`, forkInfo, data)
	}
	mustJSON := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}

		return string(b)
	}

	// GLOAS for a Heze slot, HEZE for a Gloas slot.
	heze := testEnvelope(hezeEpoch*32 + 3)
	_, err := Parse([]byte(envelope(hezeForkInfo, versioned("GLOAS", heze))), chain)
	if !IsBadRequest(err) || !strings.Contains(err.Error(), "Heze fork") {
		t.Fatalf("GLOAS envelope for a Heze slot: %v", err)
	}
	gloasEnv := testEnvelope(gloasEpoch*32 + 3)
	_, err = Parse([]byte(envelope(gloasForkInfo, versioned("HEZE", gloasEnv))), chain)
	if !IsBadRequest(err) || !strings.Contains(err.Error(), "Heze fork") {
		t.Fatalf("HEZE envelope for a Gloas slot: %v", err)
	}
	// The last Gloas slot is still Gloas.
	last := testEnvelope(hezeEpoch*32 - 1)
	if _, err := Parse([]byte(envelope(gloasForkInfo, versioned("HEZE", last))), chain); !IsBadRequest(err) {
		t.Fatalf("HEZE envelope for the last Gloas slot: %v", err)
	}
	if job, err := Parse([]byte(envelope(gloasForkInfo, versioned("GLOAS", last))), chain); err != nil || job.Method != MethodTyped {
		t.Fatalf("GLOAS envelope for the last Gloas slot: %+v %v", job, err)
	}
	// A chain whose schedule has no fork after Gloas has no Heze slot.
	if _, err := Parse([]byte(envelope(hezeForkInfo, versioned("HEZE", heze))), gloasChain(t)); !IsBadRequest(err) {
		t.Fatalf("HEZE envelope on a chain without Heze: %v", err)
	}

	// Bare: the container of the slot's fork, PQ lists read from the
	// object itself.
	var addr [20]byte
	var pk [48]byte
	var pqData [80]byte
	pq := []map[string]any{{"source_address": fmt.Sprintf("%#x", addr), "validator_pubkey": fmt.Sprintf("%#x", pk),
		"pq_data": fmt.Sprintf("%#x", pqData), "sweep_threshold": "3"}}
	for name, c := range map[string][]map[string]any{"PQ lists left out": nil, "one PQ registration": pq} {
		want, err := Parse([]byte(hezeEnvelopeBody(t, heze, c)), chain)
		if err != nil {
			t.Fatalf("%s HEZE: %v", name, err)
		}
		got, err := Parse([]byte(envelope(hezeForkInfo, mustJSON(hezeEnvelopeData(t, heze, c)))), chain)
		if err != nil {
			t.Fatalf("%s bare: %v", name, err)
		}
		if got.ObjectRoot != want.ObjectRoot || got.Domain != want.Domain {
			t.Fatalf("%s bare: root %#x, want the HEZE root %#x", name, got.ObjectRoot, want.ObjectRoot)
		}
	}
	got, err := Parse([]byte(envelope(gloasForkInfo, mustJSON(gloasEnv))), chain)
	if err != nil {
		t.Fatal(err)
	}
	if root, _ := gloasEnv.HashTreeRoot(); got.ObjectRoot != root {
		t.Fatalf("bare envelope for a Gloas slot: root %#x, want the Gloas root %#x", got.ObjectRoot, root)
	}
}

// hezeForkEpoch over the schedule shapes chain.forks allows: entries
// that share an epoch, a repeated version (a BPO fork listed by mistake),
// a Heze at the Gloas epoch, a fork after Heze. HezeForkEpoch, when set,
// decides (CheckHezeForkEpoch keeps it in line with the schedule).
func TestHezeForkEpoch(t *testing.T) {
	v := func(b byte) phase0.Version { return phase0.Version{b, 0, 0, 0} }
	ep := func(e phase0.Epoch) *phase0.Epoch { return &e }
	for name, c := range map[string]struct {
		forks       []ForkEpoch
		gloas, heze *phase0.Epoch
		want        phase0.Epoch
		ok          bool
	}{
		"Gloas then Heze": {[]ForkEpoch{{0, v(0)}, {10, v(7)}, {20, v(8)}}, ep(10), nil, 20, true},
		"devnet-0, several forks at the Gloas epoch": {[]ForkEpoch{{0, v(0)}, {0, v(5)}, {0, v(6)}, {0, v(7)}, {20, v(8)}},
			ep(0), nil, 20, true},
		"a repeated Gloas version is not Heze":  {[]ForkEpoch{{0, v(0)}, {10, v(7)}, {15, v(7)}, {20, v(8)}}, ep(10), nil, 20, true},
		"a fork after Heze":                     {[]ForkEpoch{{0, v(0)}, {10, v(7)}, {20, v(8)}, {30, v(9)}}, ep(10), nil, 20, true},
		"no fork after Gloas":                   {[]ForkEpoch{{0, v(0)}, {10, v(7)}}, ep(10), nil, 0, false},
		"no Gloas":                              {[]ForkEpoch{{0, v(0)}, {10, v(7)}}, nil, nil, 0, false},
		"Heze at the Gloas epoch, rule":         {[]ForkEpoch{{0, v(0)}, {0, v(7)}, {0, v(8)}}, ep(0), nil, 0, false},
		"Heze at the Gloas epoch, field":        {[]ForkEpoch{{0, v(0)}, {0, v(7)}, {0, v(8)}}, ep(0), ep(0), 0, true},
		"Heze at the Gloas epoch, later, rule":  {[]ForkEpoch{{0, v(0)}, {0, v(7)}, {0, v(8)}, {50, v(9)}}, ep(0), nil, 50, true},
		"Heze at the Gloas epoch, later, field": {[]ForkEpoch{{0, v(0)}, {0, v(7)}, {0, v(8)}, {50, v(9)}}, ep(0), ep(0), 0, true},
	} {
		chain := Chain{Pin: &Pin{Forks: c.forks}, GloasForkEpoch: c.gloas, HezeForkEpoch: c.heze}
		if got, ok := chain.hezeForkEpoch(); got != c.want || ok != c.ok {
			t.Errorf("%s: %d %v, want %d %v", name, got, ok, c.want, c.ok)
		}
	}
	if _, ok := (Chain{GloasForkEpoch: ep(0), HezeForkEpoch: ep(0)}).hezeForkEpoch(); ok {
		t.Error("no pin: Heze known")
	}
}

// Envelope edges: the first Heze slot, a lower-case tag, a chain that
// starts at Heze (Gloas and Heze both at epoch 0), and a fork after Heze,
// which keeps the Heze container until the code knows that fork.
func TestHezeEnvelopeEdges(t *testing.T) {
	envelope := func(forkInfo, data string) string {
		return fmt.Sprintf(`{"type":"EXECUTION_PAYLOAD_ENVELOPE","fork_info":%s,"execution_payload_envelope":%s}`, forkInfo, data)
	}
	bare := func(env *gloas.ExecutionPayloadEnvelope) string {
		b, err := json.Marshal(env)
		if err != nil {
			t.Fatal(err)
		}

		return string(b)
	}
	hezeRoot := func(env *gloas.ExecutionPayloadEnvelope) phase0.Root {
		r := env.ExecutionRequests
		root, err := mustChain("mainnet").Hasher.Root(&hezeEnvelope{Payload: env.Payload, BuilderIndex: env.BuilderIndex,
			BeaconBlockRoot: env.BeaconBlockRoot, ParentBeaconBlockRoot: env.ParentBeaconBlockRoot,
			ExecutionRequests: &hezeExecutionRequests{Deposits: r.Deposits, Withdrawals: r.Withdrawals, Consolidations: r.Consolidations,
				BuilderDeposits: r.BuilderDeposits, BuilderExits: r.BuilderExits}})
		if err != nil {
			t.Fatal(err)
		}

		return root
	}

	chain := hezeChain(t)
	first := testEnvelope(hezeEpoch * 32)
	for _, tag := range []string{"HEZE", "heze", "Heze"} {
		job, err := Parse([]byte(envelope(hezeForkInfo, versioned(tag, first))), chain)
		if err != nil || job.ObjectRoot != hezeRoot(first) {
			t.Fatalf("%s envelope for the first Heze slot: %+v %v", tag, job, err)
		}
	}
	for _, tag := range []string{"GLOAS", "gloas"} {
		if _, err := Parse([]byte(envelope(hezeForkInfo, versioned(tag, first))), chain); !IsBadRequest(err) {
			t.Fatalf("%s envelope for the first Heze slot: %v", tag, err)
		}
	}

	// A chain that starts at Heze. Without chain.heze_fork_epoch the
	// schedule cannot tell Heze from Gloas, and HEZE gets 400; with it,
	// every envelope takes the Heze container.
	genesis := mustChain("mainnet")
	genesis.Pin = mainnetPin(t)
	genesis.Pin.Forks = []ForkEpoch{{0, phase0.Version{}}, {0, phase0.Version{7}}, {0, phase0.Version{8}}}
	zero := phase0.Epoch(0)
	genesis.GloasForkEpoch = &zero
	fi := pinForkInfo("0x07000000", "0x08000000", 0, mainnetGVR)
	env := testEnvelope(100)
	if _, err := Parse([]byte(envelope(fi, versioned("HEZE", env))), genesis); !IsBadRequest(err) {
		t.Fatalf("HEZE envelope at Heze from genesis, no heze_fork_epoch: %v", err)
	}
	genesis.HezeForkEpoch = &zero
	for name, data := range map[string]string{"HEZE": versioned("HEZE", env), "bare": bare(env)} {
		job, err := Parse([]byte(envelope(fi, data)), genesis)
		if err != nil || job.ObjectRoot != hezeRoot(env) || job.Domain != gloasDomain(t, genesis, eth2.DomainBeaconBuilder, 8) {
			t.Fatalf("%s envelope at Heze from genesis: %+v %v", name, job, err)
		}
	}
	if _, err := Parse([]byte(envelope(fi, versioned("GLOAS", env))), genesis); !IsBadRequest(err) {
		t.Fatalf("GLOAS envelope at Heze from genesis: %v", err)
	}

	// A fork after Heze: the Heze container still (see envelopeHeze).
	next := hezeChain(t)
	next.Pin.Forks = append(next.Pin.Forks, ForkEpoch{Epoch: hezeEpoch + 100, Version: phase0.Version{9}})
	later := testEnvelope((hezeEpoch + 100) * 32)
	nextFI := pinForkInfo("0x08000000", "0x09000000", hezeEpoch+100, mainnetGVR)
	if job, err := Parse([]byte(envelope(nextFI, bare(later))), next); err != nil || job.ObjectRoot != hezeRoot(later) {
		t.Fatalf("bare envelope after Heze: %+v %v", job, err)
	}
}

// CheckHezeForkEpoch takes a heze_fork_epoch only where the schedule can
// have Heze: the epoch the default rule finds, or the Gloas epoch when two
// versions sit there. With two versions there it must be set.
func TestCheckHezeForkEpoch(t *testing.T) {
	v := func(b byte) phase0.Version { return phase0.Version{b, 0, 0, 0} }
	const unset = FarFutureEpoch - 1
	for name, c := range map[string]struct {
		forks       []ForkEpoch
		gloas, heze phase0.Epoch
		ok          bool
	}{
		"unset, one version at the Gloas epoch":         {[]ForkEpoch{{10, v(7)}, {20, v(8)}}, 10, unset, true},
		"unset, the Gloas version twice at its epoch":   {[]ForkEpoch{{10, v(7)}, {10, v(7)}}, 10, unset, true},
		"unset, two versions at the Gloas epoch":        {[]ForkEpoch{{10, v(7)}, {10, v(8)}}, 10, unset, false},
		"unset, two versions there and a later fork":    {[]ForkEpoch{{0, v(6)}, {0, v(7)}, {20, v(8)}}, 0, unset, false},
		"set to the later fork, two versions at Gloas":  {[]ForkEpoch{{0, v(6)}, {0, v(7)}, {20, v(8)}}, 0, 20, true},
		"no Heze, Fulu at the Gloas epoch":              {[]ForkEpoch{{0, v(6)}, {0, v(7)}}, 0, FarFutureEpoch, true},
		"no Heze, but a later fork":                     {[]ForkEpoch{{0, v(6)}, {0, v(7)}, {20, v(8)}}, 0, FarFutureEpoch, false},
		"the rule's Heze":                               {[]ForkEpoch{{10, v(7)}, {20, v(8)}}, 10, 20, true},
		"Heze at the Gloas epoch":                       {[]ForkEpoch{{0, v(7)}, {0, v(8)}}, 0, 0, true},
		"Heze at the Gloas epoch, a later fork":         {[]ForkEpoch{{0, v(7)}, {0, v(8)}, {50, v(9)}}, 0, 0, true},
		"one version at the Gloas epoch":                {[]ForkEpoch{{10, v(7)}, {20, v(8)}}, 10, 10, false},
		"a repeated Gloas version":                      {[]ForkEpoch{{10, v(7)}, {15, v(7)}, {20, v(8)}}, 10, 15, false},
		"the fork after Heze":                           {[]ForkEpoch{{10, v(7)}, {20, v(8)}, {30, v(9)}}, 10, 30, false},
		"not a fork epoch":                              {[]ForkEpoch{{10, v(7)}, {20, v(8)}}, 10, 25, false},
		"before Gloas":                                  {[]ForkEpoch{{0, v(6)}, {10, v(7)}, {20, v(8)}}, 10, 0, false},
		"Heze at the Gloas epoch, a later fork's epoch": {[]ForkEpoch{{0, v(7)}, {0, v(8)}, {50, v(9)}}, 0, 50, true},
	} {
		heze := &c.heze
		if c.heze == unset {
			heze = nil
		}
		if err := CheckHezeForkEpoch(c.forks, c.gloas, heze); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}
