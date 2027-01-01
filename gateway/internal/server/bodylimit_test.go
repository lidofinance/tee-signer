package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/attestantio/go-eth2-client/spec/bellatrix"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/holiman/uint256"

	proto "github.com/lidofinance/tee-signer/signer-protocol"
)

// hexBytes is n bytes as 0x hex. No byte is zero.
func hexBytes(n int) string { return "0x" + strings.Repeat("ab", n) }

// list is n times item as a JSON array.
func list(n int, item string) string {
	return "[" + strings.TrimSuffix(strings.Repeat(item+",", n), ",") + "]"
}

// bigEnvelope is a Heze envelope request for the block header, with txBytes
// in transactions of 100 kB, a block access list of balBytes, deposits
// deposit requests and full lists of the other requests.
func bigEnvelope(t *testing.T, header *proto.BeaconBlockHeader, txBytes, balBytes, deposits int) string {
	t.Helper()
	root, err := proto.HashTreeRoot(header)
	if err != nil {
		t.Fatal(err)
	}
	fee := bellatrix.ExecutionAddress{}
	for i := range fee {
		fee[i] = 0x11 // allowedFeeRecipient
	}
	env, err := json.Marshal(&gloas.ExecutionPayloadEnvelope{Payload: &gloas.ExecutionPayload{FeeRecipient: fee, GasLimit: 200_000_000,
		BaseFeePerGas: uint256.NewInt(7), SlotNumber: header.Slot}, ExecutionRequests: &gloas.ExecutionRequests{},
		BuilderIndex: gloas.BuilderIndexSelfBuild, BeaconBlockRoot: phase0.Root(root), ParentBeaconBlockRoot: phase0.Root(header.ParentRoot)})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]map[string]json.RawMessage
	var rest map[string]json.RawMessage
	if err := json.Unmarshal(env, &rest); err != nil {
		t.Fatal(err)
	}
	m = map[string]map[string]json.RawMessage{}
	for _, k := range []string{"payload", "execution_requests"} {
		var o map[string]json.RawMessage
		if err := json.Unmarshal(rest[k], &o); err != nil {
			t.Fatal(err)
		}
		m[k] = o
	}
	const amount, index = `"18446744073709551615"`, `"18446744073709551615"`
	const chunk = 100_000
	m["payload"]["transactions"] = json.RawMessage(list(txBytes/chunk, `"`+hexBytes(chunk)+`"`))
	m["payload"]["block_access_list"] = json.RawMessage(`"` + hexBytes(balBytes) + `"`)
	m["payload"]["withdrawals"] = json.RawMessage(list(16, fmt.Sprintf(`{"index":%s,"validator_index":%s,"address":"%s","amount":%s}`, index, index, hexBytes(20), amount)))
	r := m["execution_requests"]
	r["deposits"] = json.RawMessage(list(deposits, fmt.Sprintf(`{"pubkey":"%s","withdrawal_credentials":"%s","amount":%s,"signature":"%s","index":%s}`,
		hexBytes(48), hexBytes(32), amount, hexBytes(96), index)))
	r["validator_pq_registrations"] = json.RawMessage(list(1024, fmt.Sprintf(`{"source_address":"%s","validator_pubkey":"%s","pq_data":"%s","sweep_threshold":"65535"}`,
		hexBytes(20), hexBytes(48), hexBytes(80))))
	r["builder_pq_registrations"] = json.RawMessage(list(1024, fmt.Sprintf(`{"source_address":"%s","builder_pubkey":"%s","pq_data":"%s"}`,
		hexBytes(20), hexBytes(48), hexBytes(40))))
	for k, o := range m {
		if rest[k], err = json.Marshal(o); err != nil {
			t.Fatal(err)
		}
	}
	data, err := json.Marshal(rest)
	if err != nil {
		t.Fatal(err)
	}

	return fmt.Sprintf(`{"type":"EXECUTION_PAYLOAD_ENVELOPE","fork_info":{"fork":{"previous_version":"%#x","current_version":"%#x","epoch":"%d"},"genesis_validators_root":"%s"},`+
		`"execution_payload_envelope":{"version":"HEZE","data":%s}}`, gloasFork.Version[:], hezeFork.Version[:], hezeFork.Epoch, gvr, data)
}

// The largest envelopes a self-building proposer can send sign.
//
// By gas: at mainnet's limit of 200M from Gloas on, transactions hold at
// most 200M/64 bytes (EIP-7976), and the block access list at most 200M/2000
// items (EIP-7928) of 33 bytes, plus 200 kB for changed values. A block can
// come close to both at once: calldata of zero bytes pays the floor of 64
// gas per byte and leaves 60 of them for cold storage reads.
//
// By size: gossip drops an envelope over MAX_PAYLOAD_SIZE, 10 MiB of SSZ.
// Hex doubles it. Deposit requests grow the most as JSON: the test has 8192,
// Electra's limit. Gloas has none, but gas keeps the number far below what
// the body limit holds.
func TestLargestEnvelope(t *testing.T) {
	const gas = 200_000_000
	const gossip = 10 << 20
	const deposits, depositSSZ = 8192, 192
	for _, c := range []struct {
		name              string
		tx, bal, deposits int
	}{
		{"by gas", gas / 64, gas/2000*33 + 200_000, 0},
		{"by size", gossip / 2, gossip/2 - deposits*depositSSZ, deposits},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := newCoreBackend(t)
			srv := rehearsalGateway(t, b, electraFork, fuluFork, gloasFork, hezeFork)
			if err := b.update(electraFork, fuluFork, gloasFork, hezeFork); err != nil {
				t.Fatal(err)
			}
			h := &proto.BeaconBlockHeader{Slot: rehearsalHeze * 32, ProposerIndex: 9, ParentRoot: proto.Root{1}}
			b.at(h.Slot)
			cfg := b.s.Config()
			d, err := cfg.MessageDomain(h)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := b.s.Sign(proto.SignRequest{Pubkey: proto.Pubkey(b.pk), Message: h, Domain: d}); err != nil {
				t.Fatal(err)
			}
			body := bigEnvelope(t, h, c.tx, c.bal, c.deposits)
			t.Logf("%d bytes, %.1f MiB, the limit is %d MiB", len(body), float64(len(body))/(1<<20), maxBodyBytes>>20)
			if code, _, out := post(t, srv, fmt.Sprintf("%#x", b.pk[:]), "", body); code != http.StatusOK {
				t.Fatalf("got %d %s", code, out)
			}
		})
	}
}
