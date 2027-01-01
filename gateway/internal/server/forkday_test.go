package server

import (
	"context"
	"crypto/sha256"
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
	"github.com/lidofinance/tee-signer/signer-core/core"
	"github.com/lidofinance/tee-signer/signer-core/software"
	proto "github.com/lidofinance/tee-signer/signer-protocol"
	"github.com/lidofinance/tee-signer/web3signer-api/eth2"
	"github.com/lidofinance/tee-signer/web3signer-api/signing"
)

// The mainnet schedule around Gloas. Mainnet has no Heze epoch yet:
// rehearsalHeze is a test value, 225 epochs (one day) after Gloas.
const (
	mainnetGenesis = 1606824023
	mainnetFulu    = 411392
	mainnetGloas   = 505600
	rehearsalHeze  = mainnetGloas + 225
)

var (
	electraFork = core.Fork{Epoch: 364032, Version: proto.Version{5}}
	fuluFork    = core.Fork{Epoch: mainnetFulu, Version: proto.Version{6}}
	gloasFork   = core.Fork{Epoch: mainnetGloas, Version: proto.Version{7}}
	hezeFork    = core.Fork{Epoch: rehearsalHeze, Version: proto.Version{8}}
)

// coreBackend is a signer behind the gateway: the signer core with one key,
// a clock the test sets and marks that outlive a restart.
type coreBackend struct {
	t      *testing.T
	s      *core.Signer
	hooks  *software.MemHooks
	now    uint64
	sk     [32]byte
	pk     phase0.BLSPubKey
	msg    proto.Message
	status string // the refusal of the last request, "" when it signed
}

func newCoreBackend(t *testing.T) *coreBackend {
	t.Helper()
	b := &coreBackend{t: t, hooks: software.NewMemHooks(), sk: [32]byte{0x11, 0x22, 0x33}}
	b.hooks.Clock = func() (uint64, error) { return b.now, nil }
	pk, err := core.PubkeyOf(b.sk)
	if err != nil {
		t.Fatal(err)
	}
	b.pk = phase0.BLSPubKey(pk)
	b.at((mainnetGloas - 30) * 32)
	b.start(core.Schedule{Forks: []core.Fork{electraFork, fuluFork}})
	t.Cleanup(func() { b.s.Close() })

	return b
}

// at sets the clock to the start of slot.
func (b *coreBackend) at(slot uint64) { b.now = mainnetGenesis + slot*12 }

// start starts the core with schedule sched on the marks so far.
func (b *coreBackend) start(sched core.Schedule) {
	b.t.Helper()
	cfg := software.DevConfig(mainnetGenesis, 12, 32)
	if err := json.Unmarshal([]byte(strconv.Quote(gvr)), (*phase0.Root)(&cfg.GenesisValidatorsRoot)); err != nil {
		b.t.Fatal(err)
	}
	cfg.GenesisForkVersion, cfg.MaxEpochsAhead, cfg.GasLimitMax = proto.Version{}, 2, 200_000_000
	cfg.BuilderRequestAuthRoots = []proto.Root{proto.BuilderRequestAuthDataRoot([]byte("builder"))}
	cfg = cfg.WithSchedule(sched)
	s, err := core.NewSigner(cfg, 4, 0, b.hooks)
	if err != nil {
		b.t.Fatal(err)
	}
	if _, err := s.AddValidator(proto.Pubkey(b.pk), b.sk, 9, nil); err != nil {
		b.t.Fatal(err)
	}
	b.s = s
}

func (b *coreBackend) restart() {
	cfg := b.s.Config()
	b.s.Close()
	b.start(cfg.Schedule())
}

// update gives the core the schedule of an open update in force now.
func (b *coreBackend) update(forks ...core.Fork) error {
	g := uint64(mainnetGloas)

	return b.s.SetSchedule(core.Schedule{Forks: forks, GloasForkEpoch: &g}, b.now)
}

func (b *coreBackend) PublicKeys(context.Context) []phase0.BLSPubKey {
	return []phase0.BLSPubKey{b.pk}
}
func (b *coreBackend) HasKey(_ context.Context, k phase0.BLSPubKey) bool { return k == b.pk }
func (b *coreBackend) DVShare(context.Context, phase0.BLSPubKey) bool    { return false }

func (b *coreBackend) Sign(_ context.Context, _ phase0.BLSPubKey, job *signing.Job) (phase0.BLSSignature, error) {
	m, err := backend.Message(job)
	if err != nil {
		return phase0.BLSSignature{}, err
	}
	b.msg, b.status = m, ""
	sig, err := b.s.Sign(proto.SignRequest{Pubkey: proto.Pubkey(b.pk), Message: m, Domain: proto.Root(job.Domain)})
	if err != nil {
		b.status = proto.StatusOf(err).String()
		err = &backend.DeniedError{Detail: err.Error()}
	}

	return phase0.BLSSignature(sig), err
}

// rehearsalGateway is a gateway in front of b with the forks of its config.
func rehearsalGateway(t *testing.T, b *coreBackend, forks ...core.Fork) *httptest.Server {
	t.Helper()
	pol, err := policy.New([]string{allowedFeeRecipient})
	if err != nil {
		t.Fatal(err)
	}
	h, err := eth2.NewHasher("mainnet")
	if err != nil {
		t.Fatal(err)
	}
	pin := &signing.Pin{Forks: []signing.ForkEpoch{{}}}
	if err := json.Unmarshal([]byte(strconv.Quote(gvr)), &pin.GenesisValidatorsRoot); err != nil {
		t.Fatal(err)
	}
	for _, f := range forks {
		pin.Forks = append(pin.Forks, signing.ForkEpoch{Epoch: phase0.Epoch(f.Epoch), Version: phase0.Version(f.Version)})
	}
	g := phase0.Epoch(mainnetGloas)
	chain := signing.Chain{Hasher: h, SlotsPerEpoch: 32, Pin: pin, GloasForkEpoch: &g}
	srv := httptest.NewServer(New(b, pol, chain, slog.New(slog.NewTextHandler(io.Discard, nil)), 0).Handler())
	t.Cleanup(srv.Close)

	return srv
}

// clientForm is how a validator client writes its Web3Signer requests.
type clientForm struct {
	// signingEpoch: fork_info carries the signing epoch, not the fork's.
	signingEpoch bool
	// aggregateV2: AGGREGATE_AND_PROOF_V2 with a version, else the bare
	// object under AGGREGATE_AND_PROOF.
	aggregateV2 bool
	// tag is the version of a PTC vote, preferences and builder auth of a
	// slot whose fork is named fork; "" sends the bare object.
	tag func(fork string) string
	// bareEnvelope: the envelope has no version.
	bareEnvelope bool
	// noPQLists: a Heze envelope lacks the PQ registration lists.
	noPQLists bool
	// noHezeEnvelope: the client asks no signer for a Heze envelope.
	noHezeEnvelope bool
}

func slotFork(fork string) string { return fork }
func alwaysGloas(string) string   { return "GLOAS" }

// The forms of the clients' sources at the end of December 2026, from their
// hegota-devnet-1 branches: Lighthouse 0197b33d, Lodestar f11afa9f, Prysm
// 73dcf6f9, Teku dc2263c0, Grandine 5dc77684, Nimbus 77b0acfd (its remote
// signer refuses Heze envelopes itself). "untagged" is Grandine 3.0.0-rc.1,
// "Prysm devnet-0" the form without the PQ lists.
var clientForms = map[string]clientForm{
	"Lighthouse":     {tag: alwaysGloas},
	"Lodestar":       {signingEpoch: true, aggregateV2: true, tag: slotFork},
	"Prysm":          {aggregateV2: true, tag: slotFork},
	"Prysm devnet-0": {aggregateV2: true, tag: slotFork, noPQLists: true},
	"Teku":           {tag: slotFork},
	"Grandine":       {tag: alwaysGloas},
	"Nimbus":         {aggregateV2: true, tag: alwaysGloas, noHezeEnvelope: true},
	"untagged":       {tag: func(string) string { return "" }, bareEnvelope: true, noPQLists: true},
}

// forkNameAt is the client's fork at epoch, with the version before it.
func forkNameAt(epoch uint64) (name string, prev, cur core.Fork) {
	switch {
	case epoch >= rehearsalHeze:
		return "HEZE", gloasFork, hezeFork
	case epoch >= mainnetGloas:
		return "GLOAS", fuluFork, gloasFork
	}

	return "FULU", electraFork, fuluFork
}

// The two forms of the preferences duty (duties).
const (
	preferences        = "preferences"
	preferencesOldFork = "preferences, fork_info of the current epoch"
)

// duties sends every duty of a validator at slot in form c, and returns the
// result of each: "ok", the signer's refusal, or the HTTP status. Each
// signature is checked against the schedule with both forks.
func duties(t *testing.T, srv *httptest.Server, b *coreBackend, c clientForm, slot uint64) map[string]string {
	t.Helper()
	b.at(slot)
	epoch := slot / 32
	fork, _, _ := forkNameAt(epoch)
	// forkInfo is fork_info for a message of epoch.
	forkInfo := func(epoch uint64) string {
		_, prev, cur := forkNameAt(epoch)
		e := cur.Epoch
		if c.signingEpoch {
			e = epoch
		}

		return fmt.Sprintf(`"fork_info":{"fork":{"previous_version":"%#x","current_version":"%#x","epoch":"%d"},"genesis_validators_root":"%s"}`,
			prev.Version[:], cur.Version[:], e, gvr)
	}
	fi := forkInfo(epoch)
	full := b.s.Config()
	g := uint64(mainnetGloas)
	full = full.WithSchedule(core.Schedule{Forks: []core.Fork{electraFork, fuluFork, gloasFork, hezeFork}, GloasForkEpoch: &g})

	out := map[string]string{}
	send := func(duty, body string) (sig string) {
		t.Helper()
		b.msg, b.status = nil, ""
		code, _, reply := post(t, srv, fmt.Sprintf("%#x", b.pk[:]), "application/json", body)
		switch {
		case code == http.StatusOK:
			var r struct {
				Signature phase0.BLSSignature `json:"signature"`
			}
			if err := json.Unmarshal([]byte(reply), &r); err != nil {
				t.Fatal(err)
			}
			root, err := full.SigningRoot(b.msg)
			if err != nil {
				t.Fatal(err)
			}
			out[duty], sig = "ok", fmt.Sprintf("%#x", r.Signature[:])
			if !core.Verify(proto.Pubkey(b.pk), root, proto.Signature(r.Signature)) {
				out[duty] = "wrong signature"
			}
		case b.status != "":
			out[duty] = b.status
		default:
			out[duty] = strconv.Itoa(code)
		}

		return sig
	}
	tagged := func(tag, data string) string {
		if tag == "" {
			return data
		}

		return fmt.Sprintf(`{"version":"%s","data":%s}`, tag, data)
	}
	sigOr := func(s string) string {
		if s == "" {
			return fmt.Sprintf("0x%0192x", 1)
		}

		return s
	}

	att := fmt.Sprintf(`{"slot":"%d","index":"0","beacon_block_root":"0x%064x","source":{"epoch":"%d","root":"0x%064x"},"target":{"epoch":"%d","root":"0x%064x"}}`,
		slot, 0xa1, epoch-1, 0xa2, epoch, 0xa3)
	if slot%32 == 0 {
		send("attestation", `{"type":"ATTESTATION",`+fi+`,"attestation":`+att+`}`)
	}
	header := &proto.BeaconBlockHeader{Slot: slot, ProposerIndex: 9, ParentRoot: proto.Root{1}, StateRoot: proto.Root{2}, BodyRoot: proto.Root{3}}
	send("block", fmt.Sprintf(`{"type":"BLOCK_V2",%s,"beacon_block":{"version":"%s","block_header":{"slot":"%d","proposer_index":"9","parent_root":"%#x","state_root":"%#x","body_root":"%#x"}}}`,
		fi, fork, slot, header.ParentRoot[:], header.StateRoot[:], header.BodyRoot[:]))
	send("RANDAO", fmt.Sprintf(`{"type":"RANDAO_REVEAL",%s,"randao_reveal":{"epoch":"%d"}}`, fi, epoch))

	proof := send("selection proof", fmt.Sprintf(`{"type":"AGGREGATION_SLOT",%s,"aggregation_slot":{"slot":"%d"}}`, fi, slot))
	aggregate := fmt.Sprintf(`{"aggregator_index":"9","aggregate":{"aggregation_bits":"0x03","data":%s,"signature":"0x%0192x","committee_bits":"0x0100000000000000"},"selection_proof":"%s"}`,
		att, 7, sigOr(proof))
	if c.aggregateV2 {
		send("aggregate", `{"type":"AGGREGATE_AND_PROOF_V2",`+fi+`,"aggregate_and_proof":`+tagged(fork, aggregate)+`}`)
	} else {
		send("aggregate", `{"type":"AGGREGATE_AND_PROOF",`+fi+`,"aggregate_and_proof":`+aggregate+`}`)
	}

	send("sync message", fmt.Sprintf(`{"type":"SYNC_COMMITTEE_MESSAGE",%s,"sync_committee_message":{"beacon_block_root":"0x%064x","slot":"%d"}}`, fi, 0xb1, slot))
	proof = send("sync selection proof", fmt.Sprintf(`{"type":"SYNC_COMMITTEE_SELECTION_PROOF",%s,"sync_aggregator_selection_data":{"slot":"%d","subcommittee_index":"1"}}`, fi, slot))
	send("contribution", fmt.Sprintf(`{"type":"SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF",%s,"contribution_and_proof":{"aggregator_index":"9","contribution":{"slot":"%d","beacon_block_root":"0x%064x","subcommittee_index":"1","aggregation_bits":"0x%032x","signature":"0x%0192x"},"selection_proof":"%s"}}`,
		fi, slot, 0xb1, 5, 6, sigOr(proof)))

	// The preferences of a proposal in the next epoch. In the epoch before a
	// fork the clients name the fork of the proposal in fork_info. The
	// gateway takes the fork of the request's own epoch too.
	if next := slot + 32; next/32 >= mainnetGloas {
		name, _, _ := forkNameAt(next / 32)
		for duty, info := range map[string]string{preferences: forkInfo(next / 32), preferencesOldFork: fi} {
			send(duty, `{"type":"PROPOSER_PREFERENCES",`+info+`,"proposer_preferences":`+tagged(c.tag(name),
				fmt.Sprintf(`{"dependent_root":"0x%064x","proposal_slot":"%d","validator_index":"9","fee_recipient":"%s","target_gas_limit":"200000000"}`,
					0xd1, next, allowedFeeRecipient))+`}`)
		}
	}
	send("registration", fmt.Sprintf(`{"type":"VALIDATOR_REGISTRATION","validator_registration":{"fee_recipient":"%s","gas_limit":"60000000","timestamp":"%d","pubkey":"%#x"}}`,
		allowedFeeRecipient, b.now, b.pk[:]))
	if epoch < mainnetGloas {
		return out
	}

	send("PTC vote", `{"type":"PAYLOAD_ATTESTATION_MESSAGE",`+fi+`,"payload_attestation_message":`+tagged(c.tag(fork),
		fmt.Sprintf(`{"beacon_block_root":"0x%064x","slot":"%d","payload_present":true,"blob_data_available":true}`, 0xc1, slot))+`}`)
	send("builder auth", `{"type":"BUILDER_REQUEST_AUTH","builder_request_auth":`+tagged(c.tag(fork), fmt.Sprintf(`{"data":"%#x","slot":"%d"}`, "builder", slot))+`}`)
	if fork == "HEZE" && c.noHezeEnvelope {
		return out
	}
	blockRoot, err := proto.HashTreeRoot(header)
	if err != nil {
		t.Fatal(err)
	}
	env, err := json.Marshal(&gloas.ExecutionPayloadEnvelope{Payload: &gloas.ExecutionPayload{FeeRecipient: bellatrix.ExecutionAddress(full.FeeRecipients[0]),
		GasLimit: 200_000_000, BaseFeePerGas: uint256.NewInt(7), BlockHash: phase0.Hash32{3}, SlotNumber: slot},
		ExecutionRequests: &gloas.ExecutionRequests{}, BuilderIndex: gloas.BuilderIndexSelfBuild,
		BeaconBlockRoot: phase0.Root(blockRoot), ParentBeaconBlockRoot: phase0.Root(header.ParentRoot)})
	if err != nil {
		t.Fatal(err)
	}
	data := string(env)
	if fork == "HEZE" && !c.noPQLists {
		data = strings.Replace(data, `"execution_requests":{`, `"execution_requests":{"validator_pq_registrations":[],"builder_pq_registrations":[],`, 1)
	}
	tag := fork
	if c.bareEnvelope {
		tag = ""
	}
	send("envelope", `{"type":"EXECUTION_PAYLOAD_ENVELOPE",`+fi+`,"execution_payload_envelope":`+tagged(tag, data)+`}`)
	// The requests root the payload commits to: another one at Heze, where
	// ExecutionRequests has two more lists, all empty here.
	if e, ok := b.msg.(*proto.PayloadEnvelope); ok && out["envelope"] == "ok" {
		if want := emptyRequestsRoot(t, fork); e.ExecutionRequestsRoot != want {
			out["envelope"] = "wrong requests root"
		}
	}

	return out
}

// borderSlots are the first and the last slot of the epochs on both sides of
// the fork at epoch.
func borderSlots(epoch uint64) []uint64 {
	return []uint64{(epoch - 1) * 32, epoch*32 - 1, epoch * 32, epoch*32 + 31}
}

func wantAll(t *testing.T, got map[string]string, slot uint64, want func(duty string) string) {
	t.Helper()
	for duty, r := range got {
		if w := want(duty); r != w {
			t.Errorf("slot %d (epoch %d) %s: %s, want %s", slot, slot/32, duty, r, w)
		}
	}
}

func allOK(string) string { return "ok" }

// Gloas and Heze one day apart: every duty of every client form signs on
// both sides of both forks. The signer gets the two forks by one update
// before Gloas, or the second one by an update of its own between the
// forks, and restarts between them.
func TestForkDayRehearsal(t *testing.T) {
	for name, form := range clientForms {
		for _, updates := range []int{1, 2} {
			t.Run(fmt.Sprintf("%s/%d updates", name, updates), func(t *testing.T) {
				b := newCoreBackend(t)
				srv := rehearsalGateway(t, b, electraFork, fuluFork, gloasFork, hezeFork)
				first := []core.Fork{electraFork, fuluFork, gloasFork}
				if updates == 1 {
					first = append(first, hezeFork)
				}
				if err := b.update(first...); err != nil {
					t.Fatal(err)
				}
				for _, slot := range borderSlots(mainnetGloas) {
					wantAll(t, duties(t, srv, b, form, slot), slot, allOK)
				}
				b.at((mainnetGloas + 100) * 32)
				if updates == 2 {
					if err := b.update(electraFork, fuluFork, gloasFork, hezeFork); err != nil {
						t.Fatalf("the Heze update between the forks: %v", err)
					}
				}
				b.restart()
				for _, slot := range borderSlots(rehearsalHeze) {
					wantAll(t, duties(t, srv, b, form, slot), slot, allOK)
				}
			})
		}
	}
}

// fixedDomain are the duties whose domain does not follow the fork.
func fixedDomain(duty string) bool { return duty == "registration" || duty == "builder auth" }

// A signer that missed the Heze line signs until Heze. From then on it
// refuses each duty with DOMAIN_MISMATCH, and no signature is wrong. The
// preferences of the first Heze epoch fail one epoch earlier. The core takes
// the line no more from 3 epochs before Heze on (max_epochs_ahead 2).
func TestForkDaySignerWithoutHeze(t *testing.T) {
	for name, form := range clientForms {
		t.Run(name, func(t *testing.T) {
			b := newCoreBackend(t)
			srv := rehearsalGateway(t, b, electraFork, fuluFork, gloasFork, hezeFork)
			if err := b.update(electraFork, fuluFork, gloasFork); err != nil {
				t.Fatal(err)
			}
			b.at((rehearsalHeze - 3) * 32)
			if err := b.update(electraFork, fuluFork, gloasFork, hezeFork); proto.StatusOf(err) != proto.StatusSchedule {
				t.Fatalf("the Heze line 3 epochs before Heze: %v", err)
			}
			for _, slot := range borderSlots(rehearsalHeze) {
				wantAll(t, duties(t, srv, b, form, slot), slot, func(duty string) string {
					switch {
					case fixedDomain(duty):
						return "ok"
					case slot/32 < rehearsalHeze && duty != preferences && duty != preferencesOldFork:
						return "ok"
					}

					return "DOMAIN_MISMATCH"
				})
			}
		})
	}
}

// A gateway without the Heze line answers 400 to every request that names
// the Heze version. The preferences of the first Heze epoch name it one epoch
// earlier. With the fork_info of the current epoch they would go out under
// the Gloas version, and the signers refuse them.
func TestForkDayGatewayWithoutHeze(t *testing.T) {
	for name, form := range clientForms {
		t.Run(name, func(t *testing.T) {
			b := newCoreBackend(t)
			srv := rehearsalGateway(t, b, electraFork, fuluFork, gloasFork)
			if err := b.update(electraFork, fuluFork, gloasFork, hezeFork); err != nil {
				t.Fatal(err)
			}
			for _, slot := range borderSlots(rehearsalHeze) {
				wantAll(t, duties(t, srv, b, form, slot), slot, func(duty string) string {
					switch {
					case fixedDomain(duty):
						return "ok"
					case slot/32 >= rehearsalHeze:
						return "400"
					case duty == preferences:
						return "400"
					case duty == preferencesOldFork:
						return "DOMAIN_MISMATCH"
					}

					return "ok"
				})
			}
		})
	}
}

// emptyRequestsRoot is hash_tree_root of ExecutionRequests with every list
// empty, in the fork's container (consensus-specs v1.7.4): each field is the
// root of an empty progressive list, 5 fields at Gloas and 7 at Heze.
func emptyRequestsRoot(t *testing.T, fork string) proto.Root {
	t.Helper()
	h := func(a, b [32]byte) [32]byte { return sha256.Sum256(append(a[:], b[:]...)) }
	list := h([32]byte{}, [32]byte{})
	n, active := 5, byte(0x1f)
	if fork == "HEZE" {
		n, active = 7, 0x7f
	}
	// EIP-7916: subtrees of 1, 4 and 16 leaves, each beside the rest.
	leaf := func(i int) [32]byte {
		if i < n {
			return list
		}

		return [32]byte{}
	}
	four := func(i int) [32]byte { return h(h(leaf(i), leaf(i+1)), h(leaf(i+2), leaf(i+3))) }
	zero4 := h(h([32]byte{}, [32]byte{}), h([32]byte{}, [32]byte{}))
	sixteen := h(h(four(5), zero4), h(zero4, zero4))
	rest := [32]byte{}
	if n > 5 {
		rest = h(sixteen, rest)
	}

	return h(h(leaf(0), h(four(1), rest)), [32]byte{active})
}
