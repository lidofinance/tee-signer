package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lidofinance/tee-signer/signer-core/core"
	"github.com/lidofinance/tee-signer/signer-core/software"
	"github.com/lidofinance/tee-signer/signer-protocol"
	"github.com/lidofinance/tee-signer/signer-protocol/remote"
)

// Fork versions of the Heze test chain: Gloas from epoch 1, Heze (the
// Hegota consensus fork) from epoch 2, so Heze is in force now.
var (
	e2eGloasVersion = backend.Version{0x08, 0, 0, 0x01}
	e2eHezeVersion  = backend.Version{0x09, 0, 0, 0x01}
)

// newHezeChain is newChain with Gloas at epoch 1 and Heze at epoch 2.
func newHezeChain(t *testing.T) chain {
	now := uint64(time.Now().Unix())
	cfg := software.DevConfig(now-1000*epochSecs, secondsPerSlot, slotsPerEpoch)
	gloas := uint64(1)
	cfg.Forks = []core.Fork{{Epoch: 1, Version: e2eGloasVersion}, {Epoch: 2, Version: e2eHezeVersion}}
	cfg.GloasForkEpoch = &gloas
	raw, _ := json.MarshalIndent(cfg, "", "  ")
	p := filepath.Join(t.TempDir(), "chain.json")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return chain{cfg: cfg, path: p}
}

// TestE2EGatewayHeze: the requests validator clients send at Heze
// (Lighthouse, Lodestar, Prysm and Teku of the hegota-devnet images)
// through the gateway to three dev runners on a chain with Gloas then
// Heze, each holding a share of a 2-of-3 key. Every signature verifies
// under the validator key against the signing root under the Heze fork
// version; a fork_info that names Gloas at Heze gets 400.
func TestE2EGatewayHeze(t *testing.T) {
	c := newHezeChain(t)
	if got := c.cfg.ForkVersionAt(c.epochNow()); got != e2eHezeVersion {
		t.Fatalf("fork version now %#x, want Heze's", got)
	}
	dir := t.TempDir()
	roles := rolePKI(t, dir, "gw", 24*time.Hour, 24*time.Hour)
	certFile, keyFile := writeSigningPair(t, dir, roles.signing)

	sk, _ := software.NewSecret()
	pk, _ := core.PubkeyOf(sk)
	shares, err := software.Split(sk, 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	const index = 9
	e0 := c.stableEpoch(t)
	var nodes strings.Builder
	for i := range shares {
		addr := fmt.Sprintf("tcp:127.0.0.1:%d", freePort(t))
		r := newRunnerArgs(t, fmt.Sprintf("heze-runner-%d", i+1), c, addr, "-tls-client-ca", roles.caFile)
		r.start()
		cl, err := newTLSClient(addr, roles.signing, remote.DevVerifier, remote.WithTimeout(10*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cl.Close() })
		waitReady(t, cl)
		sp, _ := core.PubkeyOf(shares[i].Secret)
		if _, err := adminOf(cl).ImportShareSealed(ctx, backend.ImportShareRequest{Pubkey: pk, Secret: shares[i].Secret, Index: index},
			sp, remote.DevVerifier); err != nil {
			t.Fatalf("import share %d: %v", i+1, err)
		}
		fmt.Fprintf(&nodes, "    - {name: heze-runner-%d, address: %q, attestation: {verifier: dev}}\n", i+1, addr)
	}

	listen := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	gtls := newGatewayTLS(t, dir)
	cfg := fmt.Sprintf(`listen: %s
tls:
  cert: %s
  key: %s
  client_ca: %s
chain:
  preset: mainnet
  slots_per_epoch: %d
  genesis_fork_version: "%#x"
  genesis_validators_root: "%#x"
  forks:
    - {epoch: 1, version: "%#x"}
    - {epoch: 2, version: "%#x"}
  gloas_fork_epoch: 1
signers:
  client_cert: %s
  client_key: %s
  timeout: 5s
  nodes:
%spolicy:
  fee_recipient_allowlist: ["0x1111111111111111111111111111111111111111"]
`, listen, gtls.certFile, gtls.keyFile, gtls.clientCAFile, slotsPerEpoch, c.cfg.GenesisForkVersion[:], c.cfg.GenesisValidatorsRoot[:],
		e2eGloasVersion[:], e2eHezeVersion[:], certFile, keyFile, nodes.String())
	url := "https://" + listen
	gw := startGateway(t, dir, cfg, url, gtls.client)

	// fork_info at Heze: the fork (Gloas to Heze at epoch 2), or with the
	// signing epoch as Lodestar sends it.
	forkInfo := func(epoch uint64) string {
		return fmt.Sprintf(`"fork_info":{"fork":{"previous_version":"%#x","current_version":"%#x","epoch":"%d"},"genesis_validators_root":"%#x"}`,
			e2eGloasVersion[:], e2eHezeVersion[:], epoch, c.cfg.GenesisValidatorsRoot[:])
	}
	sign := func(body string) (int, backend.Signature, string) {
		t.Helper()
		code, out := postJSON(t, gtls.client, url+"/api/v1/eth2/sign/"+fmt.Sprintf("%#x", pk[:]), body)
		var sig backend.Signature
		if code == 200 {
			var reply struct {
				Signature string `json:"signature"`
			}
			if err := json.Unmarshal([]byte(out), &reply); err != nil {
				t.Fatalf("reply %q: %v", out, err)
			}
			if err := sig.UnmarshalText([]byte(reply.Signature)); err != nil {
				t.Fatalf("signature %q: %v", reply.Signature, err)
			}
		}
		return code, sig, out
	}
	mustSign := func(what, body string, m backend.Message, dt backend.DomainType) backend.Signature {
		t.Helper()
		code, sig, out := sign(body)
		if code != 200 {
			t.Fatalf("%s: %d %s\n%s", what, code, out, gw.logText())
		}
		d, err := c.cfg.MessageDomain(m)
		if err != nil || d != backend.ComputeDomain(dt, e2eHezeVersion, c.cfg.GenesisValidatorsRoot) {
			t.Fatalf("%s: the chain gives domain %#x (%v), not Heze's", what, d, err)
		}
		root, err := c.cfg.SigningRoot(m)
		if err != nil {
			t.Fatal(err)
		}
		if !core.Verify(pk, root, sig) {
			t.Fatalf("%s: the gateway's signature does not verify under the validator key", what)
		}
		return sig
	}

	e1 := e0 + 4
	c.waitEpoch(t, e1)
	data := att(e1-1, e1, 0xa1)
	attBody := func(fi string, a *backend.AttestationData) string {
		return fmt.Sprintf(`{"type":"ATTESTATION",%s,"attestation":{"slot":"%d","index":"0","beacon_block_root":"%#x",`+
			`"source":{"epoch":"%d","root":"%#x"},"target":{"epoch":"%d","root":"%#x"}}}`, fi, a.Slot,
			a.BeaconBlockRoot[:], a.Source.Epoch, a.Source.Root[:], a.Target.Epoch, a.Target.Root[:])
	}
	attSig := mustSign("attestation (Lodestar fork_info)", attBody(forkInfo(e1), data), data, backend.DomainBeaconAttester)

	blk := &backend.BeaconBlockHeader{Slot: e1 * slotsPerEpoch, ProposerIndex: index, ParentRoot: backend.Root{0xb1},
		StateRoot: backend.Root{0xb2}, BodyRoot: backend.Root{0xb3}}
	mustSign("BLOCK_V2 HEZE", fmt.Sprintf(`{"type":"BLOCK_V2",%s,"beacon_block":{"version":"HEZE","block_header":{"slot":"%d",`+
		`"proposer_index":"%d","parent_root":"%#x","state_root":"%#x","body_root":"%#x"}}}`, forkInfo(2), blk.Slot, blk.ProposerIndex,
		blk.ParentRoot[:], blk.StateRoot[:], blk.BodyRoot[:]), blk, backend.DomainBeaconProposer)

	mustSign("RANDAO", fmt.Sprintf(`{"type":"RANDAO_REVEAL",%s,"randao_reveal":{"epoch":"%d"}}`, forkInfo(2), e1),
		&backend.RootMessage{Type: backend.RootRandaoReveal, Epoch: e1, ObjectRoot: backend.HashTreeRootUint64(e1),
			Domain: backend.ComputeDomain(backend.DomainRandao, e2eHezeVersion, c.cfg.GenesisValidatorsRoot)}, backend.DomainRandao)

	slot := e1 * slotsPerEpoch
	proof := mustSign("selection proof", fmt.Sprintf(`{"type":"AGGREGATION_SLOT",%s,"aggregation_slot":{"slot":"%d"}}`, forkInfo(2), slot),
		&backend.SelectionProof{Slot: slot}, backend.DomainSelectionProof)
	aggregate := fmt.Sprintf(`{"aggregator_index":"%d","aggregate":{"aggregation_bits":"0x03","data":{"slot":"%d","index":"0","beacon_block_root":"%#x",`+
		`"source":{"epoch":"%d","root":"%#x"},"target":{"epoch":"%d","root":"%#x"}},"signature":"%#x","committee_bits":"0x0100000000000000"},"selection_proof":"%#x"}`,
		index, data.Slot, data.BeaconBlockRoot[:], data.Source.Epoch, data.Source.Root[:], data.Target.Epoch, data.Target.Root[:], attSig[:], proof[:])
	ssz := gloasAggregateSSZ(index, proof, data, attSig)
	aggMsg := &backend.AggregateAndProof{Form: backend.AggregateGloas, SSZ: ssz}
	mustSign("AGGREGATE_AND_PROOF_V2 HEZE (Lodestar, Prysm)", fmt.Sprintf(`{"type":"AGGREGATE_AND_PROOF_V2",%s,"aggregate_and_proof":{"version":"HEZE","data":%s}}`,
		forkInfo(2), aggregate), aggMsg, backend.DomainAggregateAndProof)
	mustSign("AGGREGATE_AND_PROOF unwrapped (Lighthouse, Teku)", fmt.Sprintf(`{"type":"AGGREGATE_AND_PROOF",%s,"aggregate_and_proof":%s}`,
		forkInfo(2), aggregate), aggMsg, backend.DomainAggregateAndProof)

	ptc := &backend.PayloadAttestationData{BeaconBlockRoot: backend.Root{0xc1}, Slot: slot, PayloadPresent: true}
	for _, version := range []string{"HEZE", "GLOAS"} { // Lighthouse keeps GLOAS for PTC votes
		mustSign("PAYLOAD_ATTESTATION_MESSAGE "+version, fmt.Sprintf(`{"type":"PAYLOAD_ATTESTATION_MESSAGE",%s,"payload_attestation_message":{"version":"%s","data":`+
			`{"beacon_block_root":"%#x","slot":"%d","payload_present":true,"blob_data_available":false}}}`, forkInfo(2), version, ptc.BeaconBlockRoot[:], ptc.Slot),
			ptc, backend.DomainPTCAttester)
	}
	t.Logf("epoch %d (Heze): attestation, BLOCK_V2, RANDAO, selection proof, both aggregate shapes and PTC votes sign under the Heze version", e1)

	gloasFI := fmt.Sprintf(`"fork_info":{"fork":{"previous_version":"%#x","current_version":"%#x","epoch":"1"},"genesis_validators_root":"%#x"}`,
		c.cfg.GenesisForkVersion[:], e2eGloasVersion[:], c.cfg.GenesisValidatorsRoot[:])
	c.waitEpoch(t, e1+1)
	if code, _, out := sign(attBody(gloasFI, att(e1, e1+1, 0xa2))); code != 400 {
		t.Fatalf("Gloas fork_info at Heze: %d %s", code, out)
	}
	t.Logf("a fork_info that names Gloas at Heze: 400")
}

// gloasAggregateSSZ is a Gloas AggregateAndProof (mainnet preset, the
// gateway's) with aggregation bits 0x03 and committee 0.
func gloasAggregateSSZ(aggregator uint64, proof backend.Signature, d *backend.AttestationData, sig backend.Signature) []byte {
	b := phase0AggregateSSZ(aggregator, proof, nil, d, sig)
	// phase0AggregateSSZ ends with the aggregation bits; the Electra and
	// Gloas Attestation puts committee_bits (8 bytes) before them.
	att := b[8+4+96:]
	att = append(att[:4+128+96:4+128+96], 1, 0, 0, 0, 0, 0, 0, 0, 0x03)
	att[0] = byte(4 + 128 + 96 + 8)
	return append(b[:8+4+96:8+4+96], att...)
}
