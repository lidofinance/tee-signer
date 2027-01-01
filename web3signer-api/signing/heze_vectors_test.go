package signing

import (
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/attestantio/go-eth2-client/spec/gloas"
)

// The Heze envelope root against consensus-specs v1.7.4: the 5 random cases
// of tests/mainnet/heze/ssz_static/ExecutionPayloadEnvelope in the release
// asset mainnet.tar.gz (sha256
// d817dc00335284c2d9406580b7dccc435be6dc9a9ffc4180c947d8af48e874d5), their
// value.yaml as JSON with every scalar as text, and their root.
func TestHezeEnvelopeSpecVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/consensus-specs-v1.7.4-heze-envelopes.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Case  string          `json:"case"`
		Root  string          `json:"root"`
		Value json.RawMessage `json:"value"`
	}
	if err := json.Unmarshal(raw, &cases); err != nil || len(cases) != 5 {
		t.Fatalf("%d cases: %v", len(cases), err)
	}
	h := hezeChain(t).Hasher
	validators, builders := 0, 0
	for _, c := range cases {
		env := &gloas.ExecutionPayloadEnvelope{}
		if err := json.Unmarshal(c.Value, env); err != nil {
			t.Fatalf("%s: %v", c.Case, err)
		}
		r, err := hezeRequests(c.Value, env)
		if err != nil {
			t.Fatalf("%s: %v", c.Case, err)
		}
		validators, builders = validators+len(r.ValidatorPQRegistrations), builders+len(r.BuilderPQRegistrations)
		root, err := h.Root(&hezeEnvelope{Payload: env.Payload, ExecutionRequests: r, BuilderIndex: env.BuilderIndex,
			BeaconBlockRoot: env.BeaconBlockRoot, ParentBeaconBlockRoot: env.ParentBeaconBlockRoot})
		if err != nil {
			t.Fatalf("%s: %v", c.Case, err)
		}
		if got := fmt.Sprintf("%#x", root); got != c.Root {
			t.Errorf("%s: root %s, want %s", c.Case, got, c.Root)
		}
		summary, err := envelopeSummary(h, env, r)
		if err != nil {
			t.Fatalf("%s: %v", c.Case, err)
		}
		if got := fmt.Sprintf("%#x", summary.Root()); got != c.Root {
			t.Errorf("%s: root of the summary the signers take %s, want %s", c.Case, got, c.Root)
		}
	}
	if validators == 0 || builders == 0 {
		t.Fatalf("%d validator and %d builder PQ registration requests, want some of each", validators, builders)
	}
}
