package signing

import (
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/attestantio/go-eth2-client/spec/gloas"
)

func TestItemCount(t *testing.T) {
	for in, want := range map[string]itemCount{
		`null`: 0, `[]`: 0, ` [ ] `: 0, `[[]]`: 1, `[{}]`: 1, `[0,1]`: 2, `["a,b","]",[1,2],{"x":[3,4],"y":5}]`: 4,
		`["\",",""]`: 2, "[\n{},\n{}\n]": 2,
	} {
		var w struct {
			L itemCount `json:"l"`
		}
		if err := json.Unmarshal([]byte(`{"l":`+in+`}`), &w); err != nil || (want > 0 || strings.Contains(in, "[")) && w.L != want {
			t.Errorf("%s: %d items (%v), want %d", in, w.L, err, want)
		}
	}
	// A key that comes twice keeps the higher count.
	var w struct {
		L itemCount `json:"l"`
	}
	if err := json.Unmarshal([]byte(`{"l":[1,2,3],"l":[1]}`), &w); err != nil || w.L != 3 {
		t.Errorf("a key twice: %d items (%v)", w.L, err)
	}
}

// An envelope with too many items in a list is a 400 before the items are
// decoded. A body of 20 MiB of empty items allocates less than 4 times its
// size. Without the check it grows with the number of items.
func TestEnvelopeListLimits(t *testing.T) {
	chain := hezeChain(t)
	env := testEnvelope(hezeEpoch*32 + 3)
	env.ExecutionRequests = &gloas.ExecutionRequests{}
	base, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	// body has items in list, a key of the object part.
	body := func(part, list, items string) []byte {
		var m map[string]json.RawMessage
		var o map[string]json.RawMessage
		if err := json.Unmarshal(base, &m); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(m[part], &o); err != nil {
			t.Fatal(err)
		}
		o[list] = json.RawMessage("[" + strings.TrimSuffix(items, ",") + "]")
		if m[part], err = json.Marshal(o); err != nil {
			t.Fatal(err)
		}

		return []byte(fmt.Sprintf(`{"type":"EXECUTION_PAYLOAD_ENVELOPE","fork_info":%s,"execution_payload_envelope":%s}`, hezeForkInfo, versioned("HEZE", m)))
	}
	l := envelopeLimits
	for _, c := range []struct {
		part, list, item string
		limit            itemCount
	}{
		{"payload", "transactions", `"0x",`, l.transactions},
		{"payload", "withdrawals", `{},`, l.withdrawals},
		{"execution_requests", "deposits", `{},`, l.deposits},
		{"execution_requests", "deposits", `null,`, l.deposits},
		{"execution_requests", "withdrawals", `{},`, l.withdrawalRequests},
		{"execution_requests", "consolidations", `{},`, l.consolidations},
		{"execution_requests", "builder_deposits", `{},`, l.builderDeposits},
		{"execution_requests", "builder_exits", `{},`, l.builderExits},
		{"execution_requests", "validator_pq_registrations", `{},`, l.pqRegistrations},
		{"execution_requests", "builder_pq_registrations", `{},`, l.pqRegistrations},
	} {
		t.Run(c.part+"."+c.list+" "+c.item, func(t *testing.T) {
			const size = 20 << 20
			b := body(c.part, c.list, strings.Repeat(c.item, size/len(c.item)))
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			_, err := Parse(b, chain)
			runtime.ReadMemStats(&after)
			if !IsBadRequest(err) || !strings.Contains(err.Error(), fmt.Sprintf("%s, at most %d", c.list, c.limit)) {
				t.Fatalf("got %v", err)
			}
			got := after.TotalAlloc - before.TotalAlloc
			t.Logf("%d bytes allocated for a body of %d", got, len(b))
			if got > 4*size {
				t.Errorf("%d bytes allocated for a body of %d", got, len(b))
			}
			// One item over the limit is refused, the limit itself is not.
			over := body(c.part, c.list, strings.Repeat(c.item, int(c.limit)+1))
			if _, err := Parse(over, chain); !IsBadRequest(err) || !strings.Contains(err.Error(), "at most") {
				t.Fatalf("%d items: %v", c.limit+1, err)
			}
			at := body(c.part, c.list, strings.Repeat(c.item, int(c.limit)))
			if _, err := Parse(at, chain); err != nil && strings.Contains(err.Error(), "at most") {
				t.Fatalf("%d items: %v", c.limit, err)
			}
		})
	}
}
