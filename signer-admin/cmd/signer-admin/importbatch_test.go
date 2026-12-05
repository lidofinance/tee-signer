package main

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/lidofinance/tee-signer/signer-core/core"
	"github.com/lidofinance/tee-signer/signer-core/software"
	cloud "github.com/lidofinance/tee-signer/signer-protocol"
	wireadmin "github.com/lidofinance/tee-signer/signer-protocol/wire/admin"
)

// import sends the shares in IMPORT_SHARES_SEALED requests that fit a
// frame to a runner that takes it (900 shares need two), and one
// IMPORT_SHARE_SEALED per share to an older runner, which refuses the
// batch type.
func TestImportBatchOrOneByOne(t *testing.T) {
	for _, batch := range []bool{false, true} {
		t.Run(fmt.Sprint("batch ", batch), func(t *testing.T) {
			fc := newFakeCluster(t)
			r := fc.runners["s1"]
			if batch {
				r.ServeBatch()
			}
			mustTool(t, "pin", "-cluster", fc.cluster)
			n := 3
			if batch {
				n = 900
			}
			var lines []byte
			for i := range n {
				sk, err := software.NewSecret()
				if err != nil {
					t.Fatal(err)
				}
				pk, err := core.PubkeyOf(sk)
				if err != nil {
					t.Fatal(err)
				}
				lines = fmt.Appendf(lines, "%s %d 0x%x\n", pk, i+1, sk)
			}
			sharesFile := fc.path("shares.txt")
			if err := os.WriteFile(sharesFile, lines, 0o600); err != nil {
				t.Fatal(err)
			}
			out := mustTool(t, "import", "-cluster", fc.cluster, "-signer", "s1", "-shares", sharesFile)
			wantIn(t, out, fmt.Sprintf("imported %d shares", n))
			batches, singles := 1, n // the probe, and one request per share
			if batch {
				batches, singles = 3, 0
			}
			if r.Seen(wireadmin.TypeImportBatch) != batches || r.Seen(wireadmin.TypeImportSealed) != singles || len(r.Keys()) != n {
				t.Fatalf("%d batch requests, %d single ones, %d keys; want %d, %d, %d", r.Seen(wireadmin.TypeImportBatch),
					r.Seen(wireadmin.TypeImportSealed), len(r.Keys()), batches, singles, n)
			}
		})
	}
}

// import to a runner in the load latch: the runner holds each batch as a
// part of the latch exit and loads none of it until the parts hold every
// listed share. The tool reads HEALTH after each batch and says so,
// counts the shares once at the completion, and on a refusal says
// whether the runner dropped what it held.
func TestImportLatchExitInParts(t *testing.T) {
	for _, c := range []struct {
		name   string
		extra  bool // the runner lists one more share than the file holds
		failAt int
		want   []string
		ok     bool
	}{
		{"completes", false, 0, []string{"batch 1 of 2: held by the runner, 805 of 900 listed shares held, not loaded yet",
			"batch 2 of 2 completed the latch exit: the runner loaded 900 keys", "imported 900 shares"}, true},
		{"stays held", true, 0, []string{"batch 2 of 2: held by the runner, 900 of 901 listed shares held, not loaded yet",
			"900 shares held by the runner, not loaded yet", "imported 0 shares"}, true},
		{"refused", true, 2, []string{"batch 2 of 2", "the runner dropped the 805 shares of earlier batches it held, send them again",
			"imported 0 shares"}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			fc := newFakeCluster(t)
			r := fc.runners["s1"]
			r.ServeBatch()
			mustTool(t, "pin", "-cluster", fc.cluster)
			var lines []byte
			var need []cloud.Pubkey
			for i := range 900 {
				sk, err := software.NewSecret()
				if err != nil {
					t.Fatal(err)
				}
				pk, err := core.PubkeyOf(sk)
				if err != nil {
					t.Fatal(err)
				}
				need = append(need, pk)
				lines = fmt.Appendf(lines, "%s %d 0x%x\n", pk, i+1, sk)
			}
			if c.extra {
				sk, _ := software.NewSecret()
				pk, _ := core.PubkeyOf(sk)
				need = append(need, pk)
			}
			r.SetLatched(need, c.failAt)
			sharesFile := fc.path("shares.txt")
			if err := os.WriteFile(sharesFile, lines, 0o600); err != nil {
				t.Fatal(err)
			}
			out, err := tool(t, "import", "-cluster", fc.cluster, "-signer", "s1", "-shares", sharesFile)
			if (err == nil) != c.ok {
				t.Fatalf("import: %v\n%s", err, out)
			}
			for _, w := range c.want {
				wantIn(t, out, w)
			}
			if strings.Contains(out, "imported 900 shares") != (c.name == "completes") {
				t.Fatalf("count:\n%s", out)
			}
		})
	}
}
