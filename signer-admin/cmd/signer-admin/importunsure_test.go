package main

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/lidofinance/tee-signer/signer-admin/fakerunner"
	"github.com/lidofinance/tee-signer/signer-core/core"
	"github.com/lidofinance/tee-signer/signer-core/software"
	wireadmin "github.com/lidofinance/tee-signer/signer-protocol/wire/admin"
)

// sharesFile writes n fresh whole keys as a shares file and returns its
// path and the keys.
func sharesFile(t *testing.T, fc *fakeCluster, n int) (string, []string) {
	t.Helper()
	var (
		lines []byte
		keys  []string
	)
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
		keys = append(keys, pk.String())
	}
	p := fc.path("shares.txt")
	if err := os.WriteFile(p, lines, 0o600); err != nil {
		t.Fatal(err)
	}
	return p, keys
}

const (
	importBan    = "These shares belong to this signer only: give them to no other signer and start no other signer that holds them."
	importFinish = "To finish here: remove the reason the runner gave, restart the runner if a share is maybe imported, and run import again with -skip-loaded. The import is done when it ends with no maybe imported, refused or not sent line."
	importElse   = `If these shares must go to another signer after all, follow "Shares that must go to another signer" in signer-admin/README.md first.`
)

// batchCase is one answer of the runner to a batch of 5 shares and what
// import prints for it.
type batchCase struct {
	name  string
	fault fakerunner.ImportFault
	// loaded: how many of the 5 keys the runner's key list holds after
	// the request; later: all 5 load at its restart.
	loaded int
	later  bool
	// why is the line of the batch; maybe: its keys that are not loaded
	// are printed as maybe imported, else as refused.
	why   string
	maybe bool
}

var batchCases = []batchCase{
	{"no answer", fakerunner.ImportDrop, 5, false, "may be imported: no answer from the runner (", true},
	{"an answer that does not decode", fakerunner.ImportGarbage, 5, false, "may be imported: no answer from the runner (", true},
	{"store error", fakerunner.ImportStoreError, 0, false, "may be imported: the runner's answer leaves open whether it stored the shares (", true},
	{"stored, not loaded", fakerunner.ImportStoredNotLoaded, 0, true, "may be imported: the runner's answer leaves open whether it stored the shares (", true},
	{"records of an earlier request stored, not loaded", fakerunner.ImportStoredAlready, 0, false,
		"was not written: the runner's store holds a record of one of its keys from an earlier request, not loaded (", true},
	{"another request is adding a key", fakerunner.ImportBusy, 5, false, "may be imported: the runner's answer leaves open whether it stored the shares (", true},
	{"the start loaded no key", fakerunner.ImportNoKeyLoaded, 0, false, "may be imported: the runner's answer leaves open whether it stored the shares (", true},
	{"a wrong order", fakerunner.ImportBadOrder, 0, false, "refused, this request stored nothing: backend refused: FORBIDDEN: share 0, validator ", false},
	{"a full runner that holds the keys", fakerunner.ImportFull, 5, false, "refused, this request stored nothing: backend refused: SC_ERR_NOMEM: share 0, validator ", false},
	{"one key of the batch loaded before", fakerunner.ImportOneLoaded, 1, false, "refused, this request stored nothing: backend refused: SC_ERR_DUPLICATE: share 0, validator ", false},
}

// A refusal tells what one request did, not what the runner holds. import
// never says not imported: it prints what the request did (stored nothing,
// or maybe imported when the answer leaves that open), then reads the
// runner's key list and prints each key the runner holds loaded, and the
// rule for the shares that did not end as imported.
func TestImportBatchResults(t *testing.T) {
	for _, tc := range batchCases {
		t.Run(tc.name, func(t *testing.T) {
			fc := newFakeCluster(t)
			r := fc.runners["s1"]
			r.ServeBatch()
			r.FaultImport(1, tc.fault)
			mustTool(t, "pin", "-cluster", fc.cluster)
			file, keys := sharesFile(t, fc, 5)
			out := failTool(t, "import", "-cluster", fc.cluster, "-signer", "s1", "-shares", file)
			t.Logf("\n%s", out)
			if strings.Contains(out, "not imported") || strings.Contains(out, "no clear answer") {
				t.Fatalf("import claims that the runner does not hold the keys:\n%s", out)
			}
			wantIn(t, out, "batch 1 of 1 (5 shares, from "+keys[0]+") "+tc.why)
			for i, k := range keys {
				loaded, maybe := "s1 loaded in this runner "+k+"\n", "s1 maybe imported "+k+": not in the runner's key list\n"
				switch {
				case i < tc.loaded:
					wantIn(t, out, loaded)
				case tc.maybe:
					wantIn(t, out, maybe)
				}
				if (i >= tc.loaded && strings.Contains(out, loaded)) || ((i < tc.loaded || !tc.maybe) && strings.Contains(out, "maybe imported "+k)) {
					t.Fatalf("key %d has the wrong line:\n%s", i, out)
				}
			}
			rest := 5 - tc.loaded
			sum := "imported 0 shares, skipped 0 already held"
			if tc.loaded > 0 {
				sum += fmt.Sprintf(", %d found loaded in the runner", tc.loaded)
			}
			switch {
			case rest > 0 && tc.maybe:
				sum += fmt.Sprintf(", %d maybe imported", rest)
			case rest > 0:
				sum += fmt.Sprintf(", %d refused", rest)
				wantIn(t, out, fmt.Sprintf("s1: %d keys of refused or unsent requests are not in the runner's key list", rest))

			}
			wantIn(t, out, sum+", in ")
			if hasRule := strings.Contains(out, importBan); hasRule != (rest > 0) {
				t.Fatalf("rule printed %t, want %t:\n%s", hasRule, rest > 0, out)
			}
			if rest > 0 {
				wantIn(t, out, "Keep the shares file", "A stored record can be missing from the key list until a start of the runner loads it, so a key the list lacks is not proven absent.",
					importFinish, importElse, "The other signers of a threshold cluster still take their own shares")
			}
			// The ban on other signers has no end condition.
			if strings.Contains(out, "no other signer until") || strings.Contains(out, "hold them until") || strings.Contains(out, "the 0 shares after it") {
				t.Fatalf("a ban that ends, or a clause about 0 shares:\n%s", out)
			}
			if tc.fault == fakerunner.ImportStoredAlready {
				wantIn(t, out, "Sending them again changes nothing")
			}
			if got := len(r.Keys()); got != tc.loaded {
				t.Fatalf("the runner holds %d keys", got)
			}
			if r.Restart(); tc.loaded != 5 && !tc.later {
				return
			}
			// The runner lists the keys, after its restart if they were
			// stored only: a second run leaves them out and ends clean.
			out = mustTool(t, "import", "-cluster", fc.cluster, "-signer", "s1", "-shares", file, "-skip-loaded")
			wantIn(t, out, "imported 0 shares, skipped 5 already held, in ")
		})
	}
}

// When the key list cannot be read, import says so and claims nothing
// about what the runner holds.
func TestImportKeyListUnreadable(t *testing.T) {
	fc := newFakeCluster(t)
	r := fc.runners["s1"]
	r.ServeBatch()
	r.FaultImport(1, fakerunner.ImportBadOrder)
	r.FailKeys()
	mustTool(t, "pin", "-cluster", fc.cluster)
	file, _ := sharesFile(t, fc, 3)
	out := failTool(t, "import", "-cluster", fc.cluster, "-signer", "s1", "-shares", file)
	wantIn(t, out, "refused, this request stored nothing", "s1: the runner's key list (PUBLIC_KEYS) could not be read (",
		"which of these keys the runner holds loaded is not known", "3 refused", importBan)
	if strings.Contains(out, "not in the runner's key list") || strings.Contains(out, "not imported") {
		t.Fatalf("a claim about the key list that was not read:\n%s", out)
	}

	// The same for a request that left its result open: the keys are
	// maybe imported, with no word about a list that was not read.
	fc = newFakeCluster(t)
	r = fc.runners["s1"]
	r.ServeBatch()
	r.FaultImport(1, fakerunner.ImportStoreError)
	r.FailKeys()
	mustTool(t, "pin", "-cluster", fc.cluster)
	file, keys := sharesFile(t, fc, 3)
	out = failTool(t, "import", "-cluster", fc.cluster, "-signer", "s1", "-shares", file)
	wantIn(t, out, "s1: the runner's key list (PUBLIC_KEYS) could not be read (", "3 maybe imported", importBan)
	for _, k := range keys {
		wantIn(t, out, "s1 maybe imported "+k+"\n")
	}
	if strings.Contains(out, "not in the runner's key list") {
		t.Fatalf("a claim about the key list that was not read:\n%s", out)
	}
}

// One share: the lines speak of one share and one key.
func TestImportResultSingular(t *testing.T) {
	fc := newFakeCluster(t)
	r := fc.runners["s1"]
	r.ServeBatch()
	r.FaultImport(1, fakerunner.ImportBadOrder)
	mustTool(t, "pin", "-cluster", fc.cluster)
	file, _ := sharesFile(t, fc, 1)
	out := failTool(t, "import", "-cluster", fc.cluster, "-signer", "s1", "-shares", file)
	wantIn(t, out, "batch 1 of 1 (1 share, from ", "s1: 1 key of a refused or unsent request is not in the runner's key list",
		"s1: 1 share did not end as imported. Keep the shares file. This share belongs to this signer only: give it to no other signer and start no other signer that holds it.",
		`If this share must go to another signer after all, follow "Shares that must go to another signer" in signer-admin/README.md first.`)
	if strings.Contains(out, "1 shares") || strings.Contains(out, "1 keys") || strings.Contains(out, "after it") {
		t.Fatalf("plural for one share, or a clause about the shares after it:\n%s", out)
	}
}

// A shares file that names a key twice is refused before anything is sent:
// the runner would answer such a batch as it answers a key that another
// request is adding.
func TestImportRefusesKeyTwice(t *testing.T) {
	fc := newFakeCluster(t)
	r := fc.runners["s1"]
	r.ServeBatch()
	mustTool(t, "pin", "-cluster", fc.cluster)
	file, keys := sharesFile(t, fc, 3)
	lines := strings.Split(strings.TrimSpace(string(mustRead(t, file))), "\n")
	twice := writeFile(t, fc.path("twice.txt"), strings.Join(append(lines, lines[1]), "\n")+"\n")
	if err := os.Chmod(twice, 0o600); err != nil {
		t.Fatal(err)
	}
	out := failTool(t, "import", "-cluster", fc.cluster, "-signer", "s1", "-shares", twice)
	wantIn(t, out, "lines 2 and 4 name the same key "+keys[1], "nothing was sent")
	if len(r.Keys()) != 0 || r.Seen(wireadmin.TypeImportBatch) != 0 {
		t.Fatalf("the runner got %d batch requests and holds %d keys", r.Seen(wireadmin.TypeImportBatch), len(r.Keys()))
	}
}

// One share per request, to a runner without the batch message: the same
// lines per share, and the shares after a failed one are still sent.
func TestImportOneByOneResults(t *testing.T) {
	for _, tc := range []struct {
		name   string
		fault  fakerunner.ImportFault
		loaded bool
		line   string // of the second share, after its key
	}{
		{"no answer", fakerunner.ImportDrop, true, " may be imported: no answer from the runner ("},
		{"store error", fakerunner.ImportStoreError, false, " may be imported: the runner's answer leaves open whether it stored the share ("},
		{"stored, not loaded", fakerunner.ImportStoredNotLoaded, false, " may be imported: the runner's answer leaves open whether it stored the share ("},
		{"another request is adding the key", fakerunner.ImportBusy, true, " may be imported: the runner's answer leaves open whether it stored the share ("},
		{"a wrong order", fakerunner.ImportBadOrder, false, " refused, this request stored nothing: backend refused: FORBIDDEN: import order: expired"},
		{"a full runner that holds the key", fakerunner.ImportFull, true, " refused, this request stored nothing: backend refused: SC_ERR_NOMEM: this runner holds 2 keys"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fc := newFakeCluster(t)
			r := fc.runners["s1"]
			r.FaultImport(2, tc.fault)
			mustTool(t, "pin", "-cluster", fc.cluster)
			file, keys := sharesFile(t, fc, 3)
			out := failTool(t, "import", "-cluster", fc.cluster, "-signer", "s1", "-shares", file)
			t.Logf("\n%s", out)
			wantIn(t, out, "s1 imported "+keys[0], "s1 imported "+keys[2], "s1 "+keys[1]+tc.line)
			if strings.Contains(out, "not imported") {
				t.Fatalf("import claims that the runner does not hold the key:\n%s", out)
			}
			open := strings.Contains(tc.line, "may be imported")
			switch {
			case tc.loaded:
				wantIn(t, out, "s1 loaded in this runner "+keys[1]+"\n", "imported 2 shares, skipped 0 already held, 1 found loaded in the runner, in ")
			case open:
				wantIn(t, out, "s1 maybe imported "+keys[1]+": not in the runner's key list\n", "imported 2 shares, skipped 0 already held, 1 maybe imported, in ")
			default:
				wantIn(t, out, "s1: 1 key of a refused or unsent request is not in the runner's key list", "imported 2 shares, skipped 0 already held, 1 refused, in ")
			}
			if strings.Contains(out, "This share belongs to this signer only") == tc.loaded {
				t.Fatalf("rule printed for a loaded key, or missing:\n%s", out)
			}
		})
	}
}
