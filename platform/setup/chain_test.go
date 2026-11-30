package setup

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lidofinance/tee-signer/governance/setuptext"
	"github.com/lidofinance/tee-signer/governance/setupwire"
)

func chainFile(t *testing.T, path ...string) *ChainFile {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(append([]string{"..", "..", "governance", "chains"}, path...)...))
	if err != nil {
		t.Fatal(err)
	}
	c, err := ParseChainFile(b)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Hoodi's chain.json lists four forks at epoch 0; the setup holds the last
// one, which is the one in force from epoch 0.
func TestChainSchedule(t *testing.T) {
	sched, err := chainFile(t, "hoodi.json").Schedule()
	if err != nil {
		t.Fatal(err)
	}
	if len(sched) != 4 || sched[0].Epoch != 0 || sched[0].Version != [4]byte{0x50, 0, 0x09, 0x10} ||
		sched[1].Epoch != 2048 || sched[2].Epoch != 50688 || sched[3].Epoch != 143616 {
		t.Fatalf("schedule %v", sched)
	}
	c := &ChainFile{Forks: []chainFork{{Epoch: 5}, {Epoch: 3}}, SecondsPerSlot: 1, SlotsPerEpoch: 1}
	if _, err := c.Schedule(); err == nil {
		t.Fatal("descending forks accepted")
	}
	if _, err := ParseChainFile([]byte(`{"seconds_per_slot": 12, "slots_per_epoch": 32, "unknown": 1}`)); err == nil {
		t.Fatal("unknown field accepted")
	}
}

// A setup built from a chain.json (ChainLines plus the operator's other
// lines) matches that chain, and no other.
func TestChainLinesAndCompare(t *testing.T) {
	hoodi := chainFile(t, "hoodi.json")
	sample, err := os.ReadFile(filepath.Join("..", "..", "governance", "setuptext", "testdata", "setup-nitro.conf"))
	if err != nil {
		t.Fatal(err)
	}
	// build makes a setup from the sample setup and the chain lines of c.
	build := func(c *ChainFile) *setupwire.Setup {
		t.Helper()
		lines, err := ChainLines(c)
		if err != nil {
			t.Fatal(err)
		}
		keys := map[string]bool{}
		for _, l := range strings.Split(lines, "\n") {
			if k, _, ok := strings.Cut(l, " = "); ok {
				keys[k] = true
			}
		}
		var human strings.Builder
		for _, l := range strings.Split(string(sample), "\n") {
			if k, _, ok := strings.Cut(l, " = "); ok && (keys[k] || k == "gloas_fork_epoch") {
				continue
			}
			human.WriteString(l + "\n")
		}
		human.WriteString(lines)
		s, err := setuptext.ParseSetup("hoodi.conf", []byte(human.String()))
		if err != nil {
			t.Fatalf("%v\n%s", err, human.String())
		}
		return s
	}
	s := build(hoodi)
	if lacks, err := CompareChain(s, hoodi); err != nil || len(lacks) != 0 {
		t.Fatalf("lacks %v, err %v", lacks, err)
	}
	if s.Chain.Preset != setupwire.PresetMainnet || s.Safety.MaxSignEpochsAheadOfClock != 2 || s.Locked.BuilderGasLimitMax != 200_000_000 ||
		len(s.Open.ForkSchedule) != 4 || s.Open.GloasForkEpoch == nil || *s.Open.GloasForkEpoch != 143616 {
		t.Fatalf("setup from hoodi.json: %+v %+v", s.Chain, s.Open)
	}
	// Another chain, or the same chain with one chain field changed.
	if _, err := CompareChain(s, chainFile(t, "chain.ci-test.json")); err == nil || !strings.Contains(err.Error(), "genesis_validators_root") {
		t.Fatalf("ci-test: %v", err)
	}
	for name, mutate := range map[string]func(c *ChainFile){
		"genesis time":    func(c *ChainFile) { c.GenesisTime++ },
		"a fork moved":    func(c *ChainFile) { c.Forks[5].Epoch++ },
		"a fork version":  func(c *ChainFile) { c.Forks[5].Version[0]++ },
		"no gloas":        func(c *ChainFile) { c.GloasForkEpoch = nil },
		"a fork fewer":    func(c *ChainFile) { c.Forks, c.GloasForkEpoch = c.Forks[:6], nil },
		"exit version":    func(c *ChainFile) { c.VoluntaryExitForkVersion[0]++ },
		"minimal preset":  func(c *ChainFile) { c.Preset = "minimal" },
		"seconds a slot":  func(c *ChainFile) { c.SecondsPerSlot = 6 },
		"genesis version": func(c *ChainFile) { c.GenesisForkVersion[3]++ },
	} {
		c := chainFile(t, "hoodi.json")
		mutate(c)
		if _, err := CompareChain(s, c); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	// A setup made before hoodi.json got the Gloas fork (no last fork, no
	// gloas_fork_epoch) passes, and CompareChain names the fork it lacks.
	before := chainFile(t, "hoodi.json")
	before.Forks, before.GloasForkEpoch = before.Forks[:6], nil
	old := build(before)
	if len(old.Open.ForkSchedule) != 3 || old.Open.GloasForkEpoch != nil {
		t.Fatalf("setup before Gloas: %+v", old.Open)
	}
	lacks, err := CompareChain(old, hoodi)
	if err != nil || len(lacks) != 1 || lacks[0].Epoch != 143616 || lacks[0].Version != [4]byte{0x80, 0, 0x09, 0x10} || !lacks[0].Gloas {
		t.Fatalf("setup before Gloas: lacks %v, err %v", lacks, err)
	}
	// Gloas marks only the fork at the gloas_fork_epoch of the file, and
	// no fork when the file has none.
	first := chainFile(t, "hoodi.json")
	first.Forks, first.GloasForkEpoch = first.Forks[:4], nil
	if lacks, err := CompareChain(build(first), hoodi); err != nil || len(lacks) != 3 || lacks[0].Gloas || lacks[1].Gloas || !lacks[2].Gloas {
		t.Fatalf("setup with the first fork only: lacks %v, err %v", lacks, err)
	}
	noGloas := chainFile(t, "hoodi.json")
	noGloas.GloasForkEpoch = nil
	if lacks, err := CompareChain(old, noGloas); err != nil || len(lacks) != 1 || lacks[0].Gloas {
		t.Fatalf("file without gloas_fork_epoch: lacks %v, err %v", lacks, err)
	}
	checkLackingForks(t, old, lacks)
	// It is still refused for any other difference: a fork it holds differs
	// in the file, the file's Gloas epoch is one it holds as another fork,
	// or it names another Gloas epoch.
	for name, mutate := range map[string]func(c *ChainFile){
		"a fork moved":         func(c *ChainFile) { c.Forks[5].Epoch++ },
		"a fork version":       func(c *ChainFile) { c.Forks[4].Version[0]++ },
		"gloas at a held fork": func(c *ChainFile) { e := c.Forks[5].Epoch; c.GloasForkEpoch = &e },
		"genesis time":         func(c *ChainFile) { c.GenesisTime++ },
	} {
		c := chainFile(t, "hoodi.json")
		mutate(c)
		if _, err := CompareChain(old, c); err == nil {
			t.Fatalf("setup before Gloas, %s: accepted", name)
		}
	}
	e := uint64(2048)
	old.Open.GloasForkEpoch = &e
	if _, err := CompareChain(old, hoodi); err == nil || !strings.Contains(err.Error(), "gloas_fork_epoch") {
		t.Fatalf("setup before Gloas with another Gloas epoch: %v", err)
	}
	// Policy fields are not chain fields.
	c := chainFile(t, "hoodi.json")
	c.GasLimitMax, c.MaxEpochsAhead = 1, 9
	if _, err := CompareChain(s, c); err != nil {
		t.Fatalf("policy fields compared: %v", err)
	}
}

// preset is "mainnet", "minimal" or absent, as the core accepts it; any other
// value is refused when the file is read.
func TestParseChainFilePreset(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "governance", "chains", "hoodi.json"))
	if err != nil {
		t.Fatal(err)
	}
	with := func(preset string) []byte {
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		m["preset"] = preset
		out, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	for _, p := range []string{"mainnet", "minimal"} {
		if _, err := ParseChainFile(with(p)); err != nil {
			t.Errorf("preset %q: %v", p, err)
		}
	}
	for _, p := range []string{"mainnet\nallowed_client_ca = x", "Mainnet", "gnosis", "mainnet ", "minimal\x00"} {
		if _, err := ParseChainFile(with(p)); err == nil {
			t.Errorf("preset %q accepted", p)
		}
	}
}

// ChainLines writes one line per value: a value with a byte outside printable
// ASCII, or a preset the core does not know, is refused, for a ChainFile
// that did not come through ParseChainFile too.
func TestChainLinesRefusesBadPreset(t *testing.T) {
	for _, p := range []string{"mainnet\nallowed_client_ca = x", "mainnet\r", "minimal\x1b[2K", "gnosis", "mäinnet"} {
		c := chainFile(t, "hoodi.json")
		c.Preset = p
		lines, err := ChainLines(c)
		if err == nil {
			t.Errorf("preset %q accepted:\n%s", p, lines)
		}
		if strings.Contains(lines, "allowed_client_ca") {
			t.Errorf("preset %q: output holds an extra line:\n%s", p, lines)
		}
	}
	c := chainFile(t, "hoodi.json")
	c.Preset = "minimal"
	lines, err := ChainLines(c)
	if err != nil || !strings.Contains(lines, "\npreset = minimal\n") {
		t.Fatalf("preset minimal: %v\n%s", err, lines)
	}
}

// checkLackingForks runs CheckLackingForks for a Hoodi setup made before the
// Gloas fork (epoch 143616, max_sign_epochs_ahead_of_clock 2): the deadline
// epoch is 143613. Before it the fork gets a warning, from its first second
// on an error, and with hasUpdate a warning again.
func checkLackingForks(t *testing.T, old *setupwire.Setup, lacks []LackingFork) {
	t.Helper()
	const deadline = 143613
	start := time.Unix(int64(old.Chain.GenesisTime+deadline*old.Chain.SlotsPerEpoch*old.Chain.SecondsPerSlot), 0)

	warnings, err := CheckLackingForks(old, lacks, start.Add(-time.Second), false)
	if err != nil || len(warnings) != 1 ||
		!strings.Contains(warnings[0], "lacks fork 143616 0x80000910 and gloas_fork_epoch 143616") ||
		!strings.Contains(warnings[0], "before epoch 143613 (now epoch 143612)") {
		t.Fatalf("before the deadline epoch: warnings %q, err %v", warnings, err)
	}
	for name, now := range map[string]time.Time{"at the deadline epoch": start, "after the fork": start.Add(1000 * time.Hour)} {
		warnings, err := CheckLackingForks(old, lacks, now, false)
		if err == nil || len(warnings) != 0 ||
			!strings.Contains(err.Error(), "lacks fork 143616 0x80000910 and gloas_fork_epoch 143616") ||
			!strings.Contains(err.Error(), "before epoch 143613") ||
			!strings.Contains(err.Error(), "must already hold an open update") ||
			!strings.Contains(err.Error(), "needs a new setup") || !strings.Contains(err.Error(), "-has-fork-update") {
			t.Fatalf("%s: warnings %q, err %v", name, warnings, err)
		}
		warnings, err = CheckLackingForks(old, lacks, now, true)
		if err != nil || len(warnings) != 1 || !strings.Contains(warnings[0], "gloas_fork_epoch 143616") || !strings.Contains(warnings[0], "-has-fork-update") {
			t.Fatalf("%s with hasUpdate: warnings %q, err %v", name, warnings, err)
		}
	}
	// Without the Gloas mark the text names the fork alone.
	plain := []LackingFork{{Fork: lacks[0].Fork}}
	if warnings, err := CheckLackingForks(old, plain, start.Add(-time.Second), false); err != nil || len(warnings) != 1 || strings.Contains(warnings[0], "gloas") {
		t.Fatalf("no Gloas mark: warnings %q, err %v", warnings, err)
	}
	// A slot time change moves the clock: 6 s slots from epoch 100000 on
	// reach the deadline epoch earlier.
	fast := *old
	fast.Locked.SlotTimeChanges = []setupwire.SlotTimeChange{{Epoch: 100000, SecondsPerSlot: 6}}
	early := time.Unix(int64(old.Chain.GenesisTime+(100000*12+(deadline-100000)*6)*old.Chain.SlotsPerEpoch), 0)
	if _, err := CheckLackingForks(&fast, lacks, early.Add(-time.Second), false); err != nil {
		t.Fatalf("slot time change, before the deadline epoch: %v", err)
	}
	if _, err := CheckLackingForks(&fast, lacks, early, false); err == nil {
		t.Fatal("slot time change, at the deadline epoch: passed")
	}
	// No forks lacked: nothing to say at any time.
	if warnings, err := CheckLackingForks(old, nil, start, false); err != nil || len(warnings) != 0 {
		t.Fatalf("no forks lacked: warnings %q, err %v", warnings, err)
	}
}
