package setup

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
	if err != nil || len(lacks) != 1 || lacks[0].Epoch != 143616 || lacks[0].Version != [4]byte{0x80, 0, 0x09, 0x10} {
		t.Fatalf("setup before Gloas: lacks %v, err %v", lacks, err)
	}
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
