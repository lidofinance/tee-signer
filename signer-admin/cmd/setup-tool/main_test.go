package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lidofinance/tee-signer/governance/setuptext"
	"github.com/lidofinance/tee-signer/governance/setupwire"
	"github.com/lidofinance/tee-signer/platform/setup"
)

// gcpSample is setupwire's GCP sample setup, a test file of this repo.
const gcpSample = "../../../governance/setuptext/testdata/setup-gcp.conf"

// ownImages are allowed_image_measurements lines, one per platform with an
// image kind.
var ownImages = map[string]string{
	"nitro": "allowed_image_measurements = nitro 0x" + strings.Repeat("11", 48) + " 0x" + strings.Repeat("11", 48) + " 0x" + strings.Repeat("11", 48),
	"azure": "allowed_image_measurements = azure 0x" + strings.Repeat("aa", 32),
	"gcp":   gcpImage,
}

const gcpImage = "allowed_image_measurements = gcp 0x9999999999999999999999999999999999999999999999999999999999999999"

// withoutImage is the sample setup of platform p with no
// allowed_image_measurements line of kind p.
func withoutImage(t *testing.T, sample, p string) string {
	t.Helper()
	text, err := os.ReadFile("../../../governance/setuptext/testdata/" + sample)
	if err != nil {
		t.Fatal(err)
	}
	var keep []string
	for _, l := range strings.Split(string(text), "\n") {
		if !strings.HasPrefix(l, "allowed_image_measurements = "+p+" ") {
			keep = append(keep, l)
		}
	}
	return strings.Join(keep, "\n")
}

// encode and check refuse a setup whose allowed_image_measurements lists
// no image of its own platform, whose runner would refuse every import;
// with that image listed, both pass. A dev setup has no image kind and
// passes either way.
func TestOwnImageListed(t *testing.T) {
	for _, c := range []struct{ p, sample string }{
		{"nitro", "setup-nitro.conf"}, {"azure", "setup-azure.conf"}, {"gcp", "setup-gcp.conf"}, {"dev", "setup-dev-threshold.conf"},
	} {
		t.Run(c.p, func(t *testing.T) {
			dir := t.TempDir()
			bare := withoutImage(t, c.sample, c.p)
			human := filepath.Join(dir, "bare.conf")
			if err := os.WriteFile(human, []byte(bare), 0o600); err != nil {
				t.Fatal(err)
			}
			// The binary setup as an older tool wrote it, without the check.
			s, err := setuptext.ParseSetup(human, []byte(bare))
			if err != nil {
				t.Fatal(err)
			}
			raw, err := s.Encode()
			if err != nil {
				t.Fatal(err)
			}
			old := filepath.Join(dir, "old.setup")
			if err := os.WriteFile(old, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			out := filepath.Join(dir, "bare.setup")
			encErr := encode(human, out, false)
			checkErr := check([]string{"-platform", c.p, old})
			if c.p == "dev" {
				if encErr != nil || checkErr != nil {
					t.Fatalf("dev setup: encode %v, check %v, want both to pass", encErr, checkErr)
				}
				return
			}
			for name, err := range map[string]error{"encode": encErr, "check": checkErr} {
				if err == nil || !strings.Contains(err.Error(), "allowed_image_measurements lists no "+c.p+" image") {
					t.Fatalf("%s: %v, want the refusal naming the missing %s image", name, err, c.p)
				}
			}
			if _, err := os.Stat(out); !os.IsNotExist(err) {
				t.Fatalf("encode wrote the refused setup (stat: %v)", err)
			}

			listed := filepath.Join(dir, "listed.conf")
			if err := os.WriteFile(listed, []byte(bare+"\n"+ownImages[c.p]+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			out = filepath.Join(dir, "listed.setup")
			if err := encode(listed, out, false); err != nil {
				t.Fatalf("encode with a %s image: %v", c.p, err)
			}
			if err := check([]string{"-platform", c.p, out}); err != nil {
				t.Fatalf("check with a %s image: %v", c.p, err)
			}
		})
	}
}

// setLines replaces the value of each key in a human setup text, and fails
// the test on a key the text does not have.
func setLines(t *testing.T, text string, values map[string]string) string {
	t.Helper()
	seen := map[string]bool{}
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		k, _, ok := strings.Cut(l, "=")
		k = strings.TrimSpace(k)
		if v, found := values[k]; ok && found {
			lines[i] = k + " = " + v
			seen[k] = true
		}
	}
	for k := range values {
		if !seen[k] {
			t.Fatalf("the setup text has no %s line", k)
		}
	}
	return strings.Join(lines, "\n")
}

// mainnetChain gives a human setup text mainnet's exact chain values, which
// the mainnet build takes, a change_delay_seconds at the prod floor and
// the prod floor's 7 lock days.
func mainnetChain(t *testing.T, text string) string {
	t.Helper()
	return setLines(t, text, map[string]string{
		"genesis_fork_version": "0x00000000", "genesis_validators_root": "0x4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95",
		"genesis_time": fmt.Sprint(setupwire.MainnetGenesisTime), "seconds_per_slot": fmt.Sprint(setupwire.MainnetSecondsPerSlot),
		"slots_per_epoch": fmt.Sprint(setupwire.MainnetSlotsPerEpoch), "preset": "mainnet",
		"change_delay_seconds": fmt.Sprint(setupwire.DefaultTimeLock), "slashing_log_min_lock_days": fmt.Sprint(setupwire.MinLockDaysProd),
	})
}

// encode refuses a setup whose genesis fork version and genesis validators
// root belong to different chains, which every runner refuses at start,
// and writes nothing; with mainnet's exact values it writes the setup.
func TestEncodeRefusesMixedChain(t *testing.T) {
	text, err := os.ReadFile(gcpSample)
	if err != nil {
		t.Fatal(err)
	}
	// A GCP runner checks itself against a gcp image (setupwire.CheckOwnImageListed).
	mainnet := mainnetChain(t, string(text)) + gcpImage + "\n"
	dir := t.TempDir()
	write := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for name, values := range map[string]map[string]string{
		"mainnet fork version, the sample's root": {"genesis_validators_root": "0x4b36000000000000000000000000000000000000000000000000000000000000"},
		"hoodi fork version, mainnet root":        {"genesis_fork_version": "0x10000910"},
	} {
		out := filepath.Join(dir, "mixed.setup")
		err := encode(write("mixed.conf", setLines(t, mainnet, values)), out, false)
		if err == nil || !strings.Contains(err.Error(), "different chains") || !strings.Contains(err.Error(), "no runner starts") {
			t.Fatalf("%s: encode: %v, want the refusal naming the two chains", name, err)
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Fatalf("%s: encode wrote the refused setup (stat: %v)", name, err)
		}
	}
	if err := encode(write("mainnet.conf", mainnet), filepath.Join(dir, "mainnet.setup"), false); err != nil {
		t.Fatalf("encode with mainnet's exact values: %v", err)
	}
}

// encode refuses a mainnet GCP setup that accepts a key held alone without
// sealing_key_release.no_lock_accepted, as signer-admin setup does, and
// writes nothing; with both acceptances it writes the setup.
func TestEncodeMainnetGCPSingleNeedsNoLockAccepted(t *testing.T) {
	text, err := os.ReadFile(gcpSample)
	if err != nil {
		t.Fatal(err)
	}
	// Mainnet's exact values, which the mainnet build takes, and a
	// change_delay_seconds at the prod chain's floor.
	mainnet := mainnetChain(t, string(text))
	// A 1-of-1 GCP signer holds a whole key: signing_mode = single.
	singleMode := strings.Replace(mainnet, "\nsigning_mode = threshold\n", "\nsigning_mode = single\n", 1)
	if singleMode == mainnet {
		t.Fatal("the sample changed its signing_mode line")
	}
	// A GCP runner checks itself against a gcp image (setupwire.CheckOwnImageListed).
	mainnet = singleMode + gcpImage + "\n"
	dir := t.TempDir()
	write := func(name, extra string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(mainnet+extra), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	single := write("single.conf", "sealing_key_release.unsafe_single_key_accepted = true\n")
	out := filepath.Join(dir, "single.setup")
	err = encode(single, out, false)
	if err == nil || !strings.Contains(err.Error(), "on a prod chain") || !strings.Contains(err.Error(), "sealing_key_release.no_lock_accepted = true") {
		t.Fatalf("encode: %v, want the mainnet refusal naming no_lock_accepted", err)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("encode wrote the refused setup (stat: %v)", err)
	}

	both := write("both.conf", "sealing_key_release.unsafe_single_key_accepted = true\nsealing_key_release.no_lock_accepted = true\n")
	out = filepath.Join(dir, "both.setup")
	if err := encode(both, out, false); err != nil {
		t.Fatalf("encode with both acceptances: %v", err)
	}
	s, err := read(out)
	if err != nil {
		t.Fatal(err)
	}
	if k := s.Platform.SealingKeyRelease; !k.UnsafeSingleKeyAccepted || !k.NoLockAccepted {
		t.Fatalf("the setup carries unsafe_single_key_accepted %v, no_lock_accepted %v, want both", k.UnsafeSingleKeyAccepted, k.NoLockAccepted)
	}
	if !s.Chain.Prod() {
		t.Fatal("the setup is not on mainnet")
	}
}

// encode refuses a new prod-chain setup whose change_delay_seconds is
// below the floor, the build's default time lock, and writes nothing; at
// the floor it writes the setup. check takes a stored setup with 0 on a
// prod chain, as a tool before the floor wrote it: a runner pinned to it
// must keep starting.
func TestEncodeProdChainChangeDelayFloor(t *testing.T) {
	text, err := os.ReadFile(gcpSample)
	if err != nil {
		t.Fatal(err)
	}
	// A GCP runner checks itself against a gcp image (setupwire.CheckOwnImageListed).
	floor := mainnetChain(t, string(text)) + gcpImage + "\n"
	zero := setLines(t, floor, map[string]string{"change_delay_seconds": "0"})
	dir := t.TempDir()
	write := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	out := filepath.Join(dir, "zero.setup")
	err = encode(write("zero.conf", zero), out, false)
	if err == nil || !strings.Contains(err.Error(), "change_delay_seconds 0 on a prod chain") || !strings.Contains(err.Error(), fmt.Sprintf("at least %d", setupwire.DefaultTimeLock)) {
		t.Fatalf("encode: %v, want the refusal naming the floor", err)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("encode wrote the refused setup (stat: %v)", err)
	}
	if err := encode(write("floor.conf", floor), filepath.Join(dir, "floor.setup"), false); err != nil {
		t.Fatalf("encode at the floor: %v", err)
	}

	// The binary setup with 0 as an older tool wrote it.
	s, err := setuptext.ParseSetup("zero.conf", []byte(zero))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := s.Encode()
	if err != nil {
		t.Fatalf("a stored setup with change_delay_seconds 0 does not encode: %v", err)
	}
	old := filepath.Join(dir, "old.setup")
	if err := os.WriteFile(old, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := check([]string{"-platform", "gcp", old}); err != nil {
		t.Fatalf("check of a stored setup with change_delay_seconds 0: %v", err)
	}
}

// encode refuses a new prod-chain setup whose slashing_log_min_lock_days
// is below 7 and writes nothing; with 7 it writes the setup, and a
// non-prod setup takes 1. check takes a stored mainnet setup with 1 day,
// as a tool before the floor wrote it, and only warns: the deploy scripts
// check the setup of a running signer at every deploy.
func TestEncodeProdChainMinLockDays(t *testing.T) {
	text, err := os.ReadFile(gcpSample)
	if err != nil {
		t.Fatal(err)
	}
	mainnet := mainnetChain(t, string(text)) + gcpImage + "\n"
	dir := t.TempDir()
	write := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, days := range []int{1, 6} {
		out := filepath.Join(dir, fmt.Sprintf("d%d.setup", days))
		err := encode(write("short.conf", setLines(t, mainnet, map[string]string{"slashing_log_min_lock_days": fmt.Sprint(days)})), out, false)
		if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("slashing_log_min_lock_days %d on a prod chain", days)) || !strings.Contains(err.Error(), "at least 7") {
			t.Fatalf("encode with %d days: %v, want the refusal naming the floor", days, err)
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Fatalf("encode wrote the refused setup (stat: %v)", err)
		}
	}
	seven := setLines(t, mainnet, map[string]string{"slashing_log_min_lock_days": "7"})
	if err := encode(write("seven.conf", seven), filepath.Join(dir, "seven.setup"), false); err != nil {
		t.Fatalf("encode with 7 days: %v", err)
	}
	nonProd := string(text) + gcpImage + "\n"
	if err := encode(write("ci.conf", setLines(t, nonProd, map[string]string{"slashing_log_min_lock_days": "1"})), filepath.Join(dir, "ci.setup"), false); err != nil {
		t.Fatalf("encode of a non-prod setup with 1 day: %v", err)
	}

	s, err := setuptext.ParseSetup("seven.conf", []byte(seven))
	if err != nil {
		t.Fatal(err)
	}
	s.SlashingLogMinLockDays = 1
	raw, err := s.Encode()
	if err != nil {
		t.Fatalf("a stored mainnet setup with 1 day does not encode: %v", err)
	}
	old := filepath.Join(dir, "old.setup")
	if err := os.WriteFile(old, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := check([]string{"-platform", "gcp", old}); err != nil {
		t.Fatalf("check of a stored mainnet setup with 1 day: %v", err)
	}
}

// check -chain of a Hoodi setup made before hoodi.json got the Gloas fork
// (deadline epoch 143616 - 2 - 1 = 143613). Before that epoch it passes
// with a WARNING on stderr that names the fork, gloas_fork_epoch and the
// deadline epoch; the deploy scripts read stdout for setup_sha256. From
// that epoch on it is refused, and passes with -has-fork-update.
func TestCheckChainLackingFork(t *testing.T) {
	checkChainLackingFork(t, "../../../governance/chains/hoodi.json", 143616, "0x80000910")
}

// The same for a mainnet setup made before mainnet.json got the Gloas fork
// (deadline epoch 505600 - 2 - 1 = 505597).
func TestCheckChainLackingForkMainnet(t *testing.T) {
	checkChainLackingFork(t, "../../../governance/chains/mainnet.json", 505600, "0x07000000")
}

// checkChainLackingFork checks a setup built from chainJSON without its
// last fork, Gloas at epoch fork with this version, against chainJSON at
// the epochs around the deadline fork - 3.
func checkChainLackingFork(t *testing.T, chainJSON string, fork uint64, version string) {
	t.Helper()
	raw, err := os.ReadFile(chainJSON)
	if err != nil {
		t.Fatal(err)
	}
	c, err := setup.ParseChainFile(raw)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(c.Forks); n != 7 || c.Forks[6].Epoch != fork || c.GloasForkEpoch == nil || *c.GloasForkEpoch != fork {
		t.Fatalf("%s: %d forks, gloas_fork_epoch %v, want Gloas as the seventh fork at epoch %d", chainJSON, n, c.GloasForkEpoch, fork)
	}
	deadline := fork - 3
	lacks := fmt.Sprintf("lacks fork %d %s and gloas_fork_epoch %d", fork, version, fork)
	c.Forks, c.GloasForkEpoch = c.Forks[:6], nil
	lines, err := setup.ChainLines(c)
	if err != nil {
		t.Fatal(err)
	}
	// The human setup: the Nitro sample with the chain lines of the older
	// chain file in place of its own.
	keys := map[string]bool{"gloas_fork_epoch": true}
	for _, l := range strings.Split(lines, "\n") {
		if k, _, ok := strings.Cut(l, " = "); ok {
			keys[k] = true
		}
	}
	sample, err := os.ReadFile("../../../governance/setuptext/testdata/setup-nitro.conf")
	if err != nil {
		t.Fatal(err)
	}
	var human strings.Builder
	for _, l := range strings.Split(string(sample), "\n") {
		if k, _, ok := strings.Cut(l, " = "); ok && keys[k] {
			continue
		}
		human.WriteString(l + "\n")
	}
	human.WriteString(lines)
	dir := t.TempDir()
	conf, bin := filepath.Join(dir, "old.conf"), filepath.Join(dir, "old.setup")
	if err := os.WriteFile(conf, []byte(human.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := encode(conf, bin, false); err != nil {
		t.Fatal(err)
	}

	// checkAt runs check with the clock at the first second of epoch, plus
	// d, and returns what it wrote to stderr.
	checkAt := func(epoch uint64, d time.Duration, args ...string) (string, error) {
		t.Helper()
		at := time.Unix(int64(c.GenesisTime+epoch*c.SlotsPerEpoch*c.SecondsPerSlot), 0).Add(d)
		now = func() time.Time { return at }
		f, err := os.Create(filepath.Join(dir, "stderr"))
		if err != nil {
			t.Fatal(err)
		}
		stderr := os.Stderr
		os.Stderr = f
		defer func() { os.Stderr, now = stderr, time.Now }()
		err = check(append(args, "-platform", "nitro", "-chain", chainJSON, bin))
		f.Close()
		out, rerr := os.ReadFile(f.Name())
		if rerr != nil {
			t.Fatal(rerr)
		}
		return string(out), err
	}

	stderr, err := checkAt(deadline, -time.Second)
	if err != nil {
		t.Fatalf("before the deadline epoch: %v", err)
	}
	if !strings.Contains(stderr, "WARNING") || !strings.Contains(stderr, lacks) ||
		!strings.Contains(stderr, fmt.Sprintf("before epoch %d (now epoch %d)", deadline, deadline-1)) {
		t.Fatalf("before the deadline epoch: stderr %q", stderr)
	}
	for name, epoch := range map[string]uint64{"at the deadline epoch": deadline, "after the fork": fork + 6384} {
		_, err := checkAt(epoch, 0)
		if err == nil || !strings.Contains(err.Error(), lacks) ||
			!strings.Contains(err.Error(), "needs a new setup") || !strings.Contains(err.Error(), "-has-fork-update") {
			t.Fatalf("%s: %v, want the refusal", name, err)
		}
		stderr, err := checkAt(epoch, 0, "-has-fork-update")
		if err != nil || !strings.Contains(stderr, "WARNING") || !strings.Contains(stderr, fmt.Sprintf("gloas_fork_epoch %d", fork)) {
			t.Fatalf("%s with -has-fork-update: %v, stderr %q", name, err, stderr)
		}
	}
}

// stderrOf runs f with the clock at and returns what it wrote to stderr.
func stderrOf(t *testing.T, at time.Time, f func() error) (string, error) {
	t.Helper()
	file, err := os.Create(filepath.Join(t.TempDir(), "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	stderr := os.Stderr
	os.Stderr, now = file, func() time.Time { return at }
	defer func() { os.Stderr, now = stderr, time.Now }()
	err = f()
	file.Close()
	out, rerr := os.ReadFile(file.Name())
	if rerr != nil {
		t.Fatal(rerr)
	}
	return string(out), err
}

// encode prints the dates of each pinned client root and warns when the
// roots cover less than 730 days; check warns below 180 days. The sample's
// only root expires on 2033-05-18. Neither refuses the setup.
func TestClientRootExpiry(t *testing.T) {
	dir := t.TempDir()
	const sample = "../../../governance/setuptext/testdata/setup-dev-threshold.conf"
	expiry := time.Date(2033, 5, 18, 3, 33, 20, 0, time.UTC)
	const day = 24 * time.Hour
	for i, tc := range []struct {
		left             time.Duration
		encWarn, chkWarn bool
	}{
		{800 * day, false, false}, {700 * day, true, false}, {170 * day, true, true}, {-day, true, true},
	} {
		bin := filepath.Join(dir, fmt.Sprint(i, ".setup"))
		enc, err := stderrOf(t, expiry.Add(-tc.left), func() error { return encode(sample, bin, false) })
		if err != nil {
			t.Fatalf("%v left: encode: %v", tc.left, err)
		}
		if !strings.Contains(enc, `client_ca "CN=signer test client CA" sha256 `) || !strings.Contains(enc, "not_after 2033-05-18T03:33:20Z") {
			t.Fatalf("%v left: encode does not print the root's expiry: %q", tc.left, enc)
		}
		chk, err := stderrOf(t, expiry.Add(-tc.left), func() error { return check([]string{bin}) })
		if err != nil {
			t.Fatalf("%v left: check: %v", tc.left, err)
		}
		for name, c := range map[string]struct {
			out  string
			warn bool
			days string
		}{"encode": {enc, tc.encWarn, "less than the 730 days"}, "check": {chk, tc.chkWarn, "less than the 180 days"}} {
			want := "WARNING: the last allowed_client_ca root expires on 2033-05-18"
			if tc.left < 0 {
				want, c.days = "WARNING: every allowed_client_ca root has expired, the last on 2033-05-18", ""
			}
			if got := strings.Contains(c.out, want) && strings.Contains(c.out, c.days); got != c.warn || !c.warn && strings.Contains(c.out, "allowed_client_ca root") {
				t.Fatalf("%v left: %s warns: %t, want %t: %q", tc.left, name, got, c.warn, c.out)
			}
		}
	}
}
