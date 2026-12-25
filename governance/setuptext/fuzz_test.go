package setuptext

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/lidofinance/tee-signer/devkit/fuzzcheck"
	"github.com/lidofinance/tee-signer/governance/setupwire"
)

// Seeds come from the golden vectors. Every target checks that a value
// survives the human form and that nothing panics.

func addSeeds(f *testing.F, dir, pattern string) {
	paths, _ := filepath.Glob(filepath.Join(dir, pattern))
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
}

// lowLockDaysSeed is a golden setup with the genesis values of no known
// chain, which counts as a prod chain, and slashing_log_min_lock_days
// below the least a new prod setup takes: the decoder reads it, ParseSetup
// refuses it.
func lowLockDaysSeed(f *testing.F) []byte {
	paths, _ := filepath.Glob(filepath.Join(wireTestdata, "setup-*.bin"))
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			f.Fatal(err)
		}
		s, err := setupwire.DecodeSetup(b)
		if err != nil {
			f.Fatal(err)
		}
		s.Chain.GenesisForkVersion[3] ^= 0xff
		s.SlashingLogMinLockDays = 1
		if raw, err := s.Encode(); err == nil && s.CheckMinLockDays() != nil {
			return raw
		}
	}
	f.Fatal("no golden setup encodes with low lock days on a prod chain")
	return nil
}

func FuzzFormatSetup(f *testing.F) {
	addSeeds(f, wireTestdata, "setup-*.bin")
	f.Add(lowLockDaysSeed(f))
	f.Fuzz(func(t *testing.T, b []byte) {
		fuzzcheck.Watch(t)
		s, err := setupwire.DecodeSetup(b)
		if err != nil {
			return
		}
		text, err := FormatSetup(s)
		if err != nil {
			t.Fatal(err)
		}
		p, err := ParseSetup("fuzz", text)
		// ParseSetup reads a file to make a setup, so it also applies the
		// lock days rule of a new setup, which the decoder of a stored
		// setup does not: such a setup gets exactly that refusal.
		if rule := s.CheckMinLockDays(); rule != nil {
			if err == nil || err.Error() != "fuzz: "+rule.Error() {
				t.Fatalf("a setup the lock days rule refuses (%v) reads back with: %v\n%s", rule, err, text)
			}
			return
		}
		if err != nil || !reflect.DeepEqual(p, s) {
			t.Fatalf("human form does not read back: %v\n%s", err, text)
		}
	})
}

func FuzzFormatUpdateBody(f *testing.F) {
	paths, _ := filepath.Glob(filepath.Join(wireTestdata, "update-*.bin"))
	for _, p := range paths {
		b, _ := os.ReadFile(p)
		if u, err := setupwire.DecodeUpdate(b); err == nil {
			f.Add(must(u.Body.Encode()))
		}
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		fuzzcheck.Watch(t)
		u, err := setupwire.DecodeUpdateBody(b)
		if err != nil {
			return
		}
		p, err := ParseUpdateBody("fuzz", must(FormatUpdateBody(u)))
		if err != nil || !reflect.DeepEqual(p, u) {
			t.Fatalf("human form does not read back: %v", err)
		}
	})
}

func FuzzFormatUpdate(f *testing.F) {
	addSeeds(f, wireTestdata, "update-*.bin")
	f.Fuzz(func(t *testing.T, b []byte) {
		fuzzcheck.Watch(t)
		u, err := setupwire.DecodeUpdate(b)
		if err != nil {
			return
		}
		p, err := ParseUpdate("fuzz", must(FormatUpdate(u)))
		if err != nil || !reflect.DeepEqual(p, u) {
			t.Fatalf("human form does not read back: %v", err)
		}
	})
}

func FuzzParseSetup(f *testing.F) {
	addSeeds(f, "testdata", "setup-*.conf")
	f.Fuzz(func(t *testing.T, text []byte) {
		fuzzcheck.Watch(t)
		s, err := ParseSetup("fuzz", text)
		if err != nil || !s.Salted() {
			return
		}
		b, err := s.Encode()
		if err != nil {
			t.Fatalf("parsed setup does not encode: %v", err)
		}
		d, err := setupwire.DecodeSetup(b)
		if err != nil || !reflect.DeepEqual(d, s) {
			t.Fatalf("parsed setup does not decode back: %v", err)
		}
		again, err := ParseSetup("fuzz", must(FormatSetup(s)))
		if err != nil || !reflect.DeepEqual(again, s) {
			t.Fatalf("canonical form does not read back: %v", err)
		}
	})
}

func FuzzParseUpdate(f *testing.F) {
	addSeeds(f, "testdata", "update-*.conf")
	f.Fuzz(func(t *testing.T, text []byte) {
		fuzzcheck.Watch(t)
		u, err := ParseUpdate("fuzz", text)
		if err != nil {
			return
		}
		b, err := u.Encode()
		if err != nil {
			t.Fatalf("parsed update does not encode: %v", err)
		}
		d, err := setupwire.DecodeUpdate(b)
		if err != nil || !reflect.DeepEqual(d, u) {
			t.Fatalf("parsed update does not decode back: %v", err)
		}
	})
}
