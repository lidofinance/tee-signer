package proofdoc

import (
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

// testdata/release-v0.1.0.md is the body of the v0.1.0 release on GitHub.
func TestParsePublishedReleaseNotes(t *testing.T) {
	b, err := os.ReadFile("testdata/release-v0.1.0.md")
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParsePublished(string(b), "mainnet", "v0.1.0")
	if err != nil {
		t.Fatal(err)
	}
	want := []struct{ label, platform, prefix string }{
		{"v0.1.0 mainnet, prod images", Nitro, "9fa44a567c194b28"},
		{"v0.1.0 mainnet, prod images", Azure, "82e1d062c06fb52c"},
		{"v0.1.0 mainnet, prod images", GCP, "bf92b785408f5fd8"},
		{"v0.1.0 mainnet, prod, dvt images", Nitro, "47e967606f75838a"},
		{"v0.1.0 mainnet, prod, dvt images", Azure, "70bd39d6b2b55286"},
		{"v0.1.0 mainnet, prod, dvt images", GCP, "c8edebd01bb00b94"},
	}
	if len(got) != len(want) {
		t.Fatalf("%d images, want %d: %+v", len(got), len(want), got)
	}
	for i, w := range want {
		g := got[i]
		if g.Label != w.label || g.Platform != w.platform || !strings.HasPrefix(hex.EncodeToString(g.Measurement), w.prefix) {
			t.Errorf("image %d: %s %s %x, want %+v", i, g.Label, g.Platform, g.Measurement[:8], w)
		}
	}
	if n := len(got[0].Measurement); n != 144 {
		t.Errorf("nitro measurement of %d bytes, want PCR0, PCR1 and PCR2 (144)", n)
	}
	// PCR2 of the mainnet prod image, the last 48 bytes.
	if s := hex.EncodeToString(got[0].Measurement[96:]); !strings.HasPrefix(s, "3221ddb0325210a2") {
		t.Errorf("PCR2 %s", s)
	}

	hoodi, err := ParsePublished(string(b), "hoodi", "v0.1.0")
	if err != nil || len(hoodi) != 12 {
		t.Fatalf("hoodi: %d images, err %v", len(hoodi), err)
	}
	if _, err := ParsePublished(string(b), "devnet", "v0.1.0"); err == nil {
		t.Fatal("a chain without a section gave a list")
	}
}

// A measurements file has the same form: a heading that names the chain,
// then the lines.
func TestParsePublishedFile(t *testing.T) {
	az, gcp := "allowed_image_measurements = azure 0x"+strings.Repeat("ab", 32), "allowed_image_measurements = gcp 0x"+strings.Repeat("cd", 32)
	text := "# our list\n\n## mainnet, prod images\n" + az + "\n\n" + gcp + "\n"
	got, err := ParsePublished(text, "mainnet", "file")
	if err != nil || len(got) != 2 || got[0].Platform != Azure || got[1].Platform != GCP || got[0].Label != "file mainnet, prod images" {
		t.Fatalf("%+v, err %v", got, err)
	}
	for _, bad := range []string{
		"## mainnet, prod images\nallowed_image_measurements = azure 0x1234\n",
		"## mainnet, prod images\nallowed_image_measurements = nitro 0x" + strings.Repeat("ab", 48) + "\n",
		"## mainnet, prod images\nallowed_image_measurements = sgx 0x" + strings.Repeat("ab", 32) + "\n",
		"## mainnet, prod images\nallowed_image_measurements = azure " + strings.Repeat("zz", 32) + "\n",
		"## hoodi, prod images\nallowed_image_measurements = azure 0x1234\n", // a bad line stops the read in any section
		"nothing here\n",
	} {
		if _, err := ParsePublished(bad, "mainnet", "file"); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// Only the sections of the chain count, by their exact headings.
func TestParsePublishedSections(t *testing.T) {
	line := func(b string) string { return "allowed_image_measurements = azure 0x" + strings.Repeat(b, 32) + "\n" }
	count := func(text, chain string) int {
		t.Helper()
		got, err := ParsePublished(text, chain, "f")
		if err != nil {
			return 0
		}
		return len(got)
	}
	for what, c := range map[string]struct {
		text string
		want int
	}{
		"a line before the first heading":      {line("01"), 0},
		"a line before, one in the section":    {line("01") + "### mainnet, prod images\n" + line("02"), 1},
		"a heading that only starts alike":     {"### mainnet, prod images of an operator\n" + line("01"), 0},
		"another kind of mainnet section":      {"### mainnet, test images\n" + line("01"), 0},
		"the chain's name as a prefix":         {"### mainnet2, prod images\n" + line("01"), 0},
		"case and spaces matter less":          {"###   Mainnet, prod images  \n" + line("01"), 1},
		"a deeper heading ends the section":    {"## mainnet, prod images\n" + line("01") + "#### notes\n" + line("02"), 1},
		"a top heading ends the section":       {"## mainnet, prod images\n" + line("01") + "# other\n" + line("02"), 1},
		"another chain's section ends it":      {"## mainnet, prod images\n" + line("01") + "## hoodi, prod images\n" + line("02"), 1},
		"a comment in a code block does not":   {"## mainnet, prod images\n```\n# prod\n" + line("01") + "# more\n" + line("02") + "```\n", 2},
		"the dvt section":                      {"## mainnet, prod, dvt images\n" + line("01"), 1},
		"a hash without a space is no heading": {"## mainnet, prod images\n#note\n" + line("01"), 1},
	} {
		if got := count(c.text, "mainnet"); got != c.want {
			t.Errorf("%s: %d images, want %d", what, got, c.want)
		}
	}
	// A test chain has test images too; mainnet never.
	text := "## hoodi, test images\n" + line("01") + "## hoodi, dvt images\n" + line("02") + "## hoodi, prod images\n" + line("03")
	if got := count(text, "hoodi"); got != 3 {
		t.Errorf("hoodi: %d images, want 3", got)
	}
	if got := count(strings.ReplaceAll(text, "hoodi", "mainnet"), "mainnet"); got != 1 {
		t.Errorf("mainnet with test and dvt-only sections: %d images, want 1", got)
	}
}
