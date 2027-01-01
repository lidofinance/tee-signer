package ntscatalog

import (
	"strings"
	"testing"
)

// Each coarse host names who runs it: the cloud of an image does not count
// its own hosts as independent coarse sources (tee-signer, the coarse
// window). The cloud hosts belong to their cloud, www.cloudflare.com to
// Cloudflare, and an entry without an owner is refused.
func TestCoarseOwners(t *testing.T) {
	want := map[string]string{"aws-kms": "aws", "aws-sts": "aws", "gcp-kms": "google", "gcp-sts": "google",
		"azure-login": "azure", "azure-management": "azure", "cloudflare-www": "cloudflare"}
	for _, e := range Builtin.Coarse {
		if w, ok := want[e.ID]; !ok || e.Owner != w {
			t.Errorf("coarse %s: owner %q, want %q", e.ID, e.Owner, w)
		}
	}
	c := Catalog{NTS: Builtin.NTS, Coarse: []Coarse{{ID: "x", URL: "https://x.example/", CloudRoots: "aws"}}}
	if err := c.Check(); err == nil || !strings.Contains(err.Error(), "owner") {
		t.Fatalf("a coarse entry without an owner: %v", err)
	}
}
