package attest

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// The redirect check compares hosts by ASCII letters only: a host with a
// character outside ASCII is another host.
func TestHostPortASCII(t *testing.T) {
	c1, c2 := string(rune(0x0130)), string(rune(0x017F))
	for _, c := range []struct {
		a, b string
		same bool
	}{
		{"https://issuer.example/x", "https://ISSUER.Example/y", true},
		{"https://issuer.example/x", "https://" + c1 + "ssuer.example/y", false},
		{"https://issuer.example/x", "https://%C4%B0ssuer.example/y", false},
		{"https://issuer.example/x", "https://i" + c2 + "suer.example/y", false},
	} {
		a, err := url.Parse(c.a)
		if err != nil {
			t.Fatal(err)
		}
		b, err := url.Parse(c.b)
		if err != nil {
			t.Fatal(err)
		}
		if (hostPort(a) == hostPort(b)) != c.same {
			t.Errorf("%+q and %+q: same host %v, want %v", c.a, c.b, !c.same, c.same)
		}
	}
}

// A release policy member is matched by ASCII letters only: a name with a
// character outside ASCII is no member the parser knows. The escape is
// built from "\x5c", so the policy text is ASCII.
func TestReleasePolicyMemberNamesASCII(t *testing.T) {
	const c1 = "\x5c" + "u0130"
	good := `{"version":"1.0.0","anyOf":[{"authority":"x","allOf":[{"claim":"a","equals":"b"}]}]}`
	if _, err := ParseReleasePolicy([]byte(good)); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseReleasePolicy([]byte(`{"VERSION":"1.0.0","ANYOF":[{"authority":"x","ALLOF":[{"CLAIM":"a","EQUALS":"b"}]}]}`)); err != nil {
		t.Fatalf("member names in upper case: %v", err)
	}
	for _, p := range []string{
		`{"vers` + c1 + `on":"1.0.0","anyOf":[{"authority":"x","allOf":[{"claim":"a","equals":"b"}]}]}`,
		`{"version":"1.0.0","anyOf":[{"authority":"x","allOf":[{"cla` + c1 + `m":"a","equals":"b"}]}]}`,
		`{"version":"1.0.0","anyOf":[{"authority":"x","allOf":[{"cla` + string(rune(0x0130)) + `m":"a","equals":"b"}]}]}`,
	} {
		if _, err := ParseReleasePolicy([]byte(p)); err == nil {
			t.Errorf("accepted %+q", p)
		}
	}
}

// A jwks_uri is on the issuer's host when the hosts are equal with A to Z
// in any case, the default port named or not. A host with a character
// outside ASCII is not the issuer's host.
func TestCheckJWKSURIASCII(t *testing.T) {
	c2, c3 := string(rune(0x017F)), string(rune(0x212A))
	const issuer = "https://sharedweu.weu.attest.azure.net"
	for _, c := range []struct {
		issuer, uri string
		ok          bool
	}{
		{issuer, issuer + "/certs", true},
		{issuer, "https://SharedWEU.weu.Attest.Azure.NET/certs", true},
		{issuer, issuer + ":443/certs", true},
		{issuer, issuer + ":8443/certs", false},
		{issuer, "https://sharedweu.weu.atte" + c2 + "t.azure.net/certs", false},
		{issuer, "https://" + c2 + "haredweu.weu.attest.azure.net/certs", false},
		{issuer, "https://sharedweu.weu.atte%C5%BFt.azure.net/certs", false},
		{"https://kv.example", "https://" + c3 + "v.example/certs", false},
		{issuer, "https://user@sharedweu.weu.attest.azure.net/certs", false},
		{issuer, "http://sharedweu.weu.attest.azure.net/certs", false},
	} {
		if err := checkJWKSURI(c.issuer, c.uri); (err == nil) != c.ok {
			t.Errorf("issuer %+q, jwks_uri %+q: %v, want ok %v", c.issuer, c.uri, err, c.ok)
		}
	}
}

// A fetch from a host with a character outside ASCII is refused before
// any request.
func TestFetchRefusesNonASCIIHost(t *testing.T) {
	c2, c1 := string(rune(0x017F)), string(rune(0x0130))
	for _, u := range []string{
		"https://sharedweu.weu.atte" + c2 + "t.azure.net/certs",
		"https://sharedweu.weu.atte%C5%BFt.azure.net/certs",
		"https://www.googleap" + c1 + "s.com/x",
	} {
		c := &http.Client{}
		if err := pinIssuerRoots(c, u); err == nil || !strings.Contains(err.Error(), "outside ASCII") {
			t.Errorf("pinIssuerRoots(%+q): %v, want an error with \"outside ASCII\"", u, err)
		}
		dialed := false
		client := &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
			dialed = true
			return nil, errors.New("no network in this test")
		}}}
		if _, err := httpGet(context.Background(), client, u); err == nil || !strings.Contains(err.Error(), "outside ASCII") {
			t.Errorf("httpGet(%+q): %v, want an error with \"outside ASCII\"", u, err)
		}
		if dialed {
			t.Errorf("httpGet(%+q) dialed", u)
		}
	}
	// The pin itself goes by ASCII letters: a cloud host in any case of A
	// to Z gets its roots.
	if issuerRoots("SharedWEU.WEU.Attest.Azure.NET") == nil || issuerRoots("WWW.GoogleAPIs.com") == nil {
		t.Error("a cloud issuer host in upper case got no roots")
	}
}

// Two release policy members that differ only in the case of A to Z are
// one member twice, and refused.
func TestReleasePolicyDuplicateMembersFold(t *testing.T) {
	const cond = `{"claim":"a","equals":"b"}`
	for _, p := range []string{
		`{"version":"1.0.0","anyOf":[{"authority":"x","allOf":[` + cond + `]}],"ANYOF":[{"authority":"y","allOf":[` + cond + `]}]}`,
		`{"version":"1.0.0","Version":"1.0.0","anyOf":[{"authority":"x","allOf":[` + cond + `]}]}`,
		`{"version":"1.0.0","anyOf":[{"authority":"x","allOf":[` + cond + `],"ALLOF":[` + cond + `]}]}`,
		`{"version":"1.0.0","anyOf":[{"authority":"x","Authority":"y","allOf":[` + cond + `]}]}`,
		`{"version":"1.0.0","anyOf":[{"authority":"x","allOf":[{"allOf":[` + cond + `],"AllOf":[` + cond + `]}]}]}`,
	} {
		if _, err := ParseReleasePolicy([]byte(p)); err == nil {
			t.Errorf("accepted %s", p)
		}
	}
}
