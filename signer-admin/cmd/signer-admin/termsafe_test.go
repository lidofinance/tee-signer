package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/lidofinance/tee-signer/attestation-verify/proofdoc"
	cloud "github.com/lidofinance/tee-signer/signer-protocol"
)

// hostileText holds what a terminal acts on: an escape sequence, a
// carriage return, a line break, a C1 control, a direction override, a
// line separator, a NUL, a DEL and a byte that is not UTF-8.
const hostileText = "a\x1b[2Jb\rc\nd\u009be\u202ef\u2028g\x00h\x7fi\xffj"

// wantPlain fails if text holds anything but printable runes, spaces and,
// when lines is set, line feeds.
func wantPlain(t *testing.T, text string, lines bool) {
	t.Helper()
	if !utf8.ValidString(text) {
		t.Errorf("not UTF-8: %q", text)
	}
	for _, r := range text {
		if r == '\n' && lines {
			continue
		}
		if !unicode.IsPrint(r) {
			t.Fatalf("rune %U in the output: %q", r, text)
		}
	}
}

func TestPlainText(t *testing.T) {
	for in, want := range map[string]string{
		"signer 1 (aws-nitro): OK":  "signer 1 (aws-nitro): OK",
		`C:\keys\a.json "quoted" é`: `C:\keys\a.json "quoted" é`,
		"a\nb\tc\rd":                `a\nb\tc\rd`,
		"\x1b[8m\x00\x7f":           `\u001b[8m\u0000\u007f`,
		"\u009b\u202e\u2028\u00a0":  `\u009b\u202e\u2028\u00a0`,
		"\xff\xc0":                  `\xff\xc0`,
		"\U000e0001":                `\udb40\udc01`,
	} {
		if got := plainText(in, false); got != want {
			t.Errorf("plainText(%q) = %q, want %q", in, got, want)
		}
	}
	if got := plainText("a\nb\tc\x1b", true); got != "a\nb\tc\\u001b" {
		t.Errorf("with line breaks kept: %q", got)
	}
	wantPlain(t, plainText(hostileText, false), false)
}

// fprintf is how every command prints: text from a file or a signer
// reaches the terminal without control characters.
func TestFprintfPrintsNoControlCharacters(t *testing.T) {
	var b bytes.Buffer
	fprintf(&b, "%s failed: %v\nnext line\n", hostileText, errors.New(hostileText))
	wantPlain(t, b.String(), true)
	if !strings.HasSuffix(b.String(), "\nnext line\n") {
		t.Errorf("the format's own line breaks are gone: %q", b.String())
	}
	b.Reset()
	printError(&b, errors.New("no such file: "+hostileText))
	wantPlain(t, b.String(), true)
	if !strings.HasPrefix(b.String(), "signer-admin: no such file: a") {
		t.Errorf("%q", b.String())
	}
}

// hostileReport is a report with hostileText in every string a proof
// file, a token, a certificate or a challenge can reach.
func hostileReport(text string) *proofReport {
	line := []checkLine{{Check: "attestation" + text, Status: statusFail, Detail: "token " + text}, {Check: "keys", Status: statusOK + text, Detail: text}}
	return &proofReport{
		Challenge: text + "0123456789abcdef0123",
		Checks:    line,
		Signers: []signerReport{{Name: "signer 1" + text, Platform: "gcp" + text, Checks: line, keyKind: kindThreshold,
			Pubkeys: []string{"0xaa" + text}, ShareIndices: []int{1}}},
		Keys: keysResult{
			Clusters: []clusterReport{{Name: "cluster 1" + text, ID: "00" + text, Layout: "2-of-3" + text,
				Signers: []clusterSigner{{Signer: "signer 1" + text, ShareIndex: 1}}}},
			Proven: []string{}, Shown: []string{"0xbb" + text}, Unproven: []string{"0xcc" + text}, Unlisted: []string{"0xdd" + text}},
		Limits: []string{"a limit" + text},
	}
}

// No text of the report can add a line to it or send a control character
// to the terminal: the report with hostile text has the lines of the same
// report with plain text, and one result line, the last.
func TestProofReportKeepsEveryTextOnItsLine(t *testing.T) {
	text := func(r *proofReport) string {
		var b bytes.Buffer
		r.print(&b)
		return b.String()
	}
	plain, got := text(hostileReport("x")), text(hostileReport(hostileText))
	wantPlain(t, got, true)
	if a, b := strings.Count(plain, "\n"), strings.Count(got, "\n"); a != b {
		t.Fatalf("%d lines with plain text, %d with hostile text:\n%q", a, b, got)
	}
	lines := strings.Split(strings.TrimSuffix(got, "\n"), "\n")
	results := 0
	for _, l := range lines {
		if strings.Contains(l, "RESULT:") {
			results++
		}
	}
	if last := lines[len(lines)-1]; results != 1 || last != "RESULT: FAIL (2 checks failed)" {
		t.Fatalf("%d result lines, the last line is %q", results, last)
	}
}

// The same through verifyProof: the error of a document check and the
// file's own strings stay on their lines.
func TestProofVerifyPrintsDocumentErrorsOnOneLine(t *testing.T) {
	e := newProofEnv(t, newProofCluster(t))
	report := func(text string) string {
		o := e.options(t)
		good := o.verifyDoc
		calls := 0
		o.verifyDoc = func(ctx context.Context, nonce, ud []byte, a *cloud.Attestation) (*proofdoc.Result, error) {
			// Signer 1's identity and signer 2's key attestation fail.
			if calls++; calls == 1 || calls == 3 {
				return nil, errors.New("token header " + text)
			}
			return good(ctx, nonce, ud, a)
		}
		p := e.proof(t)
		p.Challenge.Nonce = text
		return reportText(check(e, p, o))
	}
	plain, got := report("x"), report(hostileText)
	wantPlain(t, got, true)
	if a, b := strings.Count(plain, "\n"), strings.Count(got, "\n"); a != b {
		t.Fatalf("%d lines with plain text, %d with hostile text:\n%q", a, b, got)
	}
	wantIn(t, got, `FAIL  attestation: token header a\u001b[2Jb\rc\nd`, `FAIL  keys: key attestation: token header a\u001b`)
	if !strings.HasSuffix(got, " checks failed)\n") || strings.Count(got, "RESULT:") != 1 {
		t.Fatalf("result line:\n%q", got)
	}
}

// -json escapes the same characters and stays the same document.
func TestProofReportJSONHasNoControlCharacters(t *testing.T) {
	r := hostileReport(hostileText)
	var b bytes.Buffer
	if err := r.printJSON(&b); err != nil {
		t.Fatal(err)
	}
	wantPlain(t, b.String(), true)
	want, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var x, y any
	if err := json.Unmarshal(b.Bytes(), &x); err != nil {
		t.Fatalf("%v\n%s", err, b.String())
	}
	if err := json.Unmarshal(want, &y); err != nil {
		t.Fatal(err)
	}
	if xb, _ := json.Marshal(x); !bytes.Equal(xb, mustJSON(t, y)) {
		t.Fatalf("the escaped JSON decodes to another report:\n%s", xb)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A failed proof is also named on stderr, in the tool's own words: a
// reader who pipes the report elsewhere still sees it.
func TestProofVerifyFailureGoesToStderr(t *testing.T) {
	pc := newProofCluster(t)
	newProofEnv(t, pc)
	list := writeFile(t, pc.path("published.txt"), "## ci-test, prod images\nallowed_image_measurements = azure 0x"+testAzureIm+"\n")
	// Without the test flag the dev documents fail.
	hook := proofTestFlags
	proofTestFlags = nil
	defer func() { proofTestFlags = hook }()
	for _, extra := range [][]string{nil, {"-json"}} {
		args := append([]string{"proof-verify", "-challenge", pc.path("challenge.json"), "-proof", pc.path("proof.json"), "-measurements", list, "-chain", "ci-test",
			"-keys", pc.keysFile, "-layout", pc.layoutFile, "-fee-recipient", fee1, "-withdrawal-address", wcAddr}, extra...)
		_, err := tool(t, args...)
		if !errors.Is(err, errReported) {
			t.Fatalf("%v: error %v, want errReported", extra, err)
		}
		var b bytes.Buffer
		printError(&b, err)
		if got := b.String(); !strings.HasPrefix(got, "signer-admin: proof-verify: RESULT: FAIL (") || strings.Count(got, "\n") != 1 {
			t.Fatalf("%v: stderr %q", extra, got)
		}
	}
	// Other commands that reported per signer stay silent there.
	var b bytes.Buffer
	printError(&b, errReported)
	if b.Len() != 0 {
		t.Fatalf("stderr %q for errReported", b.String())
	}
}

// A value that fprintf prints stays on its line: a signer's refusal text
// or a name from a file cannot start a line of status, push or draft. The
// format's own line feeds stay.
func TestFprintfKeepsAValueOnItsLine(t *testing.T) {
	var b bytes.Buffer
	fprintf(&b, "%s error: %v\n", "s1", errors.New("refused: clock\ns2 setup=00000000 in force"))
	fprintf(&b, "%s refused: %v\nnext\n", "s2\ns3", fmt.Errorf("wrapped: %w", errors.New("a\r\nb")))
	want := "s1 error: refused: clock\\ns2 setup=00000000 in force\ns2\\ns3 refused: wrapped: a\\r\\nb\nnext\n"
	if b.String() != want {
		t.Fatalf("got  %q\nwant %q", b.String(), want)
	}
	// The error a command returns is one line on stderr, but for the
	// tool's own texts of several lines: the usage and the list of what
	// attest-proof found wrong.
	b.Reset()
	printError(&b, errors.New("s1: refused\nsigner-admin: done"))
	if b.String() != "signer-admin: s1: refused\\nsigner-admin: done\n" {
		t.Fatalf("%q", b.String())
	}
	for _, args := range [][]string{nil, {"no-such-command"}} {
		b.Reset()
		printError(&b, run(args, io.Discard))
		if n := strings.Count(b.String(), "\n"); n < 10 || !strings.Contains(b.String(), "\n  signer-admin proof-verify ") {
			t.Fatalf("usage on %d lines: %q", n, b.String())
		}
	}
}

// A value from the file or a document is cut at maxReportValue bytes in
// the text report, and runs of spaces in it shrink to one, so padding
// cannot push text of the file to the start of a terminal row far from
// its line's head. -json keeps the whole value. Values of normal length
// stay as they are.
func TestProofReportCutsLongValues(t *testing.T) {
	e := newProofEnv(t, newProofCluster(t))
	run := func(text string) (*proofReport, string) {
		o := e.options(t)
		o.verifyDoc = func(ctx context.Context, nonce, ud []byte, a *cloud.Attestation) (*proofdoc.Result, error) {
			return nil, errors.New(text)
		}
		r := check(e, e.proof(t), o)
		return r, reportText(r)
	}
	long := "alg " + strings.Repeat(" ", 300) + "text after the padding" + strings.Repeat("\u2800", 40) + strings.Repeat("x", 2000) + "END"
	r, text := run(long)
	if l := line(t, r, "s1", "attestation"); l.Detail != long {
		t.Fatalf("the report's own detail, which -json prints, is cut: %d bytes of %d", len(l.Detail), len(long))
	}
	wantIn(t, text, fmt.Sprintf("(cut, %d bytes)", len(long)), "FAIL  attestation: alg text after the padding")
	for _, l := range strings.Split(text, "\n") {
		if strings.Contains(l, "FAIL  attestation") && (len(l) > maxReportValue+100 || strings.Contains(l, "END") || strings.Contains(l, "\u2800")) {
			t.Fatalf("line of %d bytes: %q", len(l), l)
		}
	}
	// Two Nitro measurements, a key and a URL in one error: not cut.
	normal := "key set of https://sharedweu.weu.attest.azure.net/certs: " + strings.Repeat("ab", 144) + " is not " + strings.Repeat("cd", 144) + " for " + testPubkey(1).String()
	if _, text := run(normal); !strings.Contains(text, "FAIL  attestation: "+normal+"\n") || strings.Contains(text, "(cut,") {
		t.Fatalf("a value of %d bytes is cut:\n%s", len(normal), text)
	}
}
