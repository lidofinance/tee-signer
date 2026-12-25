package main

// What the tool prints holds text it did not write: values of a proof
// file, a token, a certificate, an answer of a signer or of a web server.
// A terminal acts on control characters, so none of that text reaches it
// as it came: plainText turns every character that is not printable into
// a visible escape. fprintf does this for all the tool prints. The proof
// report goes further and keeps each of its lines on one line (reportLine).

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// plainText returns s with every rune that is not printable written as an
// escape: control characters (C0, DEL, C1), format characters such as the
// direction overrides, line and paragraph separators, spaces other than
// the ASCII one, and bytes that are not UTF-8. With lines set a line feed
// and a tab stay; without it they are escaped too, so the result is one
// line.
//
// The escapes are JSON's (\n, \r, \t, \u001b, a surrogate pair above
// U+FFFF), so JSON printed through it stays the same document. A byte that
// is not UTF-8 becomes \xNN. A backslash stays as it is: the result is for
// a reader, not for a parser.
func plainText(s string, lines bool) string {
	clean := true
	for i := 0; i < len(s) && clean; i++ {
		c := s[i]
		clean = c >= 0x20 && c < 0x7f || lines && (c == '\n' || c == '\t')
	}
	if clean {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 16)
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case unicode.IsPrint(r) && !blankRune(r), lines && (r == '\n' || r == '\t'):
			b.WriteString(s[i : i+size])
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r > 0xffff:
			hi, lo := utf16.EncodeRune(r)
			fmt.Fprintf(&b, `\u%04x\u%04x`, hi, lo)
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
		i += size
	}
	return b.String()
}

// blankRune reports the printable runes that show as an empty cell: the
// braille blank and the Hangul fillers. They are escaped like a space
// that is not the ASCII one.
func blankRune(r rune) bool {
	switch r {
	case 0x2800, 0x3164, 0x115f, 0x1160, 0xffa0:
		return true
	}
	return false
}

// ownLines is text of several lines that the tool wrote itself. fprintf
// and printError keep its line feeds.
type ownLines string

func (e ownLines) Error() string { return string(e) }

// maxReportValue is how many bytes of one value of a proof file or of a
// document the text report of proof-verify prints. A hash, a key or a URL
// is far shorter; an error text with two Nitro measurements (three PCRs
// each) and a URL fits.
const maxReportValue = 1024

// foreign is a value in a report line that the tool did not write and
// that no error carries: text taken from a document.
type foreign string

// cutValue is a value of the file or of a document as a text report
// prints it: runs of spaces as one space, blank runes dropped, and at most
// maxReportValue bytes, with a note of the full length after a cut. So a
// value cannot pad its text to the start of a terminal row. -json prints
// the value whole.
func cutValue(s string) string {
	short := strings.Join(strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || blankRune(r) }), " ")
	if len(short) <= maxReportValue {
		return short
	}
	cut := maxReportValue
	for cut > 0 && !utf8.RuneStart(short[cut]) {
		cut--
	}
	return fmt.Sprintf("%s... (cut, %d bytes)", short[:cut], len(s))
}

// reportLine prints one line of a report: the text on one line, whatever
// its arguments hold, then the line feed.
func reportLine(w io.Writer, format string, args ...any) {
	io.WriteString(w, plainText(fmt.Sprintf(format, args...), false)+"\n")
}

// printError prints the error of a command to stderr. A command that
// printed its failures per signer returns errReported and prints nothing
// here; a failed proof-verify is named again, in the tool's own words.
func printError(w io.Writer, err error) {
	var failed *proofFailed
	switch {
	case errors.As(err, &failed):
		fprintf(w, "signer-admin: proof-verify: RESULT: FAIL (%d checks failed)\n", failed.checks)
	case errors.Is(err, errReported):
	default:
		// One line, but for the tool's own texts of several lines.
		var own ownLines
		if errors.As(err, &own) {
			fprintf(w, "signer-admin: %v\n", ownLines(err.Error()))
		} else {
			fprintf(w, "signer-admin: %v\n", err)
		}
	}
}

// proofFailed is the error of proof-verify for a proof that fails. The
// report names every failed check, so it counts as errReported.
type proofFailed struct{ checks int }

func (e *proofFailed) Error() string        { return errReported.Error() }
func (e *proofFailed) Is(target error) bool { return target == errReported }

// printJSON prints the report as JSON, through fprintf: the characters
// encoding/json leaves as they are (DEL, C1 controls, format characters)
// come out as \u escapes of the same strings.
func (r *proofReport) printJSON(w io.Writer) error {
	b, err := json.MarshalIndent(r, "", " ")
	if err != nil {
		return err
	}
	fprintf(w, "%s\n", b)
	return nil
}
