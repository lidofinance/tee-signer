package admin

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/lidofinance/tee-signer/signer-protocol"
)

// The runner's source, read by this test only. The tools import nothing
// of it.
const serverDir = "../../../tee-signer/server"

// importFuncs are the functions of the runner's server package on the
// path of IMPORT_SHARE_SEALED and IMPORT_SHARES_SEALED that refuse a
// request, by file.
var importFuncs = map[string][]string{
	"server.go":      {"dispatch", "loadRefusal", "batchLoadRefusal", "addShareGroup", "reserve", "checkSlots", "checkMaxima", "checkShare", "sealRecord", "loadShare"},
	"importbatch.go": {"importBatch", "checkBatchShare", "storeBatch", "reserveAll"},
	"importorder.go": {"checkImportOrder", "verifyImportOrder", "checkSplit"},
	"dvshare.go":     {"checkGroupKey", "claimGroups"},
	"nodvt.go":       {"checkGroupKey"},
	"imagegate.go":   {"Check"},
}

// otherMessages are refusals of dispatch for other messages than the two
// imports.
var otherMessages = map[string]bool{}

// open are the runner's refusals on the import path that leave open
// whether a share of the request, or of an earlier one, is stored: status
// and format as in the source. "" is a status the runner takes from an
// inner error.
var open = map[string]bool{
	"StatusNotReady|%s": true, // loadRefusal and batchLoadRefusal: "no key loaded: ..."
	"StatusNotReady|a batch that imports every share the start listed replaces the stored records and is taken; this one leaves out %d of %d (%s). %s": true,
	"StatusStorage|raise the mark log to the interchange maxima: %v":                                                                                   true,
	"StatusPlatform|%v":                                        true, // the import floor
	"StatusPlatform|store share: %v":                           true,
	"StatusPlatform|store shares: %v":                          true,
	"StatusDuplicate|another request is adding this validator": true,
	"StatusDuplicate|validator %s: another request or share of the batch is adding it": true,
	"StatusStorage|stored shares: %v":                                                  true,
	"StatusPlatform|the interchange maxima check needs the clock: %v":                  true,
	"StatusStorage|%v": true, // checkShare: the share listing
	"StatusPlatform|seal share: the sealing key came from the store and the stored shares were not checked at this start (the image check held them); restart once it passes": true,
	"StatusPlatform|seal share: %v":                            true,
	"StatusStorage|initial watermark record: %v":               true,
	"|the batch is stored, %d of its %d keys did not load: %v": true,
	"StatusDuplicate|validator %s: its share record is stored already; a batch adds keys only, import it with IMPORT_SHARE_SEALED":                                                  true,
	"StatusBadRequest|%d keys of an earlier batch that did not complete may have records stored; send a batch that holds all of them (%s is missing), or import them one at a time": true,
}

// passedOn are the refusals that pass an inner error on, with a sample of
// each inner error the runner's import path gives them and its class
// (true: before the write).
var passedOn = map[string]map[string]bool{
	"StatusBadRequest|%v": { // the decoders of the request and of the order
		"wire: IMPORT_SHARE_SEALED: short import order": true,
		"wire: IMPORT_SHARES_SEALED: short payload":     true,
		"importorder: message too short":                true,
		"import order: cluster_id is zero":              true,
	},
	"StatusForbidden|%v": { // the order's signatures and target
		"import order: expired at 1798230000 (now 1798233600)":     true,
		"import order: does not name validator 0x8c774dc723a491fe": true,
	},
	"StatusBadKey|%v": { // the sealed share, the threshold rule
		"sealedimport: short sealed share":                            true,
		"threshold 2 of 3: want more than half and at most all":       true,
		"signing_mode 9: unknown, want threshold, single or dv_share": true,
	},
	"|share %d, validator %s: %s": { // importBatch: the refusal of one share, with its status
		"validator already loaded": true,
	},
}

var statusByName = map[string]backend.Status{
	"StatusBadRequest": backend.StatusBadRequest, "StatusBadKey": backend.StatusBadKey, "StatusForbidden": backend.StatusForbidden,
	"StatusUnsupported": backend.StatusUnsupported, "StatusDuplicate": backend.StatusDuplicate, "StatusNoMem": backend.StatusNoMem,
	"StatusNotReady": backend.StatusNotReady, "StatusPlatform": backend.StatusPlatform, "StatusStorage": backend.StatusStorage,
}

type runnerText struct{ fn, status, format string }

// stringOf is the text of a string expression: a literal, a sum of
// literals, or the format of an fmt.Sprintf.
func stringOf(e ast.Expr) (string, bool) {
	switch x := e.(type) {
	case *ast.BasicLit:
		if x.Kind == token.STRING {
			v, err := strconv.Unquote(x.Value)
			return v, err == nil
		}
	case *ast.BinaryExpr:
		a, ok1 := stringOf(x.X)
		b, ok2 := stringOf(x.Y)
		return a + b, ok1 && ok2
	case *ast.CallExpr:
		if s, ok := x.Fun.(*ast.SelectorExpr); ok && s.Sel.Name == "Sprintf" && len(x.Args) > 0 {
			return stringOf(x.Args[0])
		}
	}
	return "", false
}

func selName(e ast.Expr) string {
	if s, ok := e.(*ast.SelectorExpr); ok {
		return s.Sel.Name
	}
	return ""
}

// runnerRefusals reads every refusal of importFuncs from the runner's
// source: backend.Refused calls and backend.RefusedError literals.
func runnerRefusals(t *testing.T) []runnerText {
	t.Helper()
	var out []runnerText
	for file, funcs := range importFuncs {
		f, err := parser.ParseFile(token.NewFileSet(), filepath.Join(serverDir, file), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			name := fn.Name.Name
			want := false
			for _, n := range funcs {
				want = want || n == name
			}
			if !want {
				continue
			}
			seen[name] = true
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.CallExpr:
					if selName(x.Fun) == "Refused" && len(x.Args) >= 2 {
						text, ok := stringOf(x.Args[1])
						if !ok {
							t.Errorf("%s %s: a refusal whose text is not a literal", file, name)
						}
						out = append(out, runnerText{name, selName(x.Args[0]), text})
					}
				case *ast.CompositeLit:
					if selName(x.Type) != "RefusedError" {
						break
					}
					r := runnerText{fn: name}
					for _, el := range x.Elts {
						kv := el.(*ast.KeyValueExpr)
						switch kv.Key.(*ast.Ident).Name {
						case "Code":
							r.status = selName(kv.Value)
						case "Detail":
							text, ok := stringOf(kv.Value)
							if !ok && len(x.Elts) == 2 {
								// importBatch passes the detail of the share's refusal on.
								continue
							}
							r.format = text
						}
					}
					if r.format != "" {
						out = append(out, r)
					}
				}
				return true
			})
		}
		for _, n := range funcs {
			if !seen[n] {
				t.Errorf("%s has no function %s any more: bring importFuncs up to date", file, n)
			}
		}
	}
	return out
}

var verbRE = regexp.MustCompile(`%[dsv]`)

// sample fills the verbs of a format: numbers for %d, a key for the rest.
func sample(format string) string {
	return verbRE.ReplaceAllStringFunc(format, func(v string) string {
		if v == "%d" {
			return "5"
		}
		return "0x8c774dc723a491fe"
	})
}

// Every refusal in the source of the runner's import path has a class
// here, and the classifier gives it that class: a text the list of
// refusals from before the write holds, or one of the open answers. A new
// or reworded text of the runner fails this test until it gets a class.
func TestRunnerImportRefusalsAreClassed(t *testing.T) {
	listed := map[string]bool{}
	for _, b := range beforeWrite {
		for name, st := range statusByName {
			if st == b.code {
				listed[name+"|"+b.format] = true
			}
		}
	}
	used := map[string]bool{}
	for _, r := range runnerRefusals(t) {
		key := r.status + "|" + r.format
		used[key] = true
		code, known := statusByName[r.status]
		if r.status != "" && !known {
			t.Errorf("%s: status %s is not in statusByName", r.fn, r.status)
			continue
		}
		class := func(text string) bool { // true: before the write
			return !OutcomeUnknown(&sentError{&backend.RefusedError{Code: code, Detail: text}})
		}
		switch {
		case otherMessages[key]:
		case passedOn[key] != nil:
			for inner, before := range passedOn[key] {
				text := inner
				if r.status == "" { // the share of a batch: the inner refusal keeps its status
					code = backend.StatusDuplicate
					text = "share 0, validator 0x8c774dc723a491fe: " + inner
				}
				if class(text) != before {
					t.Errorf("%s %q with %q: before the write %t, want %t", r.fn, key, inner, !before, before)
				}
			}
		case open[key]:
			codes := []backend.Status{code}
			if r.status == "" {
				codes = []backend.Status{backend.StatusNoMem, backend.StatusBadKey, backend.StatusDuplicate, backend.StatusForbidden, backend.StatusClock}
			}
			for _, code = range codes {
				if class(sample(r.format)) {
					t.Errorf("%s %q (%v): classed as a refusal from before the write, want open", r.fn, key, code)
				}
			}
		case listed[key], r.status == "StatusForbidden", r.status == "StatusUnsupported":
			if !class(sample(r.format)) || !class("share 3, validator 0x8c774dc723a491fe: "+sample(r.format)) {
				t.Errorf("%s %q: classed as open, want a refusal from before the write", r.fn, key)
			}
		default:
			t.Errorf("%s: the runner's refusal %q has no class: add it to beforeWrite (it comes before any write of the request) or to open", r.fn, key)
		}
	}
	for _, m := range []map[string]bool{listed, open} {
		for key := range m {
			if !used[key] && !strings.Contains(key, "|wire: ") && !strings.Contains(key, "|importorder: ") && !strings.Contains(key, "|import order: ") &&
				!strings.Contains(key, "|sealedimport: ") && !strings.Contains(key, "|threshold ") && !strings.Contains(key, "|signing_mode ") && !strings.Contains(key, "|image check: ") {
				t.Errorf("%q is not a refusal of the runner's import path any more", key)
			}
		}
	}
	for key := range passedOn {
		if !used[key] {
			t.Errorf("%q is not a refusal of the runner's import path any more", key)
		}
	}
}
