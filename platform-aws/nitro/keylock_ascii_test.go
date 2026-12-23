package nitro

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/lidofinance/tee-signer/signer-protocol"
)

// Characters outside ASCII as JSON escapes. Each is built from "\x5c", so
// this file and the policy texts made from them are plain ASCII.
const (
	nonASCII1 = "\x5c" + "u0130"
	nonASCII2 = "\x5c" + "u0131"
	nonASCII3 = "\x5c" + "u017F"
	nonASCII4 = "\x5c" + "u212A"
	nonASCII5 = "\x5c" + "u00e9"
	nonASCII6 = "\x5c" + "ud83d" + "\x5c" + "udd11"
)

// withStatement is lockedPolicy with one more statement before its Deny.
func withStatement(stmt string) string {
	return strings.Replace(lockedPolicy, `{"Sid": "NoOneElse"`, stmt+`,
    {"Sid": "NoOneElse"`, 1)
}

// guardedNotAction is a NotAction list of every action the lock check
// guards, as JSON. swap replaces the first i of kms:PutKeyPolicy.
func guardedNotAction(swap string) string {
	all := append(append(append([]string{}, lockActions...), keyActions...), encryptAction)
	parts := make([]string, len(all))
	for i, a := range all {
		if a == "kms:PutKeyPolicy" {
			a = strings.Replace(a, "i", swap, 1)
		}
		parts[i] = `"` + a + `"`
	}
	return "[" + strings.Join(parts, ",") + "]"
}

// A policy with a character outside ASCII is not locked, wherever the
// character is and whether it comes as a JSON escape or as UTF-8: a
// non-ASCII action, condition key, operator, member name or value.
func TestPolicyLockNonASCII(t *testing.T) {
	const admin = `"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111122223333:role/admin"}, "Resource": "*"`
	pcrCond := func(op, k0 string) string {
		return `{"` + op + `": {"` + k0 + `": "` + pcrA + `", "kms:RecipientAttestation:PCR1": "` + pcrB +
			`", "kms:RecipientAttestation:PCR2": "` + pcrC + `"}}`
	}
	for _, c := range []struct{ name, policy, char string }{
		{"non-ASCII NotAction entry, escaped", withStatement(`{"Sid": "X", ` + admin + `, "NotAction": ` + guardedNotAction(nonASCII1) + `}`), "U+0130"},
		{"non-ASCII NotAction entry, UTF-8", withStatement(`{"Sid": "X", ` + admin + `, "NotAction": ` + guardedNotAction(string(rune(0x0130))) + `}`), "U+0130"},
		{"non-ASCII action", withStatement(`{"Sid": "X", ` + admin + `, "Action": "kms:PutKeyPol` + nonASCII1 + `cy"}`), "U+0130"},
		{"non-ASCII action, first letter", withStatement(`{"Sid": "X", ` + admin + `, "Action": "` + nonASCII4 + `ms:Decrypt"}`), "U+212A"},
		{"non-ASCII NotAction pattern", withStatement(`{"Sid": "X", ` + admin + `, "NotAction": "` + nonASCII4 + `ms:*"}`), "U+212A"},
		{"non-ASCII condition key", strings.Replace(lockedPolicy, enclaveCond,
			pcrCond("StringEqualsIgnoreCase", nonASCII4+`ms:RecipientAttestation:PCR0`), 1), "U+212A"},
		{"non-ASCII action, service prefix", withStatement(`{"Sid": "X", ` + admin + `, "Action": "km` + nonASCII3 + `:Decrypt"}`), "U+017F"},
		{"non-ASCII condition operator", strings.Replace(lockedPolicy, enclaveCond,
			pcrCond(nonASCII3+`tringEquals`, "kms:RecipientAttestation:PCR0"), 1), "U+017F"},
		{"non-ASCII member name", withStatement(`{"` + nonASCII3 + `id": "X", ` + admin + `, "Action": "kms:DescribeKey"}`), "U+017F"},
		{"Sid", strings.Replace(lockedPolicy, `"Sid": "AdminReads"`, `"Sid": "Admin`+nonASCII5+`"`, 1), "U+00E9"},
		{"Sid, UTF-8", strings.Replace(lockedPolicy, `"Sid": "AdminReads"`, `"Sid": "Admin`+string(rune(0xe9))+`"`, 1), "U+00E9"},
		{"condition value", withStatement(`{"Sid": "X", ` + admin + `, "Action": "kms:DescribeKey", "Condition": {"StringEquals": {"aws:PrincipalTag/team": "` + nonASCII5 + `quipe"}}}`), "U+00E9"},
		{"condition value in a Deny", withStatement(`{"Sid": "X", "Effect": "Deny", "Principal": "*", "Action": "kms:Decrypt", "Resource": "*", "Condition": {"StringEquals": {"aws:PrincipalTag/team": ["a", "` + nonASCII1 + `"]}}}`), "U+0130"},
		{"principal", strings.Replace(lockedPolicy, `role/admin"`, `role/adm`+nonASCII2+`n"`, 1), "U+0131"},
		{"policy Id", strings.Replace(lockedPolicy, `"Version": "2012-10-17",`, `"Version": "2012-10-17", "Id": "cl`+nonASCII5+`",`, 1), "U+00E9"},
		{"surrogate pair", strings.Replace(lockedPolicy, `"Sid": "AdminReads"`, `"Sid": "`+nonASCII6+`"`, 1), "U+1F511"},
		{"invalid UTF-8", strings.Replace(lockedPolicy, `"Sid": "AdminReads"`, "\"Sid\": \"Admin\xff\"", 1), "U+FFFD"},
	} {
		if c.policy == lockedPolicy {
			t.Fatalf("%s: the case changed nothing", c.name)
		}
		got, why := policyLock(c.policy, "AWS_KMS", false)
		if got != backend.KeyLockNotLocked || !strings.Contains(why, "outside printable ASCII") || !strings.Contains(why, c.char) {
			t.Errorf("%s: %s %q, want not_locked for a character outside ASCII, %s", c.name, got, why, c.char)
		}
		for i := 0; i < len(why); i++ {
			if why[i] >= 0x80 {
				t.Errorf("%s: the reason %q is not ASCII", c.name, why)
				break
			}
		}
		if ids := policyImages(c.policy); ids != nil {
			t.Errorf("%s: policyImages gives %x", c.name, ids)
		}
	}
}

// An Allow statement with NotAction, NotPrincipal or NotResource is not
// locked, whatever it lists. A Deny with one of them stays.
func TestPolicyLockNotElements(t *testing.T) {
	const admin = `"Principal": {"AWS": "arn:aws:iam::111122223333:role/admin"}`
	for _, c := range []struct {
		name, stmt string
		want       backend.KeyLock
		why        string
	}{
		{"NotAction of every guarded action", `{"Sid": "X", "Effect": "Allow", ` + admin + `, "NotAction": ` + guardedNotAction("i") + `, "Resource": "*"}`,
			backend.KeyLockNotLocked, "statement X is an Allow with NotAction"},
		{"NotAction kms:*", `{"Sid": "X", "Effect": "Allow", ` + admin + `, "NotAction": "kms:*", "Resource": "*"}`,
			backend.KeyLockNotLocked, "statement X is an Allow with NotAction"},
		{"empty NotAction next to Action", `{"Sid": "X", "Effect": "Allow", ` + admin + `, "Action": "kms:DescribeKey", "NotAction": [], "Resource": "*"}`,
			backend.KeyLockNotLocked, "statement X is an Allow with NotAction"},
		{"null NotAction", `{"Sid": "X", "Effect": "Allow", ` + admin + `, "Action": "kms:DescribeKey", "NotAction": null, "Resource": "*"}`,
			backend.KeyLockNotLocked, "statement X is an Allow with NotAction"},
		{"NotPrincipal", `{"Sid": "X", "Effect": "Allow", "NotPrincipal": {"AWS": "arn:aws:iam::111122223333:role/other"}, "Action": "kms:DescribeKey", "Resource": "*"}`,
			backend.KeyLockNotLocked, "statement X is an Allow with NotPrincipal"},
		{"null NotPrincipal", `{"Sid": "X", "Effect": "Allow", ` + admin + `, "NotPrincipal": null, "Action": "kms:DescribeKey", "Resource": "*"}`,
			backend.KeyLockNotLocked, "statement X is an Allow with NotPrincipal"},
		{"NotResource", `{"Sid": "X", "Effect": "Allow", ` + admin + `, "Action": "kms:DescribeKey", "NotResource": "arn:aws:kms:eu-west-1:111122223333:key/other"}`,
			backend.KeyLockNotLocked, "statement X is an Allow with NotResource"},
		{"Deny with NotAction", `{"Sid": "X", "Effect": "Deny", "Principal": "*", "NotAction": ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey", "kms:GetKeyPolicy", "kms:List*"], "Resource": "*"}`,
			backend.KeyLockLocked, ""},
		{"Deny with NotPrincipal", `{"Sid": "X", "Effect": "Deny", "NotPrincipal": {"AWS": "arn:aws:iam::111122223333:role/parent"}, "Action": "kms:Decrypt", "Resource": "*"}`,
			backend.KeyLockLocked, ""},
		{"Deny with NotResource", `{"Sid": "X", "Effect": "Deny", "Principal": "*", "Action": "kms:Decrypt", "NotResource": "*"}`,
			backend.KeyLockLocked, ""},
	} {
		got, why := policyLock(withStatement(c.stmt), "AWS_KMS", false)
		if got != c.want || !strings.Contains(why, c.why) {
			t.Errorf("%s: %s %q, want %s with %q", c.name, got, why, c.want, c.why)
		}
	}
}

// The key policy the deploy writes has no NotAction, NotPrincipal or
// NotResource and is ASCII, in the template and in both Terraform
// modules.
func TestDeployPolicyPlain(t *testing.T) {
	for _, name := range []string{"kms-key-policy.json.tmpl", "main.tf", filepath.Join("target", "main.tf")} {
		b, err := os.ReadFile(filepath.Join("..", "deploy", name))
		if err != nil {
			t.Fatal(err)
		}
		for _, el := range []string{"NotAction", "NotPrincipal", "NotResource"} {
			if strings.Contains(string(b), el) {
				t.Errorf("%s has %s", name, el)
			}
		}
		for i, c := range b {
			if c >= 0x80 {
				t.Errorf("%s: byte %#02x at offset %d is not ASCII", name, c, i)
				break
			}
		}
	}
}

// asciiLower and asciiEqualFold fold A to Z only, and leave every
// character outside ASCII as it is.
func TestASCIIFold(t *testing.T) {
	c1, c2, c3, c4 := string(rune(0x0130)), string(rune(0x0131)), string(rune(0x017F)), string(rune(0x212A))
	if got := asciiLower("KMS:PutKeyPolicy*?[Z@`{"); got != "kms:putkeypolicy*?[z@`{" {
		t.Errorf("asciiLower: %q", got)
	}
	for _, s := range []string{c1, c2, c3, c4, "kms:putkeypol" + c1 + "cy"} {
		if got := asciiLower(s); got != s {
			t.Errorf("asciiLower(%+q) = %+q, want it unchanged", s, got)
		}
	}
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"StringEquals", "stringequals", true},
		{"Allow", "ALLOW", true},
		{"Allow", "Allow ", false},
		{"", "", true},
		{"k", c4, false},
		{"K", c4, false},
		{"s", c3, false},
		{"S", c3, false},
		{"i", c1, false},
		{"I", c1, false},
		{"i", c2, false},
		{"I", c2, false},
		{"@", "`", false}, // one below A and one below a
		{"[", "{", false}, // one above Z and one above z
	} {
		if got := asciiEqualFold(c.a, c.b); got != c.want {
			t.Errorf("asciiEqualFold(%+q, %+q) = %v", c.a, c.b, got)
		}
		if got := asciiEqualFold(c.b, c.a); got != c.want {
			t.Errorf("asciiEqualFold(%+q, %+q) = %v", c.b, c.a, got)
		}
	}
}

// An Effect that is not exactly Allow or Deny, a missing one too, is not
// locked. The same holds for an Action entry of an Allow that is not a
// plain IAM action pattern, and for a control character anywhere in the
// policy.
func TestPolicyLockStrictEffectAndAction(t *testing.T) {
	const (
		escNUL = "\x5c" + "u0000"
		escTab = "\x5c" + "t"
		escDEL = "\x5c" + "u007f"
		rest   = `"Principal": {"AWS": "arn:aws:iam::111122223333:role/admin"}, "Resource": "*"`
	)
	effect := func(e string) string {
		return withStatement(`{"Sid": "X", "Effect": "` + e + `", ` + rest + `, "Action": "kms:PutKeyPolicy"}`)
	}
	action := func(a string) string {
		return withStatement(`{"Sid": "X", "Effect": "Allow", ` + rest + `, "Action": ["kms:DescribeKey", ` + a + `]}`)
	}
	for _, c := range []struct{ name, policy, why string }{
		{"Effect with a trailing space", effect("Allow "), `statement X has the Effect "Allow "`},
		{"Effect with a leading space", effect(" Allow"), `statement X has the Effect " Allow"`},
		{"Effect in upper case", effect("ALLOW"), `statement X has the Effect "ALLOW"`},
		{"Effect in lower case", effect("allow"), `statement X has the Effect "allow"`},
		{"Effect deny in lower case", effect("deny"), `statement X has the Effect "deny"`},
		{"empty Effect", effect(""), `statement X has the Effect ""`},
		{"Effect with a NUL", effect("Allow" + escNUL), "outside printable ASCII"},
		{"no Effect", withStatement(`{"Sid": "X", ` + rest + `, "Action": "kms:PutKeyPolicy"}`), `statement X has the Effect ""`},
		{"null Effect", withStatement(`{"Sid": "X", "Effect": null, ` + rest + `, "Action": "kms:PutKeyPolicy"}`), `statement X has the Effect ""`},
		{"no Effect, no Sid", `{"Statement":[{"Principal":"*","Action":"kms:PutKeyPolicy"}]}`, `statement number 1 has the Effect ""`},
		{"Action with a trailing space", action(`"kms:PutKeyPolicy "`), `statement X has the Action "kms:PutKeyPolicy "`},
		{"Action with a leading space", action(`" kms:PutKeyPolicy"`), `statement X has the Action " kms:PutKeyPolicy"`},
		{"Action with a tab", action(`"kms:PutKeyPolicy` + escTab + `"`), "outside printable ASCII"},
		{"Action with a NUL", action(`"kms:PutKeyPolicy` + escNUL + `"`), "outside printable ASCII"},
		{"Action with a DEL", action(`"kms:PutKeyPolicy` + escDEL + `"`), "outside printable ASCII"},
		{"Action without a service", action(`"PutKeyPolicy"`), `statement X has the Action "PutKeyPolicy"`},
		{"Action with two colons", action(`"kms:Put:KeyPolicy"`), `statement X has the Action "kms:Put:KeyPolicy"`},
		{"Action with a bracket", action(`"kms:[P]utKeyPolicy"`), `statement X has the Action "kms:[P]utKeyPolicy"`},
		{"Action with a wildcard service", action(`"k*:PutKeyPolicy"`), `statement X has the Action "k*:PutKeyPolicy"`},
		{"Action with a policy variable", action(`"kms:${aws:PrincipalTag/a}"`), `statement X has the Action`},
		{"empty Action", action(`""`), `statement X has the Action ""`},
		{"newline in a Sid", strings.Replace(lockedPolicy, `"Sid": "AdminReads"`, `"Sid": "Admin`+"\x5c"+`nReads"`, 1), "outside printable ASCII"},
		{"NUL in a condition value of a Deny", withStatement(`{"Sid": "X", "Effect": "Deny", "Principal": "*", "Action": "kms:Decrypt", "Resource": "*", "Condition": {"StringEquals": {"aws:PrincipalTag/team": "a` + escNUL + `"}}}`), "outside printable ASCII"},
	} {
		got, why := policyLock(c.policy, "AWS_KMS", false)
		if got != backend.KeyLockNotLocked || !strings.Contains(why, c.why) {
			t.Errorf("%s: %s %q, want not_locked with %q", c.name, got, why, c.why)
		}
	}
	// Plain patterns stay: a Deny may hold any Action text, and an Allow
	// takes names, wildcards and any case of A to Z.
	for name, p := range map[string]string{
		"Deny with an odd Action": withStatement(`{"Sid": "X", "Effect": "Deny", "Principal": "*", "Action": ["kms:Decrypt ", "x"], "Resource": "*"}`),
		"Allow with wildcards":    withStatement(`{"Sid": "X", "Effect": "Allow", ` + rest + `, "Action": ["kms:Describe*", "KMS:get?eyPolicy", "s3:GetObject", "resource-groups:List*"]}`),
	} {
		if got, why := policyLock(p, "AWS_KMS", false); got != backend.KeyLockLocked {
			t.Errorf("%s: %s %q, want locked", name, got, why)
		}
	}
}

// The deploy's policy reads as locked in its locked form: the template
// without kms:PutKeyPolicy, as main.tf writes it with key_policy_locked.
// Every Effect in the template and in both Terraform files is exactly
// Allow, and every action a plain pattern.
func TestDeployPolicyStrict(t *testing.T) {
	tmpl := renderedTemplate(t)
	locked := strings.Replace(tmpl, `"kms:List*", "kms:PutKeyPolicy",`, `"kms:List*",`, 1)
	if locked == tmpl {
		t.Fatal("template changed: no PutKeyPolicy to take out")
	}
	locked = strings.NewReplacer("${ACCOUNT_ID}", "111122223333", "${ADMIN_ROLE}", "signer-kms-admin",
		"${PARENT_INSTANCE_ROLE}", "signer-parent").Replace(locked)
	if got, why := policyLock(locked, "AWS_KMS", false); got != backend.KeyLockLocked {
		t.Fatalf("the locked template: %s %q", got, why)
	}
	effect := regexp.MustCompile(`"?Effect"?\s*[:=]\s*"([^"]*)"`)
	kmsAction := regexp.MustCompile(`"(kms:[^"]*)"`)
	for _, name := range []string{"kms-key-policy.json.tmpl", "main.tf", filepath.Join("target", "main.tf")} {
		b, err := os.ReadFile(filepath.Join("..", "deploy", name))
		if err != nil {
			t.Fatal(err)
		}
		effects := effect.FindAllStringSubmatch(string(b), -1)
		if len(effects) == 0 {
			t.Errorf("%s: no Effect found", name)
		}
		for _, m := range effects {
			if m[1] != "Allow" && m[1] != "Deny" {
				t.Errorf("%s: Effect %q", name, m[1])
			}
		}
		actions := kmsAction.FindAllStringSubmatch(string(b), -1)
		if len(actions) == 0 {
			t.Errorf("%s: no kms action found", name)
		}
		for _, m := range actions {
			// Condition keys (kms:RecipientAttestation:PCR0) are not actions.
			if strings.Count(m[1], ":") > 1 {
				continue
			}
			if !actionPattern.MatchString(m[1]) {
				t.Errorf("%s: action %q is not a plain pattern", name, m[1])
			}
		}
	}
}

// A member name the lock check does not know is not locked, at the top
// level and in a statement. An Allow that names no action and a policy
// with no statement are not locked either.
func TestPolicyLockMemberNames(t *testing.T) {
	const rest = `"Principal": {"AWS": "arn:aws:iam::111122223333:role/admin"}, "Resource": "*"`
	top := func(member string) string {
		return strings.Replace(lockedPolicy, `"Version": "2012-10-17",`, `"Version": "2012-10-17", `+member+`,`, 1)
	}
	for _, c := range []struct{ name, policy, why string }{
		{"Action with a trailing space", withStatement(`{"Sid": "X", "Effect": "Allow", ` + rest + `, "Action ": "kms:*"}`), `has the member "Action "`},
		{"Action with a leading space", withStatement(`{"Sid": "X", "Effect": "Allow", ` + rest + `, " Action": "kms:*"}`), `has the member " Action"`},
		{"Actions", withStatement(`{"Sid": "X", "Effect": "Allow", ` + rest + `, "Actions": "kms:*"}`), `has the member "Actions"`},
		{"Actions next to Action", withStatement(`{"Sid": "X", "Effect": "Allow", ` + rest + `, "Action": "kms:DescribeKey", "Actions": "kms:*"}`), `has the member "Actions"`},
		{"Effect with a trailing space next to a Deny", withStatement(`{"Sid": "X", "Effect": "Deny", "Effect ": "Allow", ` + rest + `, "Action": "kms:*"}`), `has the member "Effect "`},
		{"NotAction with a trailing space", withStatement(`{"Sid": "X", "Effect": "Allow", ` + rest + `, "Action": "kms:DescribeKey", "NotAction ": "kms:Decrypt"}`), `has the member "NotAction "`},
		{"unknown member in a Deny", withStatement(`{"Sid": "X", "Effect": "Deny", "Principal": "*", "Action": "kms:Decrypt", "Resource": "*", "Comment": "x"}`), `has the member "Comment"`},
		{"Statement with a trailing space", top(`"Statement ": [{"Effect": "Allow", "Principal": "*", "Action": "kms:*", "Resource": "*"}]`), `has the member "Statement " at the top level`},
		{"that next to an empty Statement", `{"Version": "2012-10-17", "Statement": [], "Statement ": [{"Effect": "Allow", "Principal": "*", "Action": "kms:*", "Resource": "*"}]}`, `has the member "Statement " at the top level`},
		{"unknown top-level member", top(`"Comment": "x"`), `has the member "Comment" at the top level`},
		{"empty Statement", `{"Version": "2012-10-17", "Statement": []}`, "has no statement"},
		{"null Statement", `{"Version": "2012-10-17", "Statement": null}`, "has no statement"},
		{"nested Statement", `{"Version": "2012-10-17", "Statement": [[{"Effect": "Allow", "Principal": "*", "Action": "kms:DescribeKey", "Resource": "*"}]]}`, "does not parse"},
		{"Allow without Action", withStatement(`{"Sid": "X", "Effect": "Allow", ` + rest + `}`), "statement X is an Allow with no Action"},
		{"Allow with an empty Action", withStatement(`{"Sid": "X", "Effect": "Allow", ` + rest + `, "Action": []}`), "statement X is an Allow with no Action"},
		{"Allow with a null Action", withStatement(`{"Sid": "X", "Effect": "Allow", ` + rest + `, "Action": null}`), "statement X"},
		{"Allow with a nested Action", withStatement(`{"Sid": "X", "Effect": "Allow", ` + rest + `, "Action": [["kms:DescribeKey"]]}`), "does not parse"},
	} {
		got, why := policyLock(c.policy, "AWS_KMS", false)
		if got != backend.KeyLockNotLocked || !strings.Contains(why, c.why) {
			t.Errorf("%s: %s %q, want not_locked with %q", c.name, got, why, c.why)
		}
	}
	// Every known member, and a Deny that names no action, stay.
	for name, p := range map[string]string{
		"policy Id":              top(`"Id": "key-policy"`),
		"Deny without Action":    withStatement(`{"Sid": "X", "Effect": "Deny", "Principal": "*", "Resource": "*"}`),
		"Deny with every member": withStatement(`{"Sid": "X", "Effect": "Deny", "NotPrincipal": {"AWS": "arn:aws:iam::111122223333:role/parent"}, "NotAction": "kms:DescribeKey", "NotResource": "x", "Condition": {"Bool": {"aws:SecureTransport": "false"}}}`),
	} {
		if got, why := policyLock(p, "AWS_KMS", false); got != backend.KeyLockLocked {
			t.Errorf("%s: %s %q, want locked", name, got, why)
		}
	}
}

// The key policy both Terraform files write has only member names the
// lock check knows: the names at the top level of key_policy and in its
// statements, read from the text.
func TestTerraformPolicyMemberNames(t *testing.T) {
	member := regexp.MustCompile(`^( +)([A-Za-z]+) *= `)
	for _, name := range []string{"main.tf", filepath.Join("target", "main.tf")} {
		b, err := os.ReadFile(filepath.Join("..", "deploy", name))
		if err != nil {
			t.Fatal(err)
		}
		_, block, ok := strings.Cut(string(b), "  key_policy = jsonencode({\n")
		if !ok {
			t.Fatalf("%s: no key_policy", name)
		}
		block, _, ok = strings.Cut(block, "\n  })\n")
		if !ok {
			t.Fatalf("%s: no end of key_policy", name)
		}
		var top, stmt []string
		for _, line := range strings.Split(block, "\n") {
			m := member.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			switch len(m[1]) {
			case 4:
				top = append(top, m[2])
			case 8:
				stmt = append(stmt, m[2])
			}
		}
		if !slices.Contains(top, "Statement") || !slices.Contains(stmt, "Action") || !slices.Contains(stmt, "Effect") {
			t.Fatalf("%s: the key_policy layout changed: top %q, statements %q", name, top, stmt)
		}
		for _, n := range top {
			if !slices.Contains(policyTopNames, n) {
				t.Errorf("%s: top-level member %q", name, n)
			}
		}
		for _, n := range stmt {
			if !slices.Contains(statementNames, n) {
				t.Errorf("%s: statement member %q", name, n)
			}
		}
	}
}
