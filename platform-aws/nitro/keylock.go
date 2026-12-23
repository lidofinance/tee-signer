package nitro

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"

	"github.com/lidofinance/tee-signer/signer-protocol"
)

// lockActions are the KMS actions no principal of a locked key policy may
// have:
// with any of them someone can change the policy, hand out the key by a
// grant, put in key material they know, or copy the key to another
// region. The alias actions are here too: a setup may name the key by
// alias, and a principal that can point that alias at another key moves
// the runner's next start to a key with another policy. So are
// ScheduleKeyDeletion and DisableKey: once the policy is locked nobody
// can enable the key again, so either one loses every share sealed under
// it. A wildcard that covers one of them (kms:*, *, kms:Put*) counts too.
var lockActions = []string{"kms:PutKeyPolicy", "kms:CreateGrant", "kms:ImportKeyMaterial", "kms:ReplicateKey",
	"kms:CreateAlias", "kms:UpdateAlias", "kms:DeleteAlias", "kms:ScheduleKeyDeletion", "kms:DisableKey"}

// keyActions are the KMS actions that give out key material or move it
// under another key (RBRNIT-01). A locked policy allows them only to a
// Nitro enclave of a named image: an Allow of one of them needs literal
// kms:RecipientAttestation:PCR0, PCR1 and PCR2 conditions (enclaveBinding). GenerateDataKey*
// without plaintext is not here: its answer holds no plaintext.
var keyActions = []string{"kms:Decrypt", "kms:GenerateDataKey", "kms:GenerateDataKeyPair", "kms:ReEncryptFrom", "kms:ReEncryptTo"}

// encryptAction makes a blob of a key the caller knows. A locked policy
// allows it only to the enclave, or only under the record credentials'
// encryption context (recordCredsOnly): a blob under the sealing or mark
// log context would plant a key the caller knows (nitro.go, "contexts").
const encryptAction = "kms:Encrypt"

// policyLock decides whether a KMS key is locked from what KeyRule read:
// the key policy text, the key's Origin and MultiRegion. The key is locked
// when its material was made inside KMS (Origin AWS_KMS), it has no
// replicas in other regions, no Allow statement of the policy grants any
// principal one of lockActions, every Allow of one of keyActions is bound
// to an enclave (enclaveBinding), and every other Allow of Encrypt holds to
// the record credentials' context (recordCredsOnly). Conditions do not count for
// lockActions: a grant under a condition is still a grant. Deny statements only take away, so they
// are skipped. A policy that does not parse is not locked. Grants that
// already exist on the key are not in the policy: KeyRule reads them and
// grantLock decides on them (AWS-KMS-01).
//
// The policy must also keep to these rules, or the key is not locked.
// Every member name and string value is printable ASCII
// (checkPolicyASCII). Every member name is one the check knows
// (policyTopNames, statementNames), and the policy has at least one
// statement. Every Effect is exactly Allow or Deny. An Allow names at
// least one Action, each a plain pattern (actionPattern), and has no
// NotAction, NotPrincipal or NotResource. The deploy's policy keeps to
// them (kms-key-policy.json.tmpl, main.tf, target/main.tf).
func policyLock(policy, origin string, multiRegion bool) (backend.KeyLock, string) {
	switch {
	case origin != "AWS_KMS":
		return backend.KeyLockNotLocked, fmt.Sprintf("key origin %s, not AWS_KMS: the key material may be known outside KMS", origin)
	case multiRegion:
		return backend.KeyLockNotLocked, "the key is a multi-Region key: replicas in other regions have their own policies"
	}
	stmts, err := parseStatements(policy)
	if err != nil {
		return backend.KeyLockNotLocked, err.Error()
	}
	for i, s := range stmts {
		name := s.Sid
		if name == "" {
			name = fmt.Sprintf("number %d", i+1)
		}
		switch s.Effect {
		case "Deny":
			continue
		case "Allow":
		default:
			return backend.KeyLockNotLocked, fmt.Sprintf("statement %s has the Effect %q, not exactly Allow or Deny", name, s.Effect)
		}
		for _, a := range s.Action {
			if !actionPattern.MatchString(a) {
				return backend.KeyLockNotLocked, fmt.Sprintf("statement %s has the Action %q, which is not a plain action pattern (service:Name with * and ?)", name, a)
			}
		}
		if el := s.notElement(); el != "" {
			return backend.KeyLockNotLocked, fmt.Sprintf("statement %s is an Allow with %s: a locked key policy names what it allows", name, el)
		}
		if len(s.Action) == 0 {
			return backend.KeyLockNotLocked, fmt.Sprintf("statement %s is an Allow with no Action: a locked key policy names what it allows", name)
		}
		for _, a := range lockActions {
			if s.grants(a) {
				return backend.KeyLockNotLocked, fmt.Sprintf("statement %s allows %s", name, a)
			}
		}
		bound, bad := s.enclaveBinding()
		if bad != "" {
			return backend.KeyLockNotLocked, fmt.Sprintf("statement %s: %s", name, bad)
		}
		if bound {
			continue
		}
		for _, a := range keyActions {
			if s.grants(a) {
				return backend.KeyLockNotLocked, fmt.Sprintf("statement %s allows %s without literal kms:RecipientAttestation:PCR0, PCR1 and PCR2 conditions: "+
					"a principal outside the enclave, or an enclave of another image, gets the key", name, a)
			}
		}
		if s.grants(encryptAction) && !s.recordCredsOnly() {
			return backend.KeyLockNotLocked, fmt.Sprintf("statement %s allows %s under other encryption contexts than {%s: %s}: a principal outside the enclave can plant a sealing or mark log key",
				name, encryptAction, ctxPurpose, purposeRecordCreds)
		}
	}
	return backend.KeyLockLocked, ""
}

// policyTopNames and statementNames are the member names of a key policy
// and of one statement. A policy with any other name, or with one of
// these in another spelling, is not locked.
var (
	policyTopNames = []string{"Version", "Id", "Statement"}
	statementNames = []string{"Sid", "Effect", "Principal", "NotPrincipal", "Action", "NotAction", "Resource", "NotResource", "Condition"}
)

// unknownMember is the first name of obj, in sorted order, that is not in
// names, exactly as written.
func unknownMember(obj map[string]json.RawMessage, names []string) (string, bool) {
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if !slices.Contains(names, k) {
			return k, true
		}
	}
	return "", false
}

// parseStatements reads the Statement list of a key policy (one statement
// not in a list counts too), after checkPolicyASCII and checkPolicyMembers.
// It refuses a member name outside policyTopNames and statementNames, and
// a policy without a statement.
func parseStatements(policy string) ([]keyPolicyStatement, error) {
	if err := checkPolicyASCII([]byte(policy)); err != nil {
		return nil, err
	}
	if err := checkPolicyMembers([]byte(policy)); err != nil {
		return nil, fmt.Errorf("the key policy does not parse: %v", err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal([]byte(policy), &doc); err != nil {
		return nil, fmt.Errorf("the key policy does not parse: %v", err)
	}
	if k, bad := unknownMember(doc, policyTopNames); bad {
		return nil, fmt.Errorf("the key policy has the member %q at the top level: a locked key policy has only %s there", k, strings.Join(policyTopNames, ", "))
	}
	var raws []json.RawMessage
	if err := json.Unmarshal(doc["Statement"], &raws); err != nil {
		raws = []json.RawMessage{doc["Statement"]}
	}
	if len(raws) == 0 {
		return nil, errors.New("the key policy has no statement")
	}
	stmts := make([]keyPolicyStatement, len(raws))
	for i, raw := range raws {
		var members map[string]json.RawMessage
		if err := json.Unmarshal(raw, &members); err != nil || members == nil {
			return nil, fmt.Errorf("the key policy's Statement does not parse: statement number %d is not an object", i+1)
		}
		if k, bad := unknownMember(members, statementNames); bad {
			return nil, fmt.Errorf("statement number %d has the member %q: a statement of a locked key policy has only %s", i+1, k, strings.Join(statementNames, ", "))
		}
		if err := json.Unmarshal(raw, &stmts[i]); err != nil {
			return nil, fmt.Errorf("the key policy's Statement does not parse: %v", err)
		}
	}
	return stmts, nil
}

// policyImages is the set of images a locked key policy releases the key
// to: the PCR0 values (48 bytes each, sorted, no repeats) that every
// enclave-bound Allow of one of keyActions or of Encrypt names under
// StringEquals or StringEqualsIgnoreCase, by kms:RecipientAttestation:PCR0
// or ImageSha384, which AWS documents as equal to PCR0. PCR0 is the hash
// of the whole image file, so it names the image; PCR1 and PCR2 of
// different images do not combine into a real one. The runner compares
// the set with allowed_image_measurements in force (tee-signer
// keyruleimages.go): a locked policy may name an image the approvers
// never listed, such as a second image in a two-value PCR0 list
// (prev_pcrs in platform-aws/deploy/main.tf), and that image would open
// every sealed share. Only call it on a policy policyLock found locked:
// every statement with a key action is then bound, and every value is 96
// hex digits.
func policyImages(policy string) [][]byte {
	stmts, err := parseStatements(policy)
	if err != nil {
		return nil
	}
	var ids [][]byte
	for _, s := range stmts {
		if s.Effect != "Allow" {
			continue
		}
		if bound, _ := s.enclaveBinding(); !bound {
			continue
		}
		if !s.grants(encryptAction) && !slices.ContainsFunc(keyActions, s.grants) {
			continue
		}
		ids = append(ids, s.imageIDs()...)
	}
	slices.SortFunc(ids, bytes.Compare)
	return slices.CompactFunc(ids, bytes.Equal)
}

// imageIDs are the PCR0 and ImageSha384 values the statement's
// StringEquals and StringEqualsIgnoreCase conditions name, decoded from
// hex in any case. A value that is not 48 bytes of hex is skipped.
func (s keyPolicyStatement) imageIDs() [][]byte {
	var ids [][]byte
	for op, keys := range s.Condition {
		if !asciiEqualFold(op, "StringEquals") && !asciiEqualFold(op, "StringEqualsIgnoreCase") {
			continue
		}
		for k, raw := range keys {
			name, ok := strings.CutPrefix(asciiLower(k), recipientPrefix)
			if !ok || (name != "pcr0" && name != "imagesha384") {
				continue
			}
			var vals stringOrList
			if json.Unmarshal(raw, &vals) != nil {
				continue
			}
			for _, v := range vals {
				if b, err := hex.DecodeString(v); err == nil && len(b) == 48 {
					ids = append(ids, b)
				}
			}
		}
	}
	return ids
}

// policyNames are the policy element names policyLock reads or skips.
var policyNames = []string{"Version", "Id", "Statement", "Sid", "Effect", "Principal", "NotPrincipal",
	"Action", "NotAction", "Resource", "NotResource", "Condition"}

// actionPattern is an Action entry the lock check reads the way IAM does:
// "*", or a service prefix, a colon and a name of letters, digits, * and ?.
var actionPattern = regexp.MustCompile(`^(\*|[A-Za-z0-9-]+:[A-Za-z0-9*?]+)$`)

// checkPolicyASCII refuses a policy with a character outside printable
// ASCII (U+0020 to U+007E) in a member name or a string value, at any
// depth. It reads the decoded strings, so a JSON escape counts as the
// character it names. Bytes that are not UTF-8 decode to U+FFFD and are
// refused too. The policy of a locked key is printable ASCII only, and
// the names below compare by ASCII letters only (asciiLower,
// asciiEqualFold).
//
// A text that is not JSON passes: checkPolicyMembers reports it.
func checkPolicyASCII(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	for {
		t, err := dec.Token()
		if err != nil {
			return nil
		}
		s, ok := t.(string)
		if !ok {
			continue
		}
		for _, r := range s {
			if r < 0x20 || r >= 0x7F {
				return fmt.Errorf("the key policy has the character %U, outside printable ASCII, in %+q: a locked key policy is printable ASCII only", r, s)
			}
		}
	}
}

// asciiLower is s with A to Z in lower case. Every other byte stays.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// asciiEqualFold reports whether a and b are equal when A to Z and a to z
// count as the same letters and every other byte compares as it is.
func asciiEqualFold(a, b string) bool {
	return asciiLower(a) == asciiLower(b)
}

// checkPolicyMembers refuses a member that appears twice in one object, at
// any depth, also when the two differ only in case, and a member that
// matches a policy element name only in case. encoding/json takes the last
// duplicate and matches names in any case; KMS may read such a policy
// another way.
func checkPolicyMembers(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	var walk func(depth int) error
	walk = func(depth int) error {
		if depth > 32 {
			return fmt.Errorf("JSON nested too deep")
		}
		t, err := dec.Token()
		if err != nil {
			return err
		}
		if t != json.Delim('{') && t != json.Delim('[') {
			return nil
		}
		seen := map[string]bool{}
		for dec.More() {
			if t == json.Delim('{') {
				kt, err := dec.Token()
				if err != nil {
					return err
				}
				k := kt.(string)
				if seen[asciiLower(k)] {
					return fmt.Errorf("member %q appears twice", k)
				}
				seen[asciiLower(k)] = true
				for _, n := range policyNames {
					if asciiEqualFold(k, n) && k != n {
						return fmt.Errorf("member %q, want %q", k, n)
					}
				}
			}
			if err := walk(depth + 1); err != nil {
				return err
			}
		}
		_, err = dec.Token() // the closing '}' or ']'
		return err
	}
	return walk(0)
}

// keyPolicyStatement is the part of an IAM policy statement policyLock reads.
type keyPolicyStatement struct {
	Sid       string
	Effect    string
	Action    stringOrList
	NotAction stringOrList
	// Only whether the member is there counts (notElement).
	NotPrincipal json.RawMessage
	NotResource  json.RawMessage
	Condition    map[string]map[string]json.RawMessage
}

// notElement names the first of NotAction, NotPrincipal and NotResource
// the statement has, with any value (an empty list and null count), or ""
// when it has none.
func (s keyPolicyStatement) notElement() string {
	switch {
	case s.NotAction != nil:
		return "NotAction"
	case s.NotPrincipal != nil:
		return "NotPrincipal"
	case s.NotResource != nil:
		return "NotResource"
	}
	return ""
}

// recordCredsOnly reports whether the statement's condition fixes the
// encryption context's purpose to record-creds: a StringEquals test of
// kms:EncryptionContext:purpose with that one value.
func (s keyPolicyStatement) recordCredsOnly() bool {
	for op, keys := range s.Condition {
		if !asciiEqualFold(op, "StringEquals") {
			continue
		}
		for k, raw := range keys {
			if !asciiEqualFold(k, "kms:EncryptionContext:"+ctxPurpose) {
				continue
			}
			var vals stringOrList
			if json.Unmarshal(raw, &vals) == nil && len(vals) == 1 && vals[0] == purposeRecordCreds {
				return true
			}
		}
	}
	return false
}

// recipientPrefix starts the Nitro attestation condition keys of KMS.
const recipientPrefix = "kms:recipientattestation:"

// imagePCRs are the PCRs that name one enclave image (NREL-01): PCR0 the
// whole image, PCR1 the kernel and boot ramfs, PCR2 the application. PCR3
// (the parent's IAM role) and PCR8 (the signing certificate) do not: any
// image that role starts, or that certificate signs, matches them.
var imagePCRs = []string{"pcr0", "pcr1", "pcr2"}

// sha384Hex is a literal PCR or ImageSha384 value.
var sha384Hex = regexp.MustCompile(`^[0-9a-fA-F]{96}$`)

// zeroImageKeys are the recipient keys whose all-zero value is that of a
// debug-mode enclave: AWS documents that an enclave started with
// --debug-mode or --attach-console has PCRs of zeros only.
var zeroImageKeys = []string{"pcr0", "pcr1", "pcr2", "imagesha384"}

// enclaveBinding reports whether the statement's condition ties it to one
// Nitro enclave image: StringEquals or StringEqualsIgnoreCase tests of
// kms:RecipientAttestation:PCR0, PCR1 and PCR2 (NREL-01). KMS checks such
// a key only on a request with an attestation document (the Recipient
// parameter), so a request without one does not match. IfExists,
// StringLike and set operators do not count.
//
// bad is set when a kms:RecipientAttestation condition of the statement,
// under any operator, has a key other than PCR0 to PCR31 or ImageSha384,
// or a value that is not 96 hex digits. A policy variable such as
// ${aws:PrincipalTag/pcr0} is not 96 hex digits: IAM fills it in per
// request from state outside the key policy, so it fixes no image. bad is
// also set for an all-zero PCR0, PCR1, PCR2 or ImageSha384: those are the
// values of any debug-mode enclave, whose host can read its memory.
func (s keyPolicyStatement) enclaveBinding() (bound bool, bad string) {
	fixed := map[string]bool{}
	for op, keys := range s.Condition {
		exact := asciiEqualFold(op, "StringEquals") || asciiEqualFold(op, "StringEqualsIgnoreCase")
		for k, raw := range keys {
			lk := asciiLower(k)
			name, ok := strings.CutPrefix(lk, recipientPrefix)
			if !ok {
				continue
			}
			if !knownRecipientKey(name) {
				return false, fmt.Sprintf("condition key %s is not a Nitro PCR or ImageSha384", k)
			}
			var vals stringOrList
			if json.Unmarshal(raw, &vals) != nil || len(vals) == 0 {
				return false, fmt.Sprintf("condition %s on %s has no string values", op, k)
			}
			for _, v := range vals {
				if !sha384Hex.MatchString(v) {
					return false, fmt.Sprintf("condition %s on %s has the value %q, not 96 hex digits", op, k, v)
				}
				if strings.Trim(v, "0") == "" && slices.Contains(zeroImageKeys, name) {
					return false, fmt.Sprintf("condition %s on %s is all zeros, the value of a debug-mode enclave", op, k)
				}
			}
			if exact {
				fixed[name] = true
			}
		}
	}
	for _, p := range imagePCRs {
		if !fixed[p] {
			return false, ""
		}
	}
	return true, ""
}

// knownRecipientKey reports whether name (lower case, after the
// kms:RecipientAttestation: prefix) is a key KMS fills from a Nitro
// attestation document: imagesha384, or pcr0 to pcr31.
func knownRecipientKey(name string) bool {
	if name == "imagesha384" {
		return true
	}
	n, ok := strings.CutPrefix(name, "pcr")
	if !ok || n == "" || len(n) > 2 || (len(n) == 2 && n[0] == '0') {
		return false
	}
	i, err := strconv.Atoi(n)
	return err == nil && i >= 0 && i <= 31
}

// keyPolicyNamesLock is the lock of a key whose key policies have these
// names: locked only when the list is the one name "default". AWS RAM adds
// the AWS_RAM policy when someone shares the key, and a share can name
// principals of the same account. That policy can give key use that the
// default policy does not show, and it can give kms:PutKeyPolicy (the AWS
// managed permission AWSRAMPermissionKMSKeyLockoutResistant), so a shared
// key can have its default policy replaced. The runner refuses the policy
// by name and does not read it.
func keyPolicyNamesLock(names []string) (backend.KeyLock, string) {
	switch {
	case len(names) == 1 && names[0] == "default":
		return backend.KeyLockLocked, ""
	case slices.Contains(names, "AWS_RAM"):
		return backend.KeyLockNotLocked, fmt.Sprintf("the key has key policies %q: AWS_RAM (an AWS RAM share) can allow key use and kms:PutKeyPolicy that the default policy does not show", names)
	default:
		return backend.KeyLockNotLocked, fmt.Sprintf("the key has key policies %q: a locked key has the one policy \"default\"", names)
	}
}

// grantLock decides on the grants of a key whose policy is locked
// (AWS-KMS-01). A grant gives its grantee key use that the key policy does
// not show, and it stays in force after the policy is locked. KMS grant
// constraints (EncryptionContextEquals, EncryptionContextSubset,
// SourceArn) never name the recipient's attestation, so a grant of
// Decrypt or GenerateDataKey hands the key to a principal outside the
// enclave, and a grant of Encrypt lets one plant a sealing key. A locked
// key therefore has no grant listed. KMS grants are eventually
// consistent, with no documented bound: a grant made shortly before the
// read may not be listed yet, and the runner cannot tell it from none.
// The deploy rule closes that for mainnet: the key is created with its
// final, locked policy, so no principal could ever call CreateGrant
// (platform-aws/deploy/README.md).
func grantLock(grants []types.GrantListEntry) (backend.KeyLock, string) {
	if len(grants) == 0 {
		return backend.KeyLockLocked, ""
	}
	g := grants[0]
	ops := make([]string, len(g.Operations))
	for i, o := range g.Operations {
		ops[i] = string(o)
	}
	return backend.KeyLockNotLocked, fmt.Sprintf("the key has %d grant(s), for example %s to %s for %s: a grant is outside the key policy and cannot require the enclave as recipient",
		len(grants), aws.ToString(g.GrantId), aws.ToString(g.GranteePrincipal), strings.Join(ops, ","))
}

// grants reports whether an Allow statement covers action: Action names it
// (by a pattern), or NotAction is present and does not name it. policyLock
// refuses an Allow with NotAction before it asks, so that branch only
// keeps a call from elsewhere on the safe side.
func (s keyPolicyStatement) grants(action string) bool {
	if s.NotAction != nil {
		return !matchAny(s.NotAction, action)
	}
	return matchAny(s.Action, action)
}

// matchAny matches action against IAM action patterns: A to Z in any case
// (asciiLower; the policy is ASCII, checkPolicyASCII), with * and ? as
// wildcards.
func matchAny(patterns []string, action string) bool {
	for _, p := range patterns {
		// path.Match gives * and ? their IAM meaning here: action names
		// have no slash. A pattern with [ or \ matches nothing in IAM;
		// path.Match may read it as a class, so those count as literals.
		lp, la := asciiLower(p), asciiLower(action)
		if strings.ContainsAny(lp, `[\`) {
			if lp == la {
				return true
			}
			continue
		}
		if ok, err := path.Match(lp, la); err == nil && ok {
			return true
		}
	}
	return false
}

// stringOrList is an IAM field that holds one string or a list.
type stringOrList []string

func (l *stringOrList) UnmarshalJSON(b []byte) error {
	var one string
	if err := json.Unmarshal(b, &one); err == nil {
		*l = []string{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*l = many
	return nil
}
