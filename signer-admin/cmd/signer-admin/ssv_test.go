package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/lidofinance/tee-signer/governance/importorder"
	"github.com/lidofinance/tee-signer/governance/runnerchain"
	"github.com/lidofinance/tee-signer/signer-admin/internal/blstest"
	"github.com/lidofinance/tee-signer/signer-core/core"
	"github.com/lidofinance/tee-signer/signer-core/software"
	cloud "github.com/lidofinance/tee-signer/signer-protocol"
)

// ssvCluster is an SSV cluster made here: validators split 3 of 4 with
// share i at operator ids[i], the operators' RSA keys, and the keyshares
// file that encrypts each share to its operator.
type ssvCluster struct {
	ids     []uint64
	groups  []cloud.Pubkey
	sks     [][32]byte
	secrets [][][32]byte
	ops     []*rsa.PrivateKey
}

// ssvOwner owns the test clusters: an address with letters of both cases
// in its EIP-55 form. Validator v is registered at owner nonce v.
const ssvOwner = "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359"

func newSSVCluster(t *testing.T, vals int, ids ...uint64) *ssvCluster {
	t.Helper()
	c := &ssvCluster{ids: ids}
	for range vals {
		sk, err := software.NewSecret()
		if err != nil {
			t.Fatal(err)
		}
		pk, err := core.PubkeyOf(sk)
		if err != nil {
			t.Fatal(err)
		}
		shares, _, err := software.SplitAt(sk, 3, ids)
		if err != nil {
			t.Fatal(err)
		}
		var secs [][32]byte
		for _, s := range shares {
			secs = append(secs, s.Secret)
		}
		c.groups, c.sks, c.secrets = append(c.groups, pk), append(c.sks, sk), append(c.secrets, secs)
	}
	for range ids {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		c.ops = append(c.ops, k)
	}
	return c
}

func (c *ssvCluster) sharePub(t *testing.T, v, i int) cloud.Pubkey {
	t.Helper()
	pk, err := core.PubkeyOf(c.secrets[v][i])
	if err != nil {
		t.Fatal(err)
	}
	return pk
}

// keyshares writes the keyshares file as ssv-keys does, owned by
// ssvOwner; change, if set, edits each validator's shares data first.
func (c *ssvCluster) keyshares(t *testing.T, path string, change func(data []byte)) string {
	t.Helper()
	return c.keysharesOwned(t, path, strings.ToLower(ssvOwner), 0, change)
}

// keysharesOwned is keyshares with the file's owner address and the nonce
// of validator 0; the signatures are over ssvOwner and nonces from 0.
func (c *ssvCluster) keysharesOwned(t *testing.T, path, owner string, nonce uint64, change func(data []byte)) string {
	t.Helper()
	var shares []any
	for v := range c.groups {
		msg, err := ownerMessage(ssvOwner, uint64(v))
		if err != nil {
			t.Fatal(err)
		}
		sig := blstest.Sign(c.sks[v], msg)
		data := slices.Clone(sig[:])
		for i := range c.ids {
			pk := c.sharePub(t, v, i)
			data = append(data, pk[:]...)
		}
		for i := range c.ids {
			data = append(data, c.encrypt(t, i, fmt.Appendf(nil, "0x%x", c.secrets[v][i]))...)
		}
		if change != nil {
			change(data)
		}
		shares = append(shares, map[string]any{
			"data": map[string]any{"ownerNonce": nonce + uint64(v), "ownerAddress": owner, "publicKey": c.groups[v].String()},
			"payload": map[string]any{
				"publicKey": c.groups[v].String(), "operatorIds": c.ids, "sharesData": fmt.Sprintf("0x%x", data)}})
	}
	return writeJSONFile(t, path, map[string]any{"version": "v1.1.0", "shares": shares})
}

// encrypt is plain encrypted to operator i's key, as a share is.
func (c *ssvCluster) encrypt(t *testing.T, i int, plain []byte) []byte {
	t.Helper()
	ct, err := rsa.EncryptPKCS1v15(rand.Reader, &c.ops[i].PublicKey, plain)
	if err != nil {
		t.Fatal(err)
	}
	return ct
}

// opKeyFile writes operator i's key as ssv-node's unencrypted form.
func (c *ssvCluster) opKeyFile(t *testing.T, path string, i int) string {
	t.Helper()
	p := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(c.ops[i])})
	if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(p)), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// opKeystoreFile writes operator i's key as ssv-node's encrypted keystore
// (keystorev4 crypto at the top level over the PEM) and its password file.
func (c *ssvCluster) opKeystoreFile(t *testing.T, path string, i int) (string, string) {
	t.Helper()
	pemKey := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(c.ops[i])})
	salt, iv := make([]byte, 32), make([]byte, 16)
	rand.Read(salt)
	rand.Read(iv)
	dk, err := pbkdf2.Key(sha256.New, "op-password", salt, 1024, 32)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := aes.NewCipher(dk[:16])
	ct := make([]byte, len(pemKey))
	cipher.NewCTR(blk, iv).XORKeyStream(ct, pemKey)
	sum := sha256.Sum256(append(slices.Clone(dk[16:]), ct...))
	pub, err := x509.MarshalPKIXPublicKey(&c.ops[i].PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	writeJSONFile(t, path, map[string]any{
		"kdf":      map[string]any{"function": "pbkdf2", "params": map[string]any{"dklen": 32, "c": 1024, "prf": "hmac-sha256", "salt": hex.EncodeToString(salt)}, "message": ""},
		"checksum": map[string]any{"function": "sha256", "params": map[string]any{}, "message": hex.EncodeToString(sum[:])},
		"cipher":   map[string]any{"function": "aes-128-ctr", "params": map[string]any{"iv": hex.EncodeToString(iv)}, "message": hex.EncodeToString(ct)},
		"pubkey":   operatorPublicText(pub),
	})
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	pw := writeFile(t, path+".password", "op-password\n")
	if err := os.Chmod(pw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path, pw
}

// ssv-split checks a keyshares file and writes the split file of one
// operator, at operator IDs above n as on a live network. It takes no
// operator key and decrypts nothing: the operator's shares stay as the
// file holds them, for import -keyshares. A file that fails writes
// nothing.
func TestSSVSplit(t *testing.T) {
	dir := t.TempDir()
	c := newSSVCluster(t, 3, 501, 502, 503, 504)
	ks := c.keyshares(t, filepath.Join(dir, "keyshares.json"), nil)
	splitPath := filepath.Join(dir, "split.json")
	wantIn(t, mustTool(t, "ssv-split", "-keyshares", ks, "-operator-id", "502", "-signer", "d1", "-out", splitPath),
		"3 validators of operator 502, 3 of 4", "every owner signature is the validator key's", "no secret")
	sf, err := readSplit(splitPath)
	if err != nil || sf.Shares["d1"] != 502 || len(sf.Validators) != 3 || sf.Validators[1].Pubkey != c.groups[1] {
		t.Fatalf("split: %+v, %v", sf, err)
	}
	if raw := mustRead(t, splitPath); strings.Contains(string(raw), "enc") || len(raw) > 4096 {
		t.Fatalf("the split file holds more than the commitments:\n%s", raw)
	}
	// The shares of the import: operator 502's, still encrypted to its key.
	shares, err := ssvShares(ks, 502)
	if err != nil || len(shares) != 3 || shares[0].pubkey != c.groups[0] || shares[0].sharePub != c.sharePub(t, 0, 1) ||
		shares[0].markKey != shares[0].sharePub || shares[0].secret != [32]byte{} {
		t.Fatalf("shares of operator 502: %+v, %v", shares, err)
	}
	plain, err := rsa.DecryptPKCS1v15(nil, c.ops[1], shares[2].enc)
	if err != nil || string(plain) != fmt.Sprintf("0x%x", c.secrets[2][1]) {
		t.Fatalf("share 2 of operator 502 is not the file's ciphertext: %v", err)
	}
	if _, err := rsa.DecryptPKCS1v15(nil, c.ops[2], shares[2].enc); err == nil {
		t.Fatal("operator 503's key opens operator 502's share")
	}

	edit := func(name string, change func(payload, data map[string]any)) string {
		var f struct{ Shares []map[string]map[string]any }
		if err := json.Unmarshal(mustRead(t, ks), &f); err != nil {
			t.Fatal(err)
		}
		change(f.Shares[1]["payload"], f.Shares[1]["data"])
		return writeJSONFile(t, filepath.Join(dir, name+".json"), map[string]any{"shares": f.Shares})
	}
	var f struct{ Shares []any }
	if err := json.Unmarshal(mustRead(t, ks), &f); err != nil {
		t.Fatal(err)
	}
	twice := writeJSONFile(t, filepath.Join(dir, "twice.json"), map[string]any{"shares": append(f.Shares, f.Shares[0])})
	ids16 := make([]uint64, 16)
	for i := range ids16 {
		ids16[i] = uint64(495 + i)
	}
	sharesData := func(p map[string]any) string { return p["sharesData"].(string) }
	for _, x := range []struct {
		name, file, want string
	}{
		{"a share key off the polynomial", c.keyshares(t, filepath.Join(dir, "bad.json"), func(data []byte) { data[96+48*3+5] ^= 1 }), "not on the polynomial"},
		{"a validator listed twice", twice, "listed twice"},
		{"more than 13 operators", edit("16", func(p, _ map[string]any) { p["operatorIds"] = ids16 }), "validator 2: operator IDs"},
		{"operator IDs out of order", edit("order", func(p, _ map[string]any) { p["operatorIds"] = []uint64{501, 503, 502, 504} }), "want 4, 7, 10 or 13 distinct IDs above 0, ascending"},
		{"an operator ID twice", edit("dup", func(p, _ map[string]any) { p["operatorIds"] = []uint64{501, 502, 502, 504} }), "distinct IDs"},
		{"an operator ID of 0", edit("zero", func(p, _ map[string]any) { p["operatorIds"] = []uint64{0, 502, 503, 504} }), "IDs above 0"},
		{"five operators", edit("five", func(p, _ map[string]any) { p["operatorIds"] = []uint64{501, 502, 503, 504, 505} }), "want 4, 7, 10 or 13"},
		{"a cluster of another size", edit("seven", func(p, _ map[string]any) { p["operatorIds"] = []uint64{501, 502, 503, 504, 505, 506, 507} }), "run ssv-split per cluster size"},
		{"shares data that is not hex", edit("nothex", func(p, _ map[string]any) { p["sharesData"] = "0xzz" }), "sharesData: want hex"},
		{"shares data cut short", edit("short", func(p, _ map[string]any) { p["sharesData"] = sharesData(p)[:len(sharesData(p))-2] }), "bytes for 4 operators"},
		{"shares data with no shares", edit("empty", func(p, _ map[string]any) { p["sharesData"] = sharesData(p)[:2+2*(96+48*4)] }), "bytes for 4 operators"},
		{"a signature of another key", c.keyshares(t, filepath.Join(dir, "sig.json"), func(data []byte) { data[40] ^= 1 }), "is not the validator key's over owner"},
		{"another owner", c.keysharesOwned(t, filepath.Join(dir, "owner.json"), "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", 0, nil), "an SSV node would skip this registration"},
		{"another owner nonce", c.keysharesOwned(t, filepath.Join(dir, "nonce.json"), ssvOwner, 7, nil), "and nonce 7"},
		{"an owner address that is not one", edit("addr", func(_, d map[string]any) { d["ownerAddress"] = "0x1234" }), "ownerAddress: want an address of 20 bytes of hex"},
		{"no owner", edit("noowner", func(_, d map[string]any) { delete(d, "ownerAddress") }), "no data.ownerAddress and data.ownerNonce"},
		{"no owner nonce", edit("nononce", func(_, d map[string]any) { delete(d, "ownerNonce") }), "no data.ownerAddress and data.ownerNonce"},
	} {
		out := filepath.Join(t.TempDir(), "split.json")
		wantIn(t, failTool(t, "ssv-split", "-keyshares", x.file, "-operator-id", "502", "-signer", "d1", "-out", out), x.want)
		if _, err := os.Stat(out); err == nil {
			t.Fatalf("%s: %s written", x.name, out)
		}
	}
	wantIn(t, failTool(t, "ssv-split", "-keyshares", ks, "-operator-id", "9", "-signer", "d1", "-out", filepath.Join(dir, "none.json")), "no validator of operator 9")
	// The decryption left ssv-split with its flags.
	wantIn(t, failTool(t, "ssv-split", "-keyshares", ks, "-operator-id", "502", "-signer", "d1", "-operator-key", "op.key"), "flag provided but not defined")
}

// The address the validator key signs is in EIP-55 case, whatever case
// the keyshares file has (the vectors of EIP-55).
func TestEIP55(t *testing.T) {
	for _, want := range []string{
		"0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
		"0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB", "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
	} {
		for _, in := range []string{want, strings.ToLower(want), strings.ToUpper(want[2:])} {
			if got, err := eip55(in); err != nil || got != want {
				t.Fatalf("eip55(%s) = %s, %v, want %s", in, got, err, want)
			}
		}
	}
	for _, bad := range []string{"", "0x", "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAe", "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAedzz"} {
		if _, err := eip55(bad); err == nil {
			t.Fatalf("eip55(%q) passed", bad)
		}
	}
}

// The operator key of ssv-operator-key: ssv-node's unencrypted form or its
// encrypted keystore with a password file that only its owner reads.
func TestSSVOperatorKeyFile(t *testing.T) {
	dir := t.TempDir()
	c := newSSVCluster(t, 1, 501, 502, 503, 504)
	key := c.opKeyFile(t, filepath.Join(dir, "op502.key"), 1)
	ksKey, pw := c.opKeystoreFile(t, filepath.Join(dir, "op502.json"), 1)
	for _, f := range [][2]string{{key, ""}, {ksKey, pw}} {
		k, der, err := readOperatorKey(f[0], f[1])
		if err != nil || !k.Equal(c.ops[1]) || string(der) != string(x509.MarshalPKCS1PrivateKey(c.ops[1])) {
			t.Fatalf("%s: %v", f[0], err)
		}
	}
	wrongPw := writeFile(t, filepath.Join(dir, "wrong.password"), "wrong\n")
	if err := os.Chmod(wrongPw, 0o600); err != nil {
		t.Fatal(err)
	}
	openPw := writeFile(t, filepath.Join(dir, "open.password"), "op-password\n")
	for _, x := range []struct{ name, pw, want string }{
		{"a wrong keystore password", wrongPw, "checksum mismatch"},
		{"a password file others can read", openPw, "chmod 600"},
		{"a keystore without its password", "", "-password-file is required"},
	} {
		if _, _, err := readOperatorKey(ksKey, x.pw); err == nil || !strings.Contains(err.Error(), x.want) {
			t.Fatalf("%s: %v, want %q", x.name, err, x.want)
		}
	}
}

// newSSVFakeCluster is a fake cluster whose setups say
// signing_mode = ssv_share.
func newSSVFakeCluster(t *testing.T) *fakeCluster {
	t.Helper()
	return newFakeClusterEdit(t, runnerchain.Mainnet, 0, "", func(s string) string {
		return strings.Replace(s, "signing_mode = threshold", "signing_mode = ssv_share", 1)
	})
}

// import-draft for an ssv_share signer takes the split of ssv-split, at an
// operator ID above n, with -keyshares in place of -lock: the order is
// version 2, for that operator ID. A dv_share signer takes no index above
// n, and no keyshares file.
func TestSSVImportDraft(t *testing.T) {
	fc := newSSVFakeCluster(t)
	c := newSSVCluster(t, 2, 501, 502, 503, 504)
	ks := c.keyshares(t, fc.path("keyshares.json"), nil)
	splitPath := fc.path("split.json")
	mustTool(t, "ssv-split", "-keyshares", ks, "-operator-id", "502", "-signer", "s2", "-out", splitPath)
	body := fc.path("import.bin")
	draft := []string{"import-draft", "-cluster", fc.cluster, "-signer", "s2", "-split", splitPath, "-out", body}
	wantIn(t, failTool(t, append(draft, "-yes")...), "s2: an ssv_share signer: -keyshares is required")
	other := newSSVCluster(t, 1, 501, 502, 503, 504).keyshares(t, fc.path("other.json"), nil)
	wantIn(t, failTool(t, append(draft, "-keyshares", other, "-yes")...), "is not in")
	res := mustTool(t, append(draft, "-keyshares", ks, "-yes")...)
	wantIn(t, res, "share 502 of each is the keyshares file's public share", "2 validators, 3 of 4, share index 502")
	b, err := importorder.DecodeBody(mustRead(t, body))
	if err != nil || b.ShareIndex != 502 || b.T != 3 || b.N != 4 || len(b.Validators) != 2 {
		t.Fatalf("order: %+v, %v", b, err)
	}

	dv := newDVFakeBare(t, "ci-test")
	var m map[string]any
	if err := json.Unmarshal(mustRead(t, dv.split), &m); err != nil {
		t.Fatal(err)
	}
	m["shares"] = map[string]uint64{"s1": 1, "s2": 502}
	high := writeJSONFile(t, dv.fc.path("high.json"), m)
	wantIn(t, failTool(t, "import-draft", "-cluster", dv.fc.cluster, "-signer", "s1", "-split", high, "-lock", dv.lock, "-yes", "-out", body),
		"s2: share index 502, want 1 to 4")
	wantIn(t, failTool(t, "import-draft", "-cluster", dv.fc.cluster, "-signer", "s1", "-split", dv.split, "-keyshares", ks, "-yes", "-out", body),
		"s1: a dv_share signer: -lock is required")
}

// ssvPartials writes the partial exit (epoch, index) of validator v that
// each operator of c at the positions at signs with its own signer, in the
// form of exit -partial-out, named op<ID>, and returns the files.
func ssvPartials(t *testing.T, cfg core.Config, c *ssvCluster, dir string, v int, index, epoch uint64, at ...int) []string {
	t.Helper()
	g := c.groups[v]
	msg := &cloud.VoluntaryExit{Epoch: epoch, ValidatorIndex: index}
	domain := cloud.ComputeDomain(cloud.DomainVoluntaryExit, cfg.VoluntaryExitForkVersion, cfg.GenesisValidatorsRoot)
	var files []string
	for _, i := range at {
		s, err := core.NewSigner(cfg, 1, 0, software.NewMemHooks())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
		if _, err := s.AddValidator(c.sharePub(t, v, i), c.secrets[v][i], index, nil); err != nil {
			t.Fatal(err)
		}
		sig, err := s.Sign(cloud.SignRequest{Pubkey: c.sharePub(t, v, i), Message: msg, Domain: domain})
		if err != nil {
			t.Fatal(err)
		}
		name := fmt.Sprintf("op%d", c.ids[i])
		files = append(files, writeJSONFile(t, filepath.Join(dir, name+"-"+g.String()+".json"), exitPartials{
			Pubkey: g, ValidatorIndex: index, Epoch: epoch, VoluntaryExitForkVersion: cfg.VoluntaryExitForkVersion,
			GenesisValidatorsRoot: cfg.GenesisValidatorsRoot, Partials: []exitPartialSig{{Signer: name, ShareIndex: c.ids[i], Signature: sig}}}))
	}
	return files
}

// allOperators writes a copy of the split file at path whose shares name
// each operator's signer with its operator ID: exit-combine takes a
// partial of a signer the split names, at its index.
func allOperators(t *testing.T, path, out string, shares map[string]uint64) string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(mustRead(t, path), &m); err != nil {
		t.Fatal(err)
	}
	m["shares"] = shares
	return writeJSONFile(t, out, m)
}

// checkExit checks that the beacon API body at path is the exit (epoch,
// index) of g and verifies under g in the chain's exit domain.
func checkExit(t *testing.T, path string, g cloud.Pubkey, epoch, index uint64, fork cloud.Version, gvr cloud.Root) {
	t.Helper()
	var body exitJSON
	if err := json.Unmarshal(mustRead(t, path), &body); err != nil {
		t.Fatal(err)
	}
	var sig cloud.Signature
	_, root, err := exitRoot(&cloud.VoluntaryExit{Epoch: epoch, ValidatorIndex: index}, fork, gvr)
	if err != nil || sig.UnmarshalText([]byte(body.Signature)) != nil || body.Message.ValidatorIndex != fmt.Sprint(index) ||
		body.Message.Epoch != fmt.Sprint(epoch) || !core.Verify(g, root, sig) {
		t.Fatalf("%s: not the exit of %s at index %d, epoch %d: %v", path, g, index, epoch, err)
	}
}

// The exit of an SSV validator takes the route of a threshold split, with
// no command of its own: three fake ssv_share runners s1, s2, s3 hold the
// shares of operators 501, 502 and 503 (3 of 4), each operator writes its
// partial with exit -partial-out and its own ssv-split file, and
// exit-combine takes t of them with a split file that names every
// operator's signer.
func TestSSVExit(t *testing.T) {
	fc := newSSVFakeCluster(t)
	c := newSSVCluster(t, 2, 501, 502, 503, 504)
	ks := c.keyshares(t, fc.path("keyshares.json"), nil)
	ch := dvChains["ci-test"]
	cfg := software.DevConfig(uint64(genesisTime()), secondsPerSlot, slotsPerEpoch)
	copy(cfg.GenesisValidatorsRoot[:], mustHex(t, ch[1]))
	copy(cfg.VoluntaryExitForkVersion[:], mustHex(t, ch[2]))
	splits := map[string]string{}
	all := map[string]uint64{}
	for i, name := range names {
		splits[name], all[name] = fc.path(name+".split.json"), c.ids[i]
		mustTool(t, "ssv-split", "-keyshares", ks, "-operator-id", fmt.Sprint(c.ids[i]), "-signer", name, "-out", splits[name])
		s, err := core.NewSigner(cfg, 16, 0, software.NewMemHooks())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
		for v := range c.groups {
			k, err := s.AddValidator(c.sharePub(t, v, i), c.secrets[v][i], uint64(100+v), nil)
			if err != nil {
				t.Fatal(err)
			}
			fc.runners[name].SetSigner(k, s.Sign)
		}
	}
	combined := allOperators(t, splits["s2"], fc.path("all.json"), all)
	for v, g := range c.groups {
		index := fmt.Sprint(100 + v)
		var files []string
		for _, name := range names {
			p := fc.path(name + "-" + g.String() + ".json")
			wantIn(t, mustTool(t, "exit", "-cluster", fc.cluster, "-signers", name, "-split", splits[name], "-pubkey", g.String(),
				"-index", index, "-epoch", "1", "-partial-out", p), p)
			files = append(files, p)
		}
		out := fc.path("exit-" + g.String() + ".json")
		combine := []string{"exit-combine", "-split", combined, "-out", out}
		// Below t, and an operator's own split file, which names only it.
		wantIn(t, failTool(t, append(combine, files[0], files[1], files[1])...), "2 partial exits verify, 3 needed")
		wantIn(t, failTool(t, "exit-combine", "-split", splits["s2"], "-out", out, files[0], files[1], files[2]), "share index 501 is not the index of s1")
		wantIn(t, mustTool(t, append(combine, files...)...), "the signature verifies")
		checkExit(t, out, g, 1, uint64(100+v), cfg.VoluntaryExitForkVersion, cfg.GenesisValidatorsRoot)
	}
}
