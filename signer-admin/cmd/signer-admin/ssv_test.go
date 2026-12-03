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
	secrets [][][32]byte
	ops     []*rsa.PrivateKey
}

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
		c.groups, c.secrets = append(c.groups, pk), append(c.secrets, secs)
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

// keyshares writes the keyshares file; change, if set, edits each
// validator's shares data first.
func (c *ssvCluster) keyshares(t *testing.T, path string, change func(data []byte)) string {
	t.Helper()
	var shares []any
	for v := range c.groups {
		data := make([]byte, 96)
		for i := range c.ids {
			pk := c.sharePub(t, v, i)
			data = append(data, pk[:]...)
		}
		for i := range c.ids {
			ct, err := rsa.EncryptPKCS1v15(rand.Reader, &c.ops[i].PublicKey, fmt.Appendf(nil, "0x%x", c.secrets[v][i]))
			if err != nil {
				t.Fatal(err)
			}
			data = append(data, ct...)
		}
		if change != nil {
			change(data)
		}
		shares = append(shares, map[string]any{"payload": map[string]any{
			"publicKey": c.groups[v].String(), "operatorIds": c.ids, "sharesData": fmt.Sprintf("0x%x", data)}})
	}
	return writeJSONFile(t, path, map[string]any{"shares": shares})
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

// noSecretChecks lets ssv-split write its shares file outside tmpfs, with
// no swap whatever the test host has.
func noSecretChecks(t *testing.T, dir string) {
	t.Helper()
	oldFS, oldSwaps := splitOutFS, splitSwaps
	t.Cleanup(func() { splitOutFS, splitSwaps = oldFS, oldSwaps })
	splitOutFS = func(string) error { return nil }
	splitSwaps = writeFile(t, filepath.Join(dir, "swaps"), "Filename\tType\tSize\tUsed\tPriority\n")
}

// ssv-split checks a keyshares file and decrypts one operator's shares,
// from a PEM key or from ssv-node's encrypted keystore, at operator IDs
// above n as on a live network. A file that fails writes nothing.
func TestSSVSplit(t *testing.T) {
	dir := t.TempDir()
	noSecretChecks(t, dir)
	c := newSSVCluster(t, 3, 501, 502, 503, 504)
	ks := c.keyshares(t, filepath.Join(dir, "keyshares.json"), nil)
	key := c.opKeyFile(t, filepath.Join(dir, "op502.key"), 1)
	ksKey, pw := c.opKeystoreFile(t, filepath.Join(dir, "op502.json"), 1)
	for _, k := range [][]string{{"-operator-key", key}, {"-operator-key", ksKey, "-password-file", pw}} {
		splitPath, sharesPath := filepath.Join(t.TempDir(), "split.json"), filepath.Join(t.TempDir(), "shares.txt")
		args := append([]string{"ssv-split", "-keyshares", ks, "-operator-id", "502", "-signer", "d1", "-out", splitPath, "-shares", sharesPath}, k...)
		wantIn(t, mustTool(t, args...), "3 validators of operator 502, 3 of 4")
		sf, err := readSplit(splitPath)
		if err != nil || sf.Shares["d1"] != 502 || len(sf.Validators) != 3 || sf.Validators[1].Pubkey != c.groups[1] {
			t.Fatalf("split: %+v, %v", sf, err)
		}
		shares, err := readShares(sharesPath)
		if err != nil || len(shares) != 3 || shares[0].pubkey != c.groups[0] || shares[0].sharePub != c.sharePub(t, 0, 1) || shares[0].secret != c.secrets[0][1] {
			t.Fatalf("shares file: %v", err)
		}
	}

	wrongPw := writeFile(t, filepath.Join(dir, "wrong.password"), "wrong\n")
	if err := os.Chmod(wrongPw, 0o600); err != nil {
		t.Fatal(err)
	}
	bad := c.keyshares(t, filepath.Join(dir, "bad.json"), func(data []byte) { data[96+48*3+5] ^= 1 })
	other := c.opKeyFile(t, filepath.Join(dir, "op3.key"), 2)
	var f struct{ Shares []any }
	if raw, err := os.ReadFile(ks); err != nil || json.Unmarshal(raw, &f) != nil {
		t.Fatal(err)
	}
	twice := writeJSONFile(t, filepath.Join(dir, "twice.json"), map[string]any{"shares": append(f.Shares, f.Shares[0])})
	ids16 := make([]uint64, 16)
	for i := range ids16 {
		ids16[i] = uint64(495 + i)
	}
	big := writeJSONFile(t, filepath.Join(dir, "16.json"), map[string]any{"shares": []any{map[string]any{"payload": map[string]any{
		"publicKey": c.groups[0].String(), "operatorIds": ids16, "sharesData": "0x00"}}}})
	openPw := writeFile(t, filepath.Join(dir, "open.password"), "op-password\n")
	long := c.keyshares(t, filepath.Join(dir, "long.json"), func(data []byte) {
		ct, err := rsa.EncryptPKCS1v15(rand.Reader, &c.ops[1].PublicKey, []byte("0x"+strings.Repeat("ab", 33)))
		if err != nil {
			t.Fatal(err)
		}
		copy(data[96+48*4+len(ct):], ct) // operator 502's slot
	})
	for _, x := range []struct {
		name string
		args []string
		want string
	}{
		{"another operator's key", []string{"-keyshares", ks, "-operator-key", other}, "does not decrypt"},
		{"a wrong keystore password", []string{"-keyshares", ks, "-operator-key", ksKey, "-password-file", wrongPw}, "checksum mismatch"},
		{"a share key off the polynomial", []string{"-keyshares", bad, "-operator-key", key}, "not on the polynomial"},
		{"a validator listed twice", []string{"-keyshares", twice, "-operator-key", key}, "listed twice"},
		{"an operator of no validator", []string{"-keyshares", ks, "-operator-key", key, "-operator-id", "9"}, "no validator of operator 9"},
		{"a decrypted share of 33 bytes", []string{"-keyshares", long, "-operator-key", key}, "not 32 bytes of hex"},
		{"more than 13 operators", []string{"-keyshares", big, "-operator-key", key, "-operator-id", "502"}, "want 4, 7, 10 or 13"},
		{"a password file others can read", []string{"-keyshares", ks, "-operator-key", ksKey, "-password-file", openPw}, "chmod 600"},
	} {
		splitPath, sharesPath := filepath.Join(t.TempDir(), "split.json"), filepath.Join(t.TempDir(), "shares.txt")
		args := append([]string{"ssv-split", "-operator-id", "502", "-signer", "d1", "-out", splitPath, "-shares", sharesPath}, x.args...)
		wantIn(t, failTool(t, args...), x.want)
		for _, p := range []string{splitPath, sharesPath} {
			if _, err := os.Stat(p); err == nil {
				t.Fatalf("%s: %s written", x.name, p)
			}
		}
	}
}

// A split file that cannot be written takes the shares file with it: no
// secrets are left without the split they belong to.
func TestSSVSplitNoSharesWithoutSplit(t *testing.T) {
	dir := t.TempDir()
	noSecretChecks(t, dir)
	c := newSSVCluster(t, 1, 501, 502, 503, 504)
	ks := c.keyshares(t, filepath.Join(dir, "keyshares.json"), nil)
	sharesPath := filepath.Join(dir, "shares.txt")
	wantIn(t, failTool(t, "ssv-split", "-keyshares", ks, "-operator-id", "502", "-operator-key", c.opKeyFile(t, filepath.Join(dir, "op.key"), 1),
		"-signer", "d1", "-out", filepath.Join(dir, "none", "split.json"), "-shares", sharesPath), "no such file")
	if _, err := os.Stat(sharesPath); err == nil {
		t.Fatal("the shares file stays without its split file")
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
	noSecretChecks(t, fc.dir)
	c := newSSVCluster(t, 2, 501, 502, 503, 504)
	ks := c.keyshares(t, fc.path("keyshares.json"), nil)
	splitPath := fc.path("split.json")
	mustTool(t, "ssv-split", "-keyshares", ks, "-operator-id", "502", "-operator-key", c.opKeyFile(t, fc.path("op.key"), 1),
		"-signer", "s2", "-out", splitPath, "-shares", fc.path("shares.txt"))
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
	noSecretChecks(t, fc.dir)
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
		mustTool(t, "ssv-split", "-keyshares", ks, "-operator-id", fmt.Sprint(c.ids[i]),
			"-operator-key", c.opKeyFile(t, fc.path(name+".key"), i), "-signer", name, "-out", splits[name], "-shares", fc.path(name+".shares.txt"))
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
