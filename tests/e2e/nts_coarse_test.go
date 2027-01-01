//go:build platform_aws && nts

package e2e

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lidofinance/tee-signer/attestation-verify/runnerclient"
	"github.com/lidofinance/tee-signer/governance/setupwire"
	remoteadmin "github.com/lidofinance/tee-signer/signer-admin/remote/admin"
	"github.com/lidofinance/tee-signer/signer-core/core"
	"github.com/lidofinance/tee-signer/signer-core/software"
	"github.com/lidofinance/tee-signer/signer-protocol"
	"github.com/lidofinance/tee-signer/signer-protocol/sealedimport"
	wireadmin "github.com/lidofinance/tee-signer/signer-protocol/wire/admin"
	"github.com/lidofinance/tee-signer/trusted-time/nts/ntstest"
)

// TestE2ENTSCorrectionOnCoarseTime (rv-7q3.15): a dev runner with a setup
// on the NTS clock (the AWS debug build, four NTS test servers that answer
// no plain NTP). The approvers move time_policy to NTP, which no server
// answers, so the NTS clock has no time; the coarse clock still answers.
// Their correction back to NTS reaches the serving runner over mutual TLS
// through runnerclient (IDENTITY, then CONFIG_UPDATE), and the clock has
// time again. Then the same move once more and a restart: the start finds
// no time on the values in force, starts without its shares, takes the
// correction over TLS, and exits once the clock has time; the next start
// loads the share.
func TestE2ENTSCorrectionOnCoarseTime(t *testing.T) {
	bin := runnerBinary(t, "aws-debug")
	if out, err := runnerCmd(bin, "-nts-selftest").CombinedOutput(); err != nil {
		t.Fatalf("%s has no NTS library (build it with the tag nts): %v %s", bin, err, out)
	}
	dir := t.TempDir()
	raw0, start := rawNow(), time.Now()
	serverClock := func() time.Time { return start.Add(time.Duration(rawNow() - raw0)) }
	var roots []byte
	var servers []string
	for _, name := range []string{"a", "b", "c", "d"} {
		host := "nts-" + name + ".test"
		store := ntstest.NewStore()
		ntp, err := ntstest.StartNTP(store, ntstest.NTPOptions{Clock: serverClock})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(ntp.Close)
		cert, ca, err := ntstest.CertificatePEM(host, start.Add(-time.Hour), start.Add(24*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		ke, err := ntstest.StartKE(cert, store, ntstest.KEOptions{NTPServer: "127.0.0.1", NTPPort: ntp.Port})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(ke.Close)
		roots = append(roots, ca...)
		// No plain NTP address: under time_policy ntp the clock asks the
		// host name on port 123, which does not resolve.
		servers = append(servers, name+"="+host+"@"+ke.Addr)
	}
	rootsFile := filepath.Join(dir, "nts-roots.pem")
	if err := os.WriteFile(rootsFile, roots, 0o600); err != nil {
		t.Fatal(err)
	}
	coarse, _, httpsRoots := coarseServers(t, dir)
	t.Setenv("SSL_CERT_FILE", httpsRoots)
	t.Setenv("RUNNER_NTS_TEST_SERVERS", strings.Join(servers, ","))
	t.Setenv("RUNNER_NTS_TEST_ROOTS", rootsFile)
	t.Setenv("RUNNER_NTS_CLOCK", "")

	caFile, cliCfg := testPKI(t, dir, "coarse")
	s, err := setupwire.DecodeSetup(setupForTest(t, dir, caFile))
	if err != nil {
		t.Fatal(err)
	}
	s.Locked.Approvers = setupwire.ApproverSet{ApprovalsNeeded: 2}
	for id := byte(1); id <= 3; id++ {
		s.Locked.Approvers.Keys = append(s.Locked.Approvers.Keys, [32]byte(configApprover(id).Public().(ed25519.PublicKey)))
	}
	lock := uint64(3600)
	s.Locked.ChangeDelaySeconds = &lock
	raw, err := s.Encode()
	if err != nil {
		t.Fatal(err)
	}
	hash := mustSetupHash(t, raw)
	setupFile := filepath.Join(dir, "setup.bin")
	if err := os.WriteFile(setupFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	addr := fmt.Sprintf("tcp:127.0.0.1:%d", freePort(t))
	sock := "unix:" + filepath.Join(dir, "runner.sock")
	r := &runner{t: t, name: "runner-coarse", bin: bin, stateDir: filepath.Join(dir, "state"), logPath: filepath.Join(dir, "runner-coarse.log")}
	r.args = []string{"-platform", "dev", "-setup", "file:" + setupFile, "-state-dir", r.stateDir, "-listen", addr + "," + sock,
		"-nts-clock", "-nts-coarse-urls", strings.Join(coarse, ","), "-nts-wait", "10s"}
	t.Cleanup(func() {
		r.stop()
		if t.Failed() {
			t.Logf("---- runner log ----\n%s", r.logText())
		}
	})
	r.start()
	local := client(t, sock)
	waitHealthFor(t, local, "ready", 60*time.Second, func(h *backend.Health) bool { return h.Ready })

	// One share, sealed to this boot.
	sk, _ := software.NewSecret()
	pk, _ := core.PubkeyOf(sk)
	req := &backend.SealedImportRequest{Pubkey: pk, SharePubkey: pk, Index: 3,
		Order: importOrder(t, s, hash, pk, 1, 1, 1, []backend.Pubkey{pk}), T: 1, N: 1, ShareIndex: 1, Commitments: []backend.Pubkey{pk}}
	if req.Sealed, err = sealedimport.Seal(devIdentity(t, local), req, &sk); err != nil {
		t.Fatal(err)
	}
	if _, err := adminOf(local).ImportSealed(ctx, req); err != nil {
		t.Fatal(err)
	}

	// The admin client of the tools, over mutual TLS.
	certFile, keyFile := writeClientPair(t, dir, cliCfg)
	conn := runnerclient.Connection{Address: addr, ClientCert: certFile, ClientKey: keyFile,
		Attestation: runnerclient.Attestation{Verifier: runnerclient.VerifierDev, SetupSHA256: hex.EncodeToString(hash[:])}}
	admin := func() *remoteadmin.Client {
		c, err := conn.New(runnerclient.WithTimeout(10 * time.Second))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return remoteadmin.Wrap(c.Client)
	}

	// update is the next locked update with time_policy p, signed by the
	// approvers ids.
	prev, _ := s.GroupHash(setupwire.GroupLocked)
	v := uint64(0)
	update := func(p setupwire.TimePolicy, ids ...byte) []byte {
		v++
		l := s.Locked
		l.TimePolicy = p
		b := &setupwire.UpdateBody{ClusterID: s.ClusterID, ChainHash: s.Chain.Hash(), Group: setupwire.GroupLocked, Version: v,
			PrevHash: prev, ActivateAt: uint64(time.Now().Unix()), Locked: &l, Salts: e2eSalts(t, setupwire.NumLockedLeaves)}
		prev, _ = b.Hash()
		return signConfigUpdate(t, b, ids...)
	}
	ntsPolicy := s.Locked.TimePolicy
	ntpPolicy := ntsPolicy
	ntpPolicy.Protocol = setupwire.ClockNTP
	send := func(what string, a *remoteadmin.Client, raw []byte) {
		t.Helper()
		o, _, err := a.ConfigUpdate(ctx, raw)
		if err != nil || o != wireadmin.ConfigAccepted {
			t.Fatalf("%s: outcome %d, %v", what, o, err)
		}
	}
	noTime := func(what string) {
		t.Helper()
		waitHealthFor(t, local, what, 60*time.Second, func(h *backend.Health) bool { return h.ClockUnix == 0 })
	}

	// Live: the move to NTP (every approver: in force at once), then the
	// correction back to NTS (a tightening: two approvers) over TLS.
	send("the move to NTP", admin(), update(ntpPolicy, 1, 2, 3))
	noTime("without NTS time after the move to NTP")
	send("the correction over TLS without NTS time", admin(), update(ntsPolicy, 1, 2))
	waitHealthFor(t, local, "ready after the correction", 90*time.Second, func(h *backend.Health) bool { return h.Ready })

	// A restart on values the clock cannot meet.
	send("the move to NTP again", admin(), update(ntpPolicy, 1, 2, 3))
	noTime("without NTS time after the second move")
	r.stop()
	r.start()
	waitHealthFor(t, local, "serving after a start without NTS time", 60*time.Second, func(h *backend.Health) bool { return h.ClockUnix == 0 })
	if !strings.Contains(r.logText(), "starts without its shares") {
		t.Fatal("the log does not say the runner starts without its shares")
	}
	if keys, err := local.PublicKeys(ctx); err != nil || len(keys) != 0 {
		t.Fatalf("keys of a start without NTS time: %d, %v; want none", len(keys), err)
	}
	if _, err := adminOf(local).ImportSealed(ctx, req); !strings.Contains(fmt.Sprint(err), "CLOCK") {
		t.Fatalf("an import on a start without NTS time: %v, want refused for the clock", err)
	}
	send("the correction over TLS after the restart", admin(), update(ntsPolicy, 1, 2))
	// The runner exits once the clock has time, so that its restart loads
	// the share.
	done := make(chan error, 1)
	go func() { done <- r.cmd.Wait() }()
	select {
	case err := <-done:
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 1 || !strings.Contains(r.logText(), "restart loads the shares") {
			t.Fatalf("exit: %v, want exit 1 once the clock has time", err)
		}
	case <-time.After(120 * time.Second):
		t.Fatal("the runner did not exit once the clock had time")
	}
	r.log.Close()
	r.cmd = nil
	r.start()
	waitHealthFor(t, local, "ready after the restart", 90*time.Second, func(h *backend.Health) bool { return h.Ready })
	if keys, err := local.PublicKeys(ctx); err != nil || len(keys) != 1 || keys[0].Pubkey != pk {
		t.Fatalf("keys after the restart: %+v, %v; want the imported share", keys, err)
	}
}

// waitHealthFor is waitHealth with its own limit.
func waitHealthFor(t *testing.T, b backend.Backend, what string, limit time.Duration, pred func(*backend.Health) bool) *backend.Health {
	t.Helper()
	deadline := time.Now().Add(limit)
	for {
		h, err := b.Health(ctx)
		if err == nil && pred(h) {
			return h
		}
		if time.Now().After(deadline) {
			t.Fatalf("runner not %s: %v", what, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}
