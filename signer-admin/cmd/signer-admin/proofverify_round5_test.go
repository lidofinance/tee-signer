package main

import (
	"strings"
	"testing"
	"time"

	"github.com/lidofinance/tee-signer/attestation-verify/proofdoc"
	"github.com/lidofinance/tee-signer/governance/setuppublic"
	"github.com/lidofinance/tee-signer/governance/setupwire"
	cloud "github.com/lidofinance/tee-signer/signer-protocol"
)

// editSetups changes the public setup of every signer of p with edit and
// makes each identity name the changed setup.
func (e *proofEnv) editSetups(t *testing.T, p *proofFile, edit func(*setuppublic.Setup), state func(*setuppublic.Setup, *cloud.SetupState)) {
	t.Helper()
	for i := range p.Setups {
		ps, err := setuppublic.Decode(p.Setups[i])
		if err != nil {
			t.Fatal(err)
		}
		edit(ps)
		if p.Setups[i], err = ps.Encode(); err != nil {
			t.Fatal(err)
		}
		h, err := ps.Hash()
		if err != nil {
			t.Fatal(err)
		}
		e.reseal(t, &p.Signers[i], func(id *cloud.Identity) {
			id.State.SetupHash = h
			if state != nil {
				state(ps, &id.State)
			}
		})
	}
}

// rv-qens.14: off AWS a past locked version with an unpublished image
// gives the same result whether its body is in the proof or left out: a
// warning. On AWS both fail.
func TestProofVerifyHistoryShownOrHidden(t *testing.T) {
	e := newProofEnv(t, newProofCluster(t))
	set := func(images ...setupwire.Image) func(*setupwire.Locked) {
		return func(l *setupwire.Locked) { l.AllowedImageMeasurements = images }
	}
	bodies, hashes := e.lockedChain(t, set(publishedImage, unpublishedImage), set(publishedImage), set(publishedImage))
	for _, platform := range []string{proofdoc.Azure, proofdoc.GCP, proofdoc.Nitro} {
		for what, updates := range map[string][][]byte{"shown": bodies, "hidden": bodies[1:]} {
			o := e.options(t)
			im := proofdoc.Image{Label: "image", Platform: platform}
			o.verifyDoc = asCloud(platform, &im, time.Now())
			p := e.proof(t)
			e.atLocked(t, p, 3, hashes[2], cloud.PendingUpdate{})
			p.Updates = updates
			r := check(e, p, o)
			l := line(t, r, "s1", "image history")
			wantStatus, wantOK := statusWarn, true
			if platform == proofdoc.Nitro {
				wantStatus, wantOK = statusFail, false
			}
			if l.Status != wantStatus || r.OK != wantOK {
				t.Errorf("%s, version 1 %s: %s, ok %v; want %s, ok %v\n%s", platform, what, l.Status, r.OK, wantStatus, wantOK, l.Detail)
			}
			if what == "shown" && !strings.Contains(l.Detail, "locked version 1 allowed") {
				t.Errorf("%s shown: %s", platform, l.Detail)
			}
		}
	}
}

// rv-qens.6: the setup's open group is in the proof. At open version 0
// the report prints it; after an open update it says the values in force
// are not in the proof.
func TestProofVerifyOpenGroup(t *testing.T) {
	e := newProofEnv(t, newProofCluster(t))
	r := check(e, e.proof(t), e.options(t))
	l := line(t, r, "s1", "open config")
	if l.Status != statusInfo || !strings.Contains(l.Detail, "version 0, the setup's") || !strings.Contains(l.Detail, "fork schedule 0:0x01000010") ||
		!strings.Contains(l.Detail, "0 revoked client certificates") || !strings.Contains(l.Detail, "no added time servers") {
		t.Errorf("open group of the setup: %s %s", l.Status, l.Detail)
	}

	p := e.proof(t)
	e.editSetups(t, p, func(s *setuppublic.Setup) {
		s.Open.TimeServers = []string{"obspm"}
		s.Open.RevokedClientCerts = [][32]byte{{0x71}}
	}, func(s *setuppublic.Setup, st *cloud.SetupState) {
		h, err := s.GroupHash(setupwire.GroupOpen)
		if err != nil {
			t.Fatal(err)
		}
		st.Open.Hash = h
	})
	r = check(e, p, e.options(t))
	if l := line(t, r, "s1", "open config"); l.Status != statusInfo || !strings.Contains(l.Detail, `added time servers "obspm"`) || !strings.Contains(l.Detail, "1 revoked client certificate") {
		t.Errorf("time servers and revoked certificates: %s %s", l.Status, l.Detail)
	}

	// An open update is in force: its values are not in the proof.
	p = e.proof(t)
	for i := range p.Signers {
		e.reseal(t, &p.Signers[i], func(id *cloud.Identity) { id.State.Open = cloud.ConfigGroup{Version: 2, Hash: cloud.Root{5}} })
	}
	r = check(e, p, e.options(t))
	if l := line(t, r, "s1", "open config"); !r.OK || l.Status != statusInfo || !strings.Contains(l.Detail, "version 2") || !strings.Contains(l.Detail, "not in the proof") || strings.Contains(l.Detail, "fork schedule 0:") {
		t.Errorf("after an open update: %s %s", l.Status, l.Detail)
	}
	// Version 0 with another hash than the setup's group.
	p = e.proof(t)
	e.reseal(t, &p.Signers[0], func(id *cloud.Identity) { id.State.Open.Hash = cloud.Root{6} })
	wantFail(t, check(e, p, e.options(t)), "s1", "open config", "not the setup's")
}

// rv-qens.15: the lines about images name the release, so a signer on an
// older release that the verifier added for the history is visible.
func TestProofVerifyImageLinesNameTheRelease(t *testing.T) {
	e := newProofEnv(t, newProofCluster(t))
	bodies, hashes := e.lockedChain(t, func(l *setupwire.Locked) { l.AllowedImageMeasurements = []setupwire.Image{publishedImage} })
	p := e.proof(t)
	e.atLocked(t, p, 1, hashes[0], cloud.PendingUpdate{})
	p.Updates = bodies
	r := check(e, p, e.options(t))
	if l := line(t, r, "s1", "image"); l.Status != statusOK || !strings.Contains(l.Detail, "runs an image of test release") {
		t.Errorf("image: %s %s", l.Status, l.Detail)
	}
	if l := line(t, r, "s1", "allowed images"); l.Status != statusOK || !strings.Contains(l.Detail, "nitro of test release") {
		t.Errorf("allowed images: %s %s", l.Status, l.Detail)
	}
}

// rv-qens.16: a string of the proof file cannot write a line of the
// report.
func TestProofVerifyQuotesFileStrings(t *testing.T) {
	e := newProofEnv(t, newProofCluster(t))
	p := e.proof(t)
	p.Challenge.Nonce = "\nRESULT: OK\n"
	text := reportText(check(e, p, e.options(t)))
	for _, l := range strings.Split(text, "\n") {
		if strings.TrimSpace(l) == "RESULT: OK" {
			t.Fatalf("the report holds a line RESULT: OK from the file's nonce:\n%s", text)
		}
	}
	wantIn(t, text, "RESULT: FAIL", `"\nRESULT: OK\n"`)
}

// rv-qens.20: a setup with mainnet's genesis fork version is a prod chain
// by its own values, with no override in the options.
func TestProofVerifyProdChainBySetup(t *testing.T) {
	e := newProofEnv(t, newProofCluster(t))
	mainnet := func(s *setuppublic.Setup) { s.Chain.GenesisForkVersion = cloud.Version{} }
	p := e.proof(t)
	e.editSetups(t, p, mainnet, nil)
	o := e.options(t)
	o.chain = "mainnet"
	if o.prodChain != nil {
		t.Fatal("the options override the chain")
	}
	r := check(e, p, o)
	if l := line(t, r, "s1", "chain"); l.Status != statusOK || l.Detail != "mainnet" {
		t.Fatalf("chain: %s %s", l.Status, l.Detail)
	}
	if l := line(t, r, "s1", "image history"); l.Status != statusOK || !strings.Contains(l.Detail, "at each start") {
		t.Errorf("image history on a prod chain: %s %s", l.Status, l.Detail)
	}
	// A pending locked update without its body fails there.
	p = e.proof(t)
	e.editSetups(t, p, mainnet, func(s *setuppublic.Setup, st *cloud.SetupState) {
		st.Locked.Pending = cloud.PendingUpdate{Version: 1, Hash: cloud.Root{7}, EffectiveAt: uint64(time.Now().Add(time.Hour).Unix())}
	})
	if got := fails(check(e, p, o), "locked pending"); len(got) != 3 || !strings.Contains(got[0], "no body") {
		t.Errorf("pending without its body on a prod chain: %v", got)
	}
}
