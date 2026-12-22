package main

import (
	"bytes"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/lidofinance/tee-signer/attestation-verify/proofdoc"
	"github.com/lidofinance/tee-signer/governance/setupwire"
	cloud "github.com/lidofinance/tee-signer/signer-protocol"
)

// unpublishedImage is a Nitro image no release lists.
var unpublishedImage = setupwire.Image{Kind: setupwire.ImageNitro, Measurement: bytes.Repeat([]byte{0xee}, 144)}

// publishedImage is testImage as a setup lists it.
var publishedImage = setupwire.Image{Kind: setupwire.ImageNitro, Measurement: testImage.Measurement}

// lockedChain is a chain of locked updates on the cluster's setup: version
// i+1 is the setup's locked group changed by edits[0..i]. It returns the
// bodies and the hash of each version.
func (e *proofEnv) lockedChain(t *testing.T, edits ...func(l *setupwire.Locked)) (bodies [][]byte, hashes [][32]byte) {
	t.Helper()
	s, err := setupwire.DecodeSetup(mustRead(t, e.pc.path("setups/s1.setup")))
	if err != nil {
		t.Fatal(err)
	}
	prev, err := s.GroupHash(setupwire.GroupLocked)
	if err != nil {
		t.Fatal(err)
	}
	locked := s.Locked
	for i, edit := range edits {
		edit(&locked)
		l := locked
		l.AllowedImageMeasurements = append([]setupwire.Image(nil), locked.AllowedImageMeasurements...)
		body := setupwire.UpdateBody{ClusterID: s.ClusterID, ChainHash: s.Chain.Hash(), Group: setupwire.GroupLocked, Version: uint64(i + 1),
			PrevHash: prev, ActivateAt: uint64(time.Now().Unix()), Locked: &l}
		if err := body.DrawSalts(rand.Reader); err != nil {
			t.Fatal(err)
		}
		raw, err := body.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if prev, err = body.Hash(); err != nil {
			t.Fatal(err)
		}
		bodies, hashes = append(bodies, raw), append(hashes, prev)
	}
	return bodies, hashes
}

// atLocked puts every signer of p at locked version v with hash h.
func (e *proofEnv) atLocked(t *testing.T, p *proofFile, v uint64, h [32]byte, pending cloud.PendingUpdate) {
	t.Helper()
	for i := range p.Signers {
		e.reseal(t, &p.Signers[i], func(id *cloud.Identity) {
			id.State.Locked = cloud.ConfigGroup{Version: v, Hash: h, Pending: pending}
		})
	}
}

func fails(r *proofReport, check string) (out []string) {
	for _, s := range r.Signers {
		for _, c := range s.Checks {
			if c.Check == check && c.Status == statusFail {
				out = append(out, s.Name+": "+c.Detail)
			}
		}
	}
	return out
}

// PR 266 review, point 1. The runner holds the images of the key policy to
// allowed_image_measurements only at its start. An operator starts it with
// an unpublished image on the list, which the key policy may then name,
// drops the image from the list by a locked update and makes the proof.
// The list in force is clean; the history is not.
func TestProofVerifyImageHistory(t *testing.T) {
	e := newProofEnv(t, newProofCluster(t))
	setImages := func(images ...setupwire.Image) func(*setupwire.Locked) {
		return func(l *setupwire.Locked) { l.AllowedImageMeasurements = images }
	}
	// Version 1 allows the published image and an unpublished one, version
	// 2 drops the unpublished one, version 3 changes nothing.
	bodies, hashes := e.lockedChain(t, setImages(publishedImage, unpublishedImage), setImages(publishedImage), setImages(publishedImage))
	at := func(t *testing.T, version int, updates ...[]byte) *proofFile {
		p := e.proof(t)
		e.atLocked(t, p, uint64(version), hashes[version-1], cloud.PendingUpdate{})
		p.Updates = updates
		return p
	}

	t.Run("an image dropped before the proof", func(t *testing.T) {
		r := check(e, at(t, 3, bodies...), e.options(t))
		if r.OK {
			t.Fatalf("the proof passes:\n%s", reportText(r))
		}
		for _, n := range names {
			// The list in force is clean.
			if l := line(t, r, n, "allowed images"); l.Status != statusOK {
				t.Errorf("%s allowed images: %s %s", n, l.Status, l.Detail)
			}
		}
		got := fails(r, "image history")
		if len(got) != 3 || !strings.Contains(got[0], "locked version 1") || !strings.Contains(got[0], "eeeeeeeeeeeeeeee") || !strings.Contains(got[0], "not published") {
			t.Fatalf("image history FAIL lines: %v\n%s", got, reportText(r))
		}
	})
	t.Run("the unpublished image in force", func(t *testing.T) {
		// One line for the version in force (allowed images), none twice.
		r := check(e, at(t, 1, bodies[0]), e.options(t))
		if l := line(t, r, "s1", "allowed images"); l.Status != statusFail {
			t.Errorf("allowed images: %s %s", l.Status, l.Detail)
		}
		if got := fails(r, "image history"); len(got) != 0 {
			t.Errorf("image history fails for the version in force too: %v", got)
		}
	})
	t.Run("a clean history", func(t *testing.T) {
		clean, h := e.lockedChain(t, setImages(publishedImage), setImages(publishedImage))
		p := e.proof(t)
		e.atLocked(t, p, 2, h[1], cloud.PendingUpdate{})
		p.Updates = clean
		// A prod chain: the runner enforces the rule at start.
		o := e.options(t)
		prod := true
		o.prodChain = &prod
		r := check(e, p, o)
		l := line(t, r, "s1", "image history")
		if l.Status != statusOK || !strings.Contains(l.Detail, "versions 0 to 2") || !strings.Contains(l.Detail, "at each start") {
			t.Errorf("prod: %s %s", l.Status, l.Detail)
		}
		// Off prod the runner only logs a warning: the line says the
		// policy's images are not checked by the runner, and is not OK.
		r = check(e, p, e.options(t))
		l = line(t, r, "s1", "image history")
		if l.Status == statusOK || l.Status == statusFail || !strings.Contains(l.Detail, "not checked by the runner") {
			t.Errorf("non-prod: %s %s", l.Status, l.Detail)
		}
		if !r.OK {
			t.Errorf("a clean history fails:\n%s", reportText(r))
		}
	})
	t.Run("a gap in the history", func(t *testing.T) {
		// Without the body of version 1 nothing shows what it allowed.
		p := at(t, 3, bodies[1], bodies[2])
		r := check(e, p, e.options(t))
		got := fails(r, "image history")
		if r.OK || len(got) != 3 || !strings.Contains(got[0], "no body of locked version 1") {
			t.Fatalf("AWS: %v\n%s", got, reportText(r))
		}
		// Azure and GCP: the key rule names no image list there, so the
		// gap is a warning.
		for _, platform := range []string{proofdoc.Azure, proofdoc.GCP} {
			o := e.options(t)
			im := proofdoc.Image{Label: "image", Platform: platform}
			o.verifyDoc = asCloud(platform, &im, time.Now())
			r := check(e, at(t, 3, bodies[1], bodies[2]), o)
			if l := line(t, r, "s1", "image history"); !r.OK || l.Status != statusWarn || !strings.Contains(l.Detail, "no body of locked version 1") {
				t.Errorf("%s: ok %v, %s %s", platform, r.OK, l.Status, l.Detail)
			}
		}
		// TestProofVerifyHistoryShownOrHidden has the shown version off AWS.
	})
	t.Run("version 0", func(t *testing.T) {
		// No update at all: the setup's list is the history.
		r := check(e, e.proof(t), e.options(t))
		if l := line(t, r, "s1", "image history"); !r.OK || l.Status == statusFail {
			t.Errorf("%s %s", l.Status, l.Detail)
		}
	})
}

// PR 266 review, point 2. A locked update that waits takes effect by
// itself. Its values are checked like the ones in force.
func TestProofVerifyPendingLockedUpdate(t *testing.T) {
	e := newProofEnv(t, newProofCluster(t))
	var f2 cloud.Address
	if err := f2.UnmarshalText([]byte(fee2)); err != nil {
		t.Fatal(err)
	}
	effective := uint64(time.Now().Add(48 * time.Hour).Unix())
	pendingAt := func(t *testing.T, edit func(*setupwire.Locked), withBody bool) *proofFile {
		bodies, hashes := e.lockedChain(t, edit)
		p := e.proof(t)
		s, _ := setupwire.DecodeSetup(mustRead(t, e.pc.path("setups/s1.setup")))
		h0, _ := s.GroupHash(setupwire.GroupLocked)
		e.atLocked(t, p, 0, h0, cloud.PendingUpdate{Version: 1, Hash: hashes[0], EffectiveAt: effective})
		if withBody {
			p.Updates = bodies
		}
		return p
	}
	when := time.Unix(int64(effective), 0).UTC().Format(time.RFC3339)

	t.Run("a pending update that changes the fee recipient", func(t *testing.T) {
		r := check(e, pendingAt(t, func(l *setupwire.Locked) { l.AllowedFeeRecipients = []cloud.Address{f2} }, true), e.options(t))
		got := fails(r, "locked pending")
		if r.OK || len(got) != 3 || !strings.Contains(got[0], "pending version 1") || !strings.Contains(got[0], when) || !strings.Contains(got[0], fee2) {
			t.Fatalf("locked pending: %v\n%s", got, reportText(r))
		}
		// The values in force are fine and say so.
		if l := line(t, r, "s1", "fee recipients"); l.Status != statusOK {
			t.Errorf("fee recipients in force: %s %s", l.Status, l.Detail)
		}
	})
	t.Run("a pending update that allows an unpublished image", func(t *testing.T) {
		r := check(e, pendingAt(t, func(l *setupwire.Locked) { l.AllowedImageMeasurements = []setupwire.Image{unpublishedImage} }, true), e.options(t))
		if got := fails(r, "locked pending"); len(got) != 3 || !strings.Contains(got[0], "eeeeeeeeeeeeeeee") {
			t.Fatalf("locked pending: %v", got)
		}
	})
	t.Run("a pending update that turns unverified signing on", func(t *testing.T) {
		r := check(e, pendingAt(t, func(l *setupwire.Locked) { l.AllowUnverifiedNonslashableSigning = true }, true), e.options(t))
		if got := fails(r, "locked pending"); len(got) != 3 || !strings.Contains(got[0], "allow_unverified_nonslashable_signing") {
			t.Fatalf("locked pending: %v", got)
		}
	})
	t.Run("a pending update with good values", func(t *testing.T) {
		r := check(e, pendingAt(t, func(l *setupwire.Locked) { l.AllowedImageMeasurements = []setupwire.Image{publishedImage} }, true), e.options(t))
		if l := line(t, r, "s1", "locked pending"); !r.OK || l.Status != statusOK || !strings.Contains(l.Detail, "version 1") || !strings.Contains(l.Detail, when) {
			t.Fatalf("%s %s\n%s", l.Status, l.Detail, reportText(r))
		}
	})
	t.Run("the pending body is not in the proof", func(t *testing.T) {
		p := pendingAt(t, func(l *setupwire.Locked) { l.AllowedFeeRecipients = []cloud.Address{f2} }, false)
		// Off prod: a warning.
		r := check(e, p, e.options(t))
		if l := line(t, r, "s1", "locked pending"); !r.OK || l.Status != statusWarn || !strings.Contains(l.Detail, "no body") {
			t.Fatalf("non-prod: %s %s", l.Status, l.Detail)
		}
		// On a prod chain: a failure.
		o := e.options(t)
		prod := true
		o.prodChain = &prod
		r = check(e, p, o)
		if got := fails(r, "locked pending"); r.OK || len(got) != 3 || !strings.Contains(got[0], "no body") {
			t.Fatalf("prod: %v", got)
		}
	})
	t.Run("a body with another hash is not the pending one", func(t *testing.T) {
		// The operator shows a harmless body of version 1 for a pending
		// hash that names another.
		harmless, _ := e.lockedChain(t, func(l *setupwire.Locked) {})
		p := pendingAt(t, func(l *setupwire.Locked) { l.AllowedFeeRecipients = []cloud.Address{f2} }, false)
		p.Updates = harmless
		if l := line(t, check(e, p, e.options(t)), "s1", "locked pending"); l.Status != statusWarn || !strings.Contains(l.Detail, "no body") {
			t.Fatalf("%s %s", l.Status, l.Detail)
		}
	})
	t.Run("the open group is named", func(t *testing.T) {
		r := check(e, e.proof(t), e.options(t))
		if l := line(t, r, "s1", "open config"); l.Status != statusInfo || !strings.Contains(l.Detail, "version 0") || !strings.Contains(l.Detail, "not checked") {
			t.Fatalf("%s %s", l.Status, l.Detail)
		}
	})
}
