//go:build dvt && !debugimport

package server

import (
	"math/big"
	"testing"

	"github.com/lidofinance/tee-signer/governance/importorder"
	"github.com/lidofinance/tee-signer/governance/setupwire"
	"github.com/lidofinance/tee-signer/signer-core/core"
	"github.com/lidofinance/tee-signer/signer-core/software"
	"github.com/lidofinance/tee-signer/signer-protocol"
	"github.com/lidofinance/tee-signer/signer-protocol/sealedimport"
	"github.com/lidofinance/tee-signer/signer-protocol/wire"
	wireadmin "github.com/lidofinance/tee-signer/signer-protocol/wire/admin"
)

// dvKey is share 1 of a 2-of-3 split of a group key: f(x) = g + a x.
type dvKey struct {
	share     [32]byte
	sp, group backend.Pubkey
	comm      []backend.Pubkey
	index     uint64
}

// newDVKeyOf is share 1 of a fresh split of the group secret g.
func newDVKeyOf(t *testing.T, g [32]byte, index uint64) *dvKey {
	t.Helper()
	a, err := software.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	f := new(big.Int).Add(new(big.Int).SetBytes(g[:]), new(big.Int).SetBytes(a[:]))
	f.Mod(f, blsOrder)
	k := &dvKey{index: index}
	f.FillBytes(k.share[:])
	if k.sp, err = core.PubkeyOf(k.share); err != nil {
		t.Fatal(err)
	}
	if k.group, err = core.PubkeyOf(g); err != nil {
		t.Fatal(err)
	}
	ap, err := core.PubkeyOf(a)
	if err != nil {
		t.Fatal(err)
	}
	k.comm = []backend.Pubkey{k.group, ap}
	return k
}

func newDVKey(t *testing.T, index uint64) *dvKey {
	t.Helper()
	g, err := software.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	return newDVKeyOf(t, g, index)
}

// sendDVPart sends one IMPORT_SHARES_SEALED of ks under one order that
// names their groups.
func (e *tgtEnv) sendDVPart(ks []*dvKey) error {
	e.t.Helper()
	order := e.importOrder([]byte{1, 2}, ks[0].group, func(b *importorder.Body) {
		b.T, b.N, b.ShareIndex = 2, 3, 1
		b.Validators = nil
		for _, k := range ks {
			b.Validators = append(b.Validators, importorder.Entry{Pubkey: k.group, CommitmentsHash: importorder.CommitmentsHash(k.comm)})
		}
	})
	id := e.sealTo()
	reqs := make([]backend.SealedImportRequest, len(ks))
	for i, k := range ks {
		r := &reqs[i]
		*r = backend.SealedImportRequest{Pubkey: k.group, SharePubkey: k.sp, Index: k.index, T: 2, N: 3, ShareIndex: 1, Commitments: k.comm}
		var err error
		if r.Sealed, err = sealedimport.Seal(id, r, &k.share); err != nil {
			e.t.Fatal(err)
		}
	}
	p, err := wireadmin.EncodeImportBatch(order, reqs)
	if err != nil {
		e.t.Fatal(err)
	}
	_, err = e.sendFramed(wire.Frame{Type: wireadmin.TypeImportBatch, Payload: p})
	return err
}

// A dv_share runner holds one share of each validator group. Two parts
// that bring two shares of one group are refused at the completion, and
// the held parts are dropped; the exit then completes without them.
func TestLatchExitDVShareGroupTwiceAcrossParts(t *testing.T) {
	e := newVariantEnv(t, "dev", func(s *setupwire.Setup) { s.MaxKeys = 16 })
	if e.setup.SigningMode != setupwire.SigningModeDVShare {
		t.Skip("a dv_share setup")
	}
	e.useRefusingCopy()
	l1, l2, c := newDVKey(t, 100), newDVKey(t, 101), newDVKey(t, 99)
	if err := e.sendDVPart([]*dvKey{l1, l2}); err != nil {
		t.Fatal(err)
	}
	if err := e.sendDVPart([]*dvKey{c}); err != nil {
		t.Fatal(err)
	}
	e.clock.add(4 * testEpoch)
	en := e.signer.EpochAt(e.now())
	if err := e.signMsg(c.sp, vote(en-1, en)); err != nil {
		t.Fatal(err)
	}
	e.dropNewestCommit()
	e.deleteShare(c.sp)
	e.restart()
	e.wantLatched(2)
	g, err := software.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	s1, s2 := newDVKeyOf(t, g, 200), newDVKeyOf(t, g, 201)
	if err := e.sendDVPart([]*dvKey{l1, s1}); err != nil {
		t.Fatal(err)
	}
	err = e.sendDVPart([]*dvKey{l2, s2})
	if backend.StatusOf(err) != backend.StatusDuplicate {
		t.Fatalf("two shares of one group across parts: %v, want DUPLICATE", err)
	}
	if n := e.exitHeld(); n != 0 || len(e.signer.Keys()) != 0 {
		t.Fatalf("after the refused completion: %d held, %d keys loaded", n, len(e.signer.Keys()))
	}
	if err := e.sendDVPart([]*dvKey{l1}); err != nil {
		t.Fatal(err)
	}
	if err := e.sendDVPart([]*dvKey{l2}); err != nil {
		t.Fatal(err)
	}
	e.restart()
	if n := len(e.signer.Keys()); n != 2 || e.loadErr != nil {
		t.Fatalf("after the exit: %d keys loaded, err %v", n, e.loadErr)
	}
}
